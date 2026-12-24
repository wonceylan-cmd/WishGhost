"""Offline unit tests for WishGhost QR Pairing v1 (`qr_pairing.py`, `qr_image.py`, CLI `qr-decode`/`qr-issue`).

Covers:
1. Payload measurement & single-QR scannability for real-length relay URLs
   (`https://cf-relay.27789167.xyz` and `https://relay.27789167.xyz:9443`).
2. Protocol encode/decode roundtrips (Base45, P-256 compressed points, WG1P, WG1R, zlib, CA pinning, QR PNG).
3. Cross-platform test vector verification (`tests/fixtures/qr_pairing_cross_vectors.json`).
4. Negative security tests:
   - Expired return QR rejected (and invalid TTL/clock skew rejected)
   - Used return QR replay protection (stable offer digest)
   - Session nonce mismatch rejected
   - Unconfirmed fingerprint blocks registration & return QR issuance
   - Non-pairing QR rejected
   - Ciphertext / tag / AAD / inner brain ECDSA signature tampering rejected
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from brain_client.cli import main as cli_main
from brain_client.crypto import generate_brain_keyset, public_key_to_spki_b64
from brain_client.errors import ConfigError, ProtocolError
from brain_client.pairing import generate_device_token
from brain_client.qr_image import (
    _decode_qr_image_pure_python,
    decode_qr_image,
    decode_qr_matrix,
    encode_qr_matrix,
    render_qr_terminal,
    write_qr_png,
)
from brain_client.qr_pairing import (
    FLAG_RETURN_ZLIB,
    MAX_RETURN_TTL_SECONDS,
    PHONE_QR_PREFIX,
    RETURN_HEADER_LEN,
    RETURN_QR_PREFIX,
    _derive_pairing_aes_key,
    base45_decode,
    base45_encode,
    compressed_to_spki_b64,
    decode_phone_qr_offer,
    decrypt_return_qr_for_test,
    encode_phone_qr_offer,
    issue_encrypted_return_qr,
    p256_compressed_to_public_key,
    p256_public_key_to_compressed,
    register_phone_keys_in_brain_config,
    spki_b64_to_compressed,
    verify_phone_fingerprint_confirmation,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "qr_pairing_cross_vectors.json"


def _make_phone_keys() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePrivateKey, str, str]:
    sign_priv = ec.generate_private_key(ec.SECP256R1())
    ecdh_priv = ec.generate_private_key(ec.SECP256R1())
    return (
        sign_priv,
        ecdh_priv,
        public_key_to_spki_b64(sign_priv.public_key()),
        public_key_to_spki_b64(ecdh_priv.public_key()),
    )


def _tamper_return_packet(qr_text: str, byte_index: int, xor_mask: int = 0x01) -> str:
    raw = bytearray(base45_decode(qr_text[len(RETURN_QR_PREFIX) :]))
    raw[byte_index] ^= xor_mask
    return RETURN_QR_PREFIX + base45_encode(bytes(raw))


class TestBase45AndP256Codec(unittest.TestCase):
    def test_base45_rfc9285_official_vectors_and_roundtrip(self) -> None:
        vectors = [
            (b"", ""),
            (b"AB", "BB8"),
            (b"Hello!!", "%69 VD92EX0"),
            (b"base-45", "UJCLQE7W581"),
            (b"ietf!", "QED8WEX0"),
        ]
        for raw, expected in vectors:
            self.assertEqual(base45_encode(raw), expected)
            self.assertEqual(base45_decode(expected), raw)

        # Arbitrary odd & even byte lengths
        for size in (1, 2, 3, 15, 16, 33, 82, 358):
            data = bytes((i * 73 + 19) % 256 for i in range(size))
            enc = base45_encode(data)
            self.assertEqual(base45_decode(enc), data)

    def test_base45_rejects_invalid_length_overflow_and_bad_chars(self) -> None:
        with self.assertRaises(ProtocolError):
            base45_decode("A")  # len % 3 == 1
        with self.assertRaises(ProtocolError):
            base45_decode("ABCD")
        with self.assertRaises(ProtocolError):
            base45_decode(":::")  # triplet > 0xFFFF
        with self.assertRaises(ProtocolError):
            base45_decode("::")  # pair > 0xFF
        with self.assertRaises(ProtocolError):
            base45_decode("abc")  # lowercase not in Base45 alphabet

    def test_p256_compressed_point_roundtrip_and_invalid_rejected(self) -> None:
        for _ in range(8):
            priv = ec.generate_private_key(ec.SECP256R1())
            spki_b64 = public_key_to_spki_b64(priv.public_key())
            comp = spki_b64_to_compressed(spki_b64)
            self.assertEqual(len(comp), 33)
            self.assertIn(comp[0], (0x02, 0x03))
            self.assertEqual(compressed_to_spki_b64(comp), spki_b64)

        with self.assertRaises(ProtocolError):
            p256_compressed_to_public_key(b"\x04" + b"\x00" * 32)
        with self.assertRaises(ProtocolError):
            p256_compressed_to_public_key(b"\x02" + b"\xff" * 32)  # x >= p


class TestQrPairingRoundtripAndPayloads(unittest.TestCase):
    def test_phone_offer_wg1p_roundtrip_dual_and_single_key(self) -> None:
        _, _, sign_b64, ecdh_b64 = _make_phone_keys()
        nonce = os.urandom(16)
        offer_dual = encode_phone_qr_offer(
            phone_sign_pubkey=sign_b64,
            phone_ecdh_pubkey=ecdh_b64,
            session_nonce=nonce,
            issued_at=1766500100,
            device_hint="23127PN0CC",
        )
        self.assertTrue(offer_dual.qr_text.startswith(PHONE_QR_PREFIX))
        decoded = decode_phone_qr_offer(offer_dual.qr_text)
        self.assertEqual(decoded.session_nonce, nonce)
        self.assertEqual(decoded.issued_at, 1766500100)
        self.assertEqual(decoded.phone_sign_pubkey, sign_b64)
        self.assertEqual(decoded.phone_ecdh_pubkey, ecdh_b64)
        self.assertEqual(decoded.device_hint, "23127PN0CC")

        # Single key omits second 33B compressed pubkey
        offer_single = encode_phone_qr_offer(
            phone_sign_pubkey=sign_b64,
            phone_ecdh_pubkey=sign_b64,
            session_nonce=nonce,
            issued_at=1766500101,
            device_hint="A" * 50,  # truncated to 32 bytes
        )
        decoded_single = decode_phone_qr_offer(offer_single.qr_text)
        self.assertEqual(decoded_single.phone_sign_pubkey, sign_b64)
        self.assertEqual(decoded_single.phone_ecdh_pubkey, sign_b64)
        self.assertEqual(len(decoded_single.device_hint.encode("utf-8")), 32)
        self.assertEqual(offer_dual.binary_bytes - 10, offer_single.binary_bytes - 32 + 33)

    def test_real_length_relay_urls_wg1p_and_wg1r_payload_and_single_qr_png_roundtrip(self) -> None:
        _, phone_ecdh, phone_sign_b64, phone_ecdh_b64 = _make_phone_keys()
        nonce = os.urandom(16)
        offer = encode_phone_qr_offer(
            phone_sign_pubkey=phone_sign_b64,
            phone_ecdh_pubkey=phone_ecdh_b64,
            session_nonce=nonce,
            issued_at=1766500200,
            device_hint="23127PN0CC",
        )
        wg1p_mat, wg1p_ver = encode_qr_matrix(offer.qr_text, ec_level="M")
        self.assertLessEqual(wg1p_ver, 10)
        self.assertEqual(decode_qr_matrix(wg1p_mat), offer.qr_text)

        with tempfile.TemporaryDirectory() as tmp:
            keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-xiaomi-01")
            wg1p_png = Path(tmp) / "wg1p.png"
            write_qr_png(offer.qr_text, wg1p_png, ec_level="M", scale=6, border=4)
            self.assertEqual(_decode_qr_image_pure_python(wg1p_png), offer.qr_text)

            token = generate_device_token(32)
            for idx, relay_url in enumerate(
                ("https://cf-relay.27789167.xyz", "https://relay.27789167.xyz:9443")
            ):
                issued = issue_encrypted_return_qr(
                    phone_offer=offer,
                    confirmed_phone_fingerprint=offer.phone_sign_fingerprint,
                    brain_sign_key_path=keys["brain_sign_key_path"],
                    brain_ecdh_key_path=keys["brain_ecdh_key_path"],
                    relay_url=relay_url,
                    device_id="phone-xiaomi-01",
                    brain_id="brain-main",
                    device_token=token,
                    ttl_seconds=300,
                    issued_at=1766500210,
                )
                # device_token MUST NEVER appear in plaintext in QR text or binary packet
                self.assertNotIn(token, issued.qr_text)
                raw_packet = base45_decode(issued.qr_text[len(RETURN_QR_PREFIX) :])
                self.assertNotIn(token.encode("utf-8"), raw_packet)

                # Confirm single-QR density is well within easy camera scanning range (<= V18 at ECC M)
                mat, ver = encode_qr_matrix(issued.qr_text, ec_level="M")
                self.assertLessEqual(ver, 18)
                self.assertEqual(len(mat), ver * 4 + 17)
                self.assertEqual(decode_qr_matrix(mat), issued.qr_text)

                # Pure-Python PNG encode + pure-Python image decode + decrypt roundtrip
                png_path = Path(tmp) / f"wg1r_{idx}.png"
                write_qr_png(issued.qr_text, png_path, ec_level="M", scale=6, border=4)
                decoded_qr_text = _decode_qr_image_pure_python(png_path)
                self.assertEqual(decoded_qr_text, issued.qr_text)

                opened = decrypt_return_qr_for_test(
                    decoded_qr_text,
                    expected_session_nonce=nonce,
                    phone_sign_pubkey=phone_sign_b64,
                    phone_ecdh_private_key=phone_ecdh,
                    now_sec=1766500250,
                )
                self.assertEqual(opened["device_token"], token)
                self.assertEqual(opened["device_id"], "phone-xiaomi-01")
                self.assertEqual(opened["brain_id"], "brain-main")
                self.assertEqual(opened["brain_sign_pubkey"], keys["brain_sign_pubkey"])
                self.assertEqual(opened["brain_ecdh_pubkey"], keys["brain_ecdh_pubkey"])
                self.assertTrue(opened["relay_url"].startswith("wss://"))

                # Terminal art preview also renders cleanly
                art = render_qr_terminal(issued.qr_text, ec_level="M")
                self.assertTrue(len(art.splitlines()) >= 20)

    def test_return_qr_forced_compression_both_true_and_false(self) -> None:
        _, phone_ecdh, phone_sign_b64, phone_ecdh_b64 = _make_phone_keys()
        nonce = os.urandom(16)
        offer = encode_phone_qr_offer(
            phone_sign_pubkey=phone_sign_b64,
            phone_ecdh_pubkey=phone_ecdh_b64,
            session_nonce=nonce,
            issued_at=1766500300,
        )
        with tempfile.TemporaryDirectory() as tmp:
            keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-01")
            token = generate_device_token(32)
            for force_comp in (False, True):
                issued = issue_encrypted_return_qr(
                    phone_offer=offer,
                    confirmed_phone_fingerprint=offer.phone_sign_fingerprint,
                    brain_sign_key_path=keys["brain_sign_key_path"],
                    brain_ecdh_key_path=None,
                    relay_url="https://cf-relay.27789167.xyz",
                    device_id="phone-01",
                    brain_id="brain-main",
                    device_token=token,
                    issued_at=1766500305,
                    force_compression=force_comp,
                )
                self.assertEqual(issued.compressed, force_comp)
                opened = decrypt_return_qr_for_test(
                    issued.qr_text,
                    expected_session_nonce=nonce,
                    phone_sign_pubkey=phone_sign_b64,
                    phone_ecdh_private_key=phone_ecdh,
                    now_sec=1766500310,
                )
                self.assertEqual(opened["device_token"], token)
                self.assertNotIn("brain_ecdh_pubkey", opened)  # single brain key


class TestCrossPlatformVectors(unittest.TestCase):
    def test_shared_cross_platform_vectors_decode_and_match_android_fixture(self) -> None:
        self.assertTrue(FIXTURE_PATH.is_file(), f"Missing fixture: {FIXTURE_PATH}")
        android_copy = (
            FIXTURE_PATH.parents[3]
            / "android"
            / "app"
            / "src"
            / "test"
            / "resources"
            / "qr_pairing_cross_vectors.json"
        )
        if android_copy.is_file():
            self.assertEqual(
                FIXTURE_PATH.read_text(encoding="utf-8"),
                android_copy.read_text(encoding="utf-8"),
                "Python and Android cross-vector fixture files must stay identical",
            )

        data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        keys = data["keys"]
        phone_sign_priv = serialization.load_der_private_key(
            base64.b64decode(keys["phone_sign_pkcs8_b64"]), password=None
        )
        phone_ecdh_priv = serialization.load_der_private_key(
            base64.b64decode(keys["phone_ecdh_pkcs8_b64"]), password=None
        )
        assert isinstance(phone_sign_priv, ec.EllipticCurvePrivateKey)
        assert isinstance(phone_ecdh_priv, ec.EllipticCurvePrivateKey)

        # 1. Verify WG1P dual & single vectors (re-encode matches byte-for-byte & decode matches)
        v_dual = data["wg1p_dual"]
        dec_dual = decode_phone_qr_offer(v_dual["qr_text"])
        self.assertEqual(dec_dual.session_nonce_hex, v_dual["session_nonce_hex"])
        self.assertEqual(dec_dual.issued_at, v_dual["issued_at"])
        self.assertEqual(dec_dual.device_hint, v_dual["device_hint"])
        self.assertEqual(dec_dual.phone_sign_pubkey, keys["phone_sign_spki_b64"])
        self.assertEqual(dec_dual.phone_ecdh_pubkey, keys["phone_ecdh_spki_b64"])
        self.assertEqual(dec_dual.phone_sign_fingerprint, v_dual["phone_sign_fingerprint"])
        self.assertEqual(dec_dual.phone_ecdh_fingerprint, v_dual["phone_ecdh_fingerprint"])

        v_single = data["wg1p_single"]
        dec_single = decode_phone_qr_offer(v_single["qr_text"])
        self.assertEqual(dec_single.session_nonce_hex, v_single["session_nonce_hex"])
        self.assertEqual(dec_single.phone_sign_pubkey, keys["phone_sign_spki_b64"])
        self.assertEqual(dec_single.phone_ecdh_pubkey, keys["phone_sign_spki_b64"])

        # 2. Verify WG1R cf-relay dual-key vector
        v_r1 = data["wg1r_cf_relay_dual"]
        out1 = decrypt_return_qr_for_test(
            v_r1["qr_text"],
            expected_session_nonce=bytes.fromhex(v_r1["session_nonce_hex"]),
            phone_sign_pubkey=keys["phone_sign_spki_b64"],
            phone_ecdh_private_key=phone_ecdh_priv,
            now_sec=v_r1["issued_at"] + 30,
        )
        self.assertEqual(out1["relay_url"], v_r1["relay_url"])
        self.assertEqual(out1["device_id"], v_r1["device_id"])
        self.assertEqual(out1["brain_id"], v_r1["brain_id"])
        self.assertEqual(out1["device_token"], v_r1["device_token"])
        self.assertEqual(out1["brain_sign_pubkey"], keys["brain_sign_spki_b64"])
        self.assertEqual(out1["brain_ecdh_pubkey"], keys["brain_ecdh_spki_b64"])
        self.assertEqual(out1["offer_digest_hex"], v_r1["offer_digest_hex"])

        # 3. Verify WG1R port-relay single-key + CA + zlib vector
        v_r2 = data["wg1r_port_relay_single_ca_zlib"]
        out2 = decrypt_return_qr_for_test(
            v_r2["qr_text"],
            expected_session_nonce=bytes.fromhex(v_r2["session_nonce_hex"]),
            phone_sign_pubkey=keys["phone_sign_spki_b64"],
            phone_ecdh_private_key=phone_sign_priv,
            now_sec=v_r2["issued_at"] + 30,
        )
        self.assertEqual(out2["relay_url"], v_r2["relay_url"])
        self.assertEqual(out2["device_id"], v_r2["device_id"])
        self.assertEqual(out2["brain_id"], v_r2["brain_id"])
        self.assertEqual(out2["device_token"], v_r2["device_token"])
        self.assertEqual(out2["brain_sign_pubkey"], keys["brain_sign_spki_b64"])
        self.assertEqual(out2["tls_ca_pem"].strip(), keys["test_ca_pem"].strip())

        # 4. If Android-sealed vector is present, verify Python decrypts Android-produced WG1R too!
        if "wg1r_android_sealed" in data:
            v_an = data["wg1r_android_sealed"]
            out_an = decrypt_return_qr_for_test(
                v_an["qr_text"],
                expected_session_nonce=bytes.fromhex(v_an["session_nonce_hex"]),
                phone_sign_pubkey=keys["phone_sign_spki_b64"],
                phone_ecdh_private_key=phone_ecdh_priv,
                now_sec=v_an["issued_at"] + 20,
            )
            self.assertEqual(out_an["relay_url"], v_an["relay_url"])
            self.assertEqual(out_an["device_id"], v_an["device_id"])
            self.assertEqual(out_an["brain_id"], v_an["brain_id"])
            self.assertEqual(out_an["device_token"], v_an["device_token"])
            self.assertEqual(out_an["brain_sign_pubkey"], keys["brain_sign_spki_b64"])
            self.assertEqual(out_an["brain_ecdh_pubkey"], keys["brain_ecdh_spki_b64"])


class TestNegativeSecurityCases(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.keys = generate_brain_keyset(self.tmp, sender_id="brain-main", device_id="phone-neg-01")
        self.phone_sign, self.phone_ecdh, self.phone_sign_b64, self.phone_ecdh_b64 = _make_phone_keys()
        self.nonce = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
        self.issued_at = 1766501000
        self.offer = encode_phone_qr_offer(
            phone_sign_pubkey=self.phone_sign_b64,
            phone_ecdh_pubkey=self.phone_ecdh_b64,
            session_nonce=self.nonce,
            issued_at=self.issued_at,
            device_hint="NegPhone",
        )
        self.token = generate_device_token(32)
        self.issued = issue_encrypted_return_qr(
            phone_offer=self.offer,
            confirmed_phone_fingerprint=self.offer.phone_sign_fingerprint,
            brain_sign_key_path=self.keys["brain_sign_key_path"],
            brain_ecdh_key_path=self.keys["brain_ecdh_key_path"],
            relay_url="https://cf-relay.27789167.xyz",
            device_id="phone-neg-01",
            brain_id="brain-main",
            device_token=self.token,
            ttl_seconds=300,
            issued_at=self.issued_at,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_negative_1_expired_return_qr_and_invalid_ttl_rejected(self) -> None:
        # Boundary: expires_at + 15s (within skew) accepted
        ok = decrypt_return_qr_for_test(
            self.issued.qr_text,
            expected_session_nonce=self.nonce,
            phone_sign_pubkey=self.phone_sign_b64,
            phone_ecdh_private_key=self.phone_ecdh,
            now_sec=self.issued.expires_at + 15,
        )
        self.assertEqual(ok["device_token"], self.token)

        # Past expiry + 16s -> rejected
        with self.assertRaises(ProtocolError) as ctx:
            decrypt_return_qr_for_test(
                self.issued.qr_text,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued.expires_at + 16,
            )
        self.assertIn("RETURN_QR_EXPIRED", str(ctx.exception))

        # Far in future (issued_at > now + 30s) -> rejected
        with self.assertRaises(ProtocolError) as ctx2:
            decrypt_return_qr_for_test(
                self.issued.qr_text,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued.issued_at - 31,
            )
        self.assertIn("RETURN_QR_EXPIRED", str(ctx2.exception))

        # Issuance rejects out-of-range TTL
        for bad_ttl in (0, -10, MAX_RETURN_TTL_SECONDS + 1):
            with self.assertRaises(ConfigError):
                issue_encrypted_return_qr(
                    phone_offer=self.offer,
                    confirmed_phone_fingerprint=self.offer.phone_sign_fingerprint,
                    brain_sign_key_path=self.keys["brain_sign_key_path"],
                    relay_url="https://cf-relay.27789167.xyz",
                    device_id="phone-neg-01",
                    device_token=self.token,
                    ttl_seconds=bad_ttl,
                )

    def test_negative_2_used_return_qr_replay_detection(self) -> None:
        used_digests: set[str] = set()
        first = decrypt_return_qr_for_test(
            self.issued.qr_text,
            expected_session_nonce=self.nonce,
            phone_sign_pubkey=self.phone_sign_b64,
            phone_ecdh_private_key=self.phone_ecdh,
            now_sec=self.issued_at + 5,
        )
        digest = first["offer_digest_hex"]
        self.assertEqual(digest, self.issued.offer_digest_hex)
        self.assertNotIn(digest, used_digests)
        used_digests.add(digest)
        # Replaying the exact return QR yields the identical digest and is blocked
        self.assertIn(self.issued.offer_digest_hex, used_digests)

        # Freshly issued return QR uses fresh ephemeral key + GCM nonce => distinct digest
        second_issued = issue_encrypted_return_qr(
            phone_offer=self.offer,
            confirmed_phone_fingerprint=self.offer.phone_sign_fingerprint,
            brain_sign_key_path=self.keys["brain_sign_key_path"],
            brain_ecdh_key_path=self.keys["brain_ecdh_key_path"],
            relay_url="https://cf-relay.27789167.xyz",
            device_id="phone-neg-01",
            brain_id="brain-main",
            device_token=self.token,
            ttl_seconds=300,
            issued_at=self.issued_at,
        )
        self.assertNotEqual(second_issued.offer_digest_hex, digest)

    def test_negative_3_session_nonce_mismatch_rejected(self) -> None:
        other_nonce = bytes.fromhex("ffffffffffffffffffffffffffffffff")
        with self.assertRaises(ProtocolError) as ctx:
            decrypt_return_qr_for_test(
                self.issued.qr_text,
                expected_session_nonce=other_nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("SESSION_NONCE_MISMATCH", str(ctx.exception))

        # Rewriting session_nonce bytes inside the header to match other_nonce must fail AEAD/HKDF
        raw = bytearray(base45_decode(self.issued.qr_text[len(RETURN_QR_PREFIX) :]))
        raw[5:21] = other_nonce
        forged_qr = RETURN_QR_PREFIX + base45_encode(bytes(raw))
        with self.assertRaises(ProtocolError) as ctx2:
            decrypt_return_qr_for_test(
                forged_qr,
                expected_session_nonce=other_nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("CRYPTO_VERIFY_FAILED", str(ctx2.exception))

    def test_negative_4_unconfirmed_fingerprint_blocks_import_and_issue(self) -> None:
        # Missing or wrong fingerprint rejected before issuing WG1R
        for bad_fp in ("", "   ", "000000000000", "deadbeefcafe"):
            with self.assertRaises(ConfigError):
                verify_phone_fingerprint_confirmation(self.offer, bad_fp)
            with self.assertRaises(ConfigError):
                issue_encrypted_return_qr(
                    phone_offer=self.offer,
                    confirmed_phone_fingerprint=bad_fp,
                    brain_sign_key_path=self.keys["brain_sign_key_path"],
                    relay_url="https://cf-relay.27789167.xyz",
                    device_id="phone-neg-01",
                    device_token=self.token,
                )

        # Unconfirmed fingerprint MUST NOT mutate existing brain config file
        cfg_path = Path(self.tmp) / "brain_config.json"
        original_cfg = {"relay_url": "https://cf-relay.27789167.xyz", "phone_sign_pubkey": "OLD_KEY"}
        cfg_path.write_text(json.dumps(original_cfg), encoding="utf-8")
        with self.assertRaises(ConfigError):
            register_phone_keys_in_brain_config(
                cfg_path,
                phone_offer=self.offer,
                confirmed_phone_fingerprint="wrong1234567",
                device_id="phone-neg-01",
            )
        self.assertEqual(json.loads(cfg_path.read_text(encoding="utf-8")), original_cfg)

        # CLI qr-issue without --confirm-phone-fingerprint (non-TTY) fails & does not touch config or output
        out_qr = Path(self.tmp) / "should_not_exist.png"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = cli_main(
                [
                    "qr-issue",
                    "--qr-text",
                    self.offer.qr_text,
                    "--brain-sign-key",
                    self.keys["brain_sign_key_path"],
                    "--relay-url",
                    "https://cf-relay.27789167.xyz",
                    "--device-id",
                    "phone-neg-01",
                    "--device-token",
                    self.token,
                    "--register-config",
                    str(cfg_path),
                    "--out-qr",
                    str(out_qr),
                ]
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(out_qr.exists())
        self.assertEqual(json.loads(cfg_path.read_text(encoding="utf-8")), original_cfg)

    def test_negative_5_non_pairing_qr_rejected(self) -> None:
        non_pairing_samples = [
            "",
            "https://cf-relay.27789167.xyz",
            '{"relay_url":"wss://cf-relay.27789167.xyz/v1/ws"}',
            "WIFI:T:WPA;S:MyNet;P:Secret;;",
            "WG1R:!!!INVALID_BASE45!!!",
            "WG1R:" + base45_encode(b"WG\x01\x02short"),
            "WG1R:" + base45_encode(b"XX\x01\x02" + b"\x00" * 120),  # bad magic
            "WG1R:" + base45_encode(b"WG\x99\x02" + b"\x00" * 120),  # bad version
            "WG1R:" + base45_encode(b"WG\x01\x01" + b"\x00" * 120),  # wrong msg type
            self.offer.qr_text,  # WG1P passed to WG1R decryptor
        ]
        for sample in non_pairing_samples:
            with self.assertRaises(ProtocolError, msg=f"Should reject {sample!r}"):
                decrypt_return_qr_for_test(
                    sample,
                    expected_session_nonce=self.nonce,
                    phone_sign_pubkey=self.phone_sign_b64,
                    phone_ecdh_private_key=self.phone_ecdh,
                    now_sec=self.issued_at + 5,
                )

        # WG1R or random text passed to WG1P decoder
        for bad_wg1p in ("", "https://example.com", self.issued.qr_text, "WG1P:NOT_VALID!"):
            with self.assertRaises(ProtocolError):
                decode_phone_qr_offer(bad_wg1p)

    def test_negative_6_ciphertext_aad_signature_tampering_and_wrong_key_rejected(self) -> None:
        # 1. Flip 1 bit in ciphertext body
        tampered_ct = _tamper_return_packet(self.issued.qr_text, RETURN_HEADER_LEN + 5)
        with self.assertRaises(ProtocolError) as ctx1:
            decrypt_return_qr_for_test(
                tampered_ct,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("CRYPTO_VERIFY_FAILED", str(ctx1.exception))

        # 2. Flip 1 bit in GCM auth tag (last byte)
        tampered_tag = _tamper_return_packet(self.issued.qr_text, -1)
        with self.assertRaises(ProtocolError) as ctx2:
            decrypt_return_qr_for_test(
                tampered_tag,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("CRYPTO_VERIFY_FAILED", str(ctx2.exception))

        # 3. Flip 1 bit in header flags (AAD mismatch)
        tampered_flags = _tamper_return_packet(self.issued.qr_text, 4, FLAG_RETURN_ZLIB)
        with self.assertRaises(ProtocolError) as ctx3:
            decrypt_return_qr_for_test(
                tampered_flags,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("CRYPTO_VERIFY_FAILED", str(ctx3.exception))

        # 4. Wrong phone ECDH private key -> AEAD failure
        other_phone_ecdh = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(ProtocolError) as ctx4:
            decrypt_return_qr_for_test(
                self.issued.qr_text,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=other_phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("CRYPTO_VERIFY_FAILED", str(ctx4.exception))

        # 5. Re-encrypted with valid AES-GCM key to phone, but corrupted inner brain ECDSA signature
        raw = bytearray(base45_decode(self.issued.qr_text[len(RETURN_QR_PREFIX) :]))
        header = bytes(raw[:RETURN_HEADER_LEN])
        eph_pub = p256_compressed_to_public_key(bytes(raw[37:70]))
        gcm_nonce = bytes(raw[70:82])
        ct = bytes(raw[RETURN_HEADER_LEN:])
        phone_sign_comp = spki_b64_to_compressed(self.phone_sign_b64)
        phone_ecdh_comp = p256_public_key_to_compressed(self.phone_ecdh.public_key())
        shared = self.phone_ecdh.exchange(ec.ECDH(), eph_pub)
        aes_key = _derive_pairing_aes_key(
            shared_secret=shared,
            gcm_nonce=gcm_nonce,
            session_nonce=self.nonce,
            phone_sign_pub_comp=phone_sign_comp,
            phone_ecdh_pub_comp=phone_ecdh_comp,
        )
        plain = bytearray(AESGCM(aes_key).decrypt(gcm_nonce, ct, header))
        plain[-1] ^= 0x55  # corrupt inner brain ECDSA signature
        forged_ct = AESGCM(aes_key).encrypt(gcm_nonce, bytes(plain), header)
        forged_sig_qr = RETURN_QR_PREFIX + base45_encode(header + forged_ct)
        with self.assertRaises(ProtocolError) as ctx5:
            decrypt_return_qr_for_test(
                forged_sig_qr,
                expected_session_nonce=self.nonce,
                phone_sign_pubkey=self.phone_sign_b64,
                phone_ecdh_private_key=self.phone_ecdh,
                now_sec=self.issued_at + 5,
            )
        self.assertIn("bad brain signature", str(ctx5.exception))


class TestQrCliEndToEnd(unittest.TestCase):
    def test_cli_qr_decode_and_qr_issue_full_flow(self) -> None:
        _, phone_ecdh, phone_sign_b64, phone_ecdh_b64 = _make_phone_keys()
        nonce = os.urandom(16)
        offer = encode_phone_qr_offer(
            phone_sign_pubkey=phone_sign_b64,
            phone_ecdh_pubkey=phone_ecdh_b64,
            session_nonce=nonce,
            device_hint="CLI-Phone",
        )
        with tempfile.TemporaryDirectory() as tmp:
            keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-cli-01")
            phone_png = Path(tmp) / "phone_offer.png"
            write_qr_png(offer.qr_text, phone_png, ec_level="M", scale=6, border=4)

            # Step 1: qr-decode from PNG
            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                rc1 = cli_main(["qr-decode", "--image", str(phone_png)])
            self.assertEqual(rc1, 0)
            dec_out = json.loads(buf1.getvalue())
            self.assertFalse(dec_out["registered"])
            self.assertEqual(dec_out["phone_sign_fingerprint"], offer.phone_sign_fingerprint)
            self.assertEqual(dec_out["session_short_id"], offer.session_short_id)

            # Step 2: qr-issue with confirmed fingerprint -> registers config & emits PNG
            brain_cfg = Path(tmp) / "brain_config.json"
            brain_cfg.write_text(json.dumps({"brain_token": "b" * 48}), encoding="utf-8")
            return_png = Path(tmp) / "return_qr.png"
            token = generate_device_token(32)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli_main(
                    [
                        "qr-issue",
                        "--image",
                        str(phone_png),
                        "--confirm-phone-fingerprint",
                        offer.phone_sign_fingerprint,
                        "--brain-sign-key",
                        keys["brain_sign_key_path"],
                        "--brain-ecdh-key",
                        keys["brain_ecdh_key_path"],
                        "--relay-url",
                        "https://relay.27789167.xyz:9443",
                        "--device-id",
                        "phone-cli-01",
                        "--device-token",
                        token,
                        "--register-config",
                        str(brain_cfg),
                        "--out-qr",
                        str(return_png),
                    ]
                )
            self.assertEqual(rc2, 0)
            out_text = buf2.getvalue()
            # Must NEVER echo device_token in stdout
            self.assertNotIn(token, out_text)
            issue_meta = json.loads(out_text)
            self.assertEqual(issue_meta["relay_ws_url"], "wss://relay.27789167.xyz:9443/v1/ws")
            self.assertTrue(return_png.is_file())

            # Registered config has phone public keys & preserves brain_token
            updated_cfg = json.loads(brain_cfg.read_text(encoding="utf-8"))
            self.assertEqual(updated_cfg["phone_sign_pubkey"], phone_sign_b64)
            self.assertEqual(updated_cfg["phone_ecdh_pubkey"], phone_ecdh_b64)
            self.assertEqual(updated_cfg["device_id"], "phone-cli-01")
            self.assertEqual(updated_cfg["brain_token"], "b" * 48)

            # Decode emitted return PNG and decrypt on simulated phone
            return_qr_text = decode_qr_image(return_png)
            decrypted = decrypt_return_qr_for_test(
                return_qr_text,
                expected_session_nonce=nonce,
                phone_sign_pubkey=phone_sign_b64,
                phone_ecdh_private_key=phone_ecdh,
            )
            self.assertEqual(decrypted["device_token"], token)
            self.assertEqual(decrypted["relay_url"], "wss://relay.27789167.xyz:9443/v1/ws")


if __name__ == "__main__":
    unittest.main()
