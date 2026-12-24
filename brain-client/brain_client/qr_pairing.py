"""WishGhost QR Pairing v1 compact binary protocol (1-send-1-scan, encrypted return QR).

Wire-compatible byte-for-byte with Android Kotlin `io.github.wonceylan.wishghost.pairing.PairingQrProtocol`:
- Phone Public Key Offer QR (`WG1P:<Base45>`):
    magic("WG") | v(1) | type(1) | flags(1) | session_nonce(16) | issued_at(u64BE)
    | phone_sign_pub_comp(33) | [phone_ecdh_pub_comp(33)] | hint_len(u8) | hint_utf8
- Brain Encrypted Return QR (`WG1R:<Base45>`):
    header(82B, AAD):
        magic("WG") | v(1) | type(2) | flags(1) | session_nonce(16)
        | issued_at(u64BE) | expires_at(u64BE) | ephemeral_pub_comp(33) | gcm_nonce(12)
    ciphertext:
        AES-256-GCM(
            key = HKDF-SHA256(
                ikm  = ECDH(ephemeral_priv, phone_ecdh_pub),
                salt = gcm_nonce,
                info = b"wishghost-pair-v1|aes-256-gcm|" + session_nonce
                       + phone_sign_pub_comp + phone_ecdh_pub_comp,
                len  = 32,
            ),
            nonce = gcm_nonce,
            plaintext = [zlib if flags&1] (payload_fields || brain_ecdsa_sig_raw64),
            aad = header(82B),
        )

Security guarantees:
- Private keys NEVER enter any QR code.
- `device_token` NEVER appears in plaintext in any QR code.
- Return QR is bound to the phone's one-time `session_nonce` and both phone public keys,
  encrypted to `phone_ecdh_pub`, signed by `brain_sign_key`, and carries a short TTL (default 300s, max 600s).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import (
    GCM_NONCE_LEN,
    GCM_TAG_LEN,
    is_valid_safe_id,
    load_private_key,
    public_key_to_spki_b64,
    spki_b64_to_public_key,
)
from .errors import ConfigError, ProtocolError
from .pairing import (
    derive_ws_relay_url,
    pubkey_short_fingerprint,
    validate_device_token_for_pairing,
)

PHONE_QR_PREFIX = "WG1P:"
RETURN_QR_PREFIX = "WG1R:"

_MAGIC = b"WG"
_FORMAT_VERSION = 1
_MSG_TYPE_PHONE_OFFER = 1
_MSG_TYPE_RETURN_OFFER = 2

FLAG_PHONE_SINGLE_KEY = 0x01

FLAG_RETURN_ZLIB = 0x01
FLAG_RETURN_SEPARATE_ECDH = 0x02
FLAG_RETURN_HAS_TLS_CA = 0x04

SESSION_NONCE_LEN = 16
RETURN_HEADER_LEN = 82
DEFAULT_RETURN_TTL_SECONDS = 300
MAX_RETURN_TTL_SECONDS = 600
MAX_DECOMPRESSED_BYTES = 16 * 1024
MAX_DEVICE_HINT_BYTES = 32

_HKDF_INFO_PREFIX = b"wishghost-pair-v1|aes-256-gcm|"
_RETURN_SIG_DOMAIN = b"wishghost-pair-return-v1\n"

_B45_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_B45_DECODE = {ch: idx for idx, ch in enumerate(_B45_CHARSET)}
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----"
)


def base45_encode(data: bytes) -> str:
    """Encode bytes using RFC 9285 Base45 (QR Code Alphanumeric charset)."""
    out: list[str] = []
    n = len(data)
    i = 0
    while i < n:
        if i + 1 < n:
            x = (data[i] << 8) | data[i + 1]
            c = x % 45
            x //= 45
            d = x % 45
            e = x // 45
            out.append(_B45_CHARSET[c] + _B45_CHARSET[d] + _B45_CHARSET[e])
            i += 2
        else:
            x = data[i]
            c = x % 45
            d = x // 45
            out.append(_B45_CHARSET[c] + _B45_CHARSET[d])
            i += 1
    return "".join(out)


def base45_decode(text: str) -> bytes:
    """Strictly decode RFC 9285 Base45 string."""
    n = len(text)
    if n == 0:
        return b""
    if n % 3 == 1:
        raise ProtocolError(f"Base45 长度非法: {n}")
    out = bytearray()
    i = 0
    while i < n:
        try:
            if i + 2 < n:
                c = _B45_DECODE[text[i]]
                d = _B45_DECODE[text[i + 1]]
                e = _B45_DECODE[text[i + 2]]
                val = c + d * 45 + e * 2025
                if val > 0xFFFF:
                    raise ProtocolError(f"Base45 三元组溢出: {val}")
                out.append((val >> 8) & 0xFF)
                out.append(val & 0xFF)
                i += 3
            else:
                c = _B45_DECODE[text[i]]
                d = _B45_DECODE[text[i + 1]]
                val = c + d * 45
                if val > 0xFF:
                    raise ProtocolError(f"Base45 二元组溢出: {val}")
                out.append(val)
                i += 2
        except KeyError as exc:
            raise ProtocolError(f"Base45 包含非法字符: {exc.args[0]!r}") from exc
    return bytes(out)


def p256_public_key_to_compressed(pub: ec.EllipticCurvePublicKey) -> bytes:
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ProtocolError("仅支持 NIST P-256 公钥")
    raw = pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint,
    )
    if len(raw) != 33:
        raise ProtocolError(f"压缩 P-256 公钥长度异常: {len(raw)}")
    return raw


def p256_compressed_to_public_key(comp: bytes) -> ec.EllipticCurvePublicKey:
    if len(comp) != 33 or comp[0] not in (0x02, 0x03):
        raise ProtocolError("压缩 P-256 公钥格式非法")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), comp)
    except Exception as exc:
        raise ProtocolError(f"压缩 P-256 公钥解码失败: {exc}") from exc


def spki_b64_to_compressed(spki_b64: str) -> bytes:
    return p256_public_key_to_compressed(spki_b64_to_public_key(spki_b64))


def compressed_to_spki_b64(comp: bytes) -> str:
    return public_key_to_spki_b64(p256_compressed_to_public_key(comp))


def _pem_certs_to_der_list(pem_text: str) -> list[bytes]:
    matches = _PEM_CERT_RE.findall(pem_text)
    if not matches:
        raise ConfigError("tls_ca_pem 中未找到合法 X.509 PEM 证书块")
    ders: list[bytes] = []
    for body in matches:
        cleaned = re.sub(r"\s+", "", body)
        try:
            der = base64.b64decode(cleaned.encode("ascii"), validate=True)
        except Exception as exc:
            raise ConfigError(f"tls_ca_pem Base64 解码失败: {exc}") from exc
        if not (64 <= len(der) <= 8192):
            raise ConfigError(f"CA 证书 DER 长度非法: {len(der)}")
        ders.append(der)
    return ders


def _der_cert_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----"


def _derive_pairing_aes_key(
    *,
    shared_secret: bytes,
    gcm_nonce: bytes,
    session_nonce: bytes,
    phone_sign_pub_comp: bytes,
    phone_ecdh_pub_comp: bytes,
) -> bytes:
    info = _HKDF_INFO_PREFIX + session_nonce + phone_sign_pub_comp + phone_ecdh_pub_comp
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=gcm_nonce,
        info=info,
    )
    return hkdf.derive(shared_secret)


def _build_return_signing_input(
    *,
    header: bytes,
    payload_fields: bytes,
    phone_sign_pub_comp: bytes,
    phone_ecdh_pub_comp: bytes,
) -> bytes:
    header_arr = bytearray(header)
    # Clear compression transport bit (bit 0) so signature is independent of zlib usage.
    header_arr[4] &= ~FLAG_RETURN_ZLIB
    return (
        _RETURN_SIG_DOMAIN
        + bytes(header_arr)
        + payload_fields
        + phone_sign_pub_comp
        + phone_ecdh_pub_comp
    )


@dataclass(frozen=True)
class PhoneQrOffer:
    session_nonce: bytes
    issued_at: int
    phone_sign_pubkey: str
    phone_ecdh_pubkey: str
    device_hint: str
    qr_text: str
    binary_bytes: int

    @property
    def session_nonce_hex(self) -> str:
        return self.session_nonce.hex()

    @property
    def session_short_id(self) -> str:
        return self.session_nonce_hex[:8]

    @property
    def phone_sign_fingerprint(self) -> str:
        return pubkey_short_fingerprint(self.phone_sign_pubkey)

    @property
    def phone_ecdh_fingerprint(self) -> str:
        return pubkey_short_fingerprint(self.phone_ecdh_pubkey)

    def to_safe_summary(self) -> dict[str, Any]:
        return {
            "phone_sign_fingerprint": self.phone_sign_fingerprint,
            "phone_ecdh_fingerprint": self.phone_ecdh_fingerprint,
            "session_short_id": self.session_short_id,
            "issued_at": self.issued_at,
            "device_hint": self.device_hint,
            "binary_bytes": self.binary_bytes,
            "qr_chars": len(self.qr_text),
        }


@dataclass(frozen=True)
class IssuedReturnQr:
    qr_text: str
    binary_bytes: int
    plaintext_bytes: int
    compressed: bool
    offer_digest_hex: str
    session_short_id: str
    issued_at: int
    expires_at: int
    relay_ws_url: str
    device_id: str
    brain_id: str
    brain_sign_fingerprint: str
    brain_ecdh_fingerprint: str
    phone_sign_fingerprint: str
    phone_ecdh_fingerprint: str
    tls_ca_pinned: bool

    def to_safe_summary(self) -> dict[str, Any]:
        """Return safe non-secret summary (NEVER includes device_token or private keys)."""
        return {
            "binary_bytes": self.binary_bytes,
            "plaintext_bytes": self.plaintext_bytes,
            "qr_chars": len(self.qr_text),
            "compressed": self.compressed,
            "offer_digest_prefix": self.offer_digest_hex[:12],
            "session_short_id": self.session_short_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "ttl_seconds": self.expires_at - self.issued_at,
            "relay_ws_url": self.relay_ws_url,
            "device_id": self.device_id,
            "brain_id": self.brain_id,
            "brain_sign_fingerprint": self.brain_sign_fingerprint,
            "brain_ecdh_fingerprint": self.brain_ecdh_fingerprint,
            "phone_sign_fingerprint": self.phone_sign_fingerprint,
            "phone_ecdh_fingerprint": self.phone_ecdh_fingerprint,
            "tls_ca_pinned": self.tls_ca_pinned,
        }


def encode_phone_qr_offer(
    *,
    phone_sign_pubkey: str,
    phone_ecdh_pubkey: str,
    session_nonce: bytes | None = None,
    issued_at: int | None = None,
    device_hint: str = "",
) -> PhoneQrOffer:
    """Encode a WG1P phone offer QR payload (primarily used for tests & cross-check)."""
    nonce = os.urandom(SESSION_NONCE_LEN) if session_nonce is None else bytes(session_nonce)
    if len(nonce) != SESSION_NONCE_LEN:
        raise ProtocolError(f"session_nonce 必须为 {SESSION_NONCE_LEN} 字节")
    ts = int(time.time()) if issued_at is None else int(issued_at)
    if ts <= 0:
        raise ProtocolError("issued_at 必须为正整数")

    sign_comp = spki_b64_to_compressed(phone_sign_pubkey)
    ecdh_comp = spki_b64_to_compressed(phone_ecdh_pubkey)
    single_key = sign_comp == ecdh_comp
    flags = FLAG_PHONE_SINGLE_KEY if single_key else 0

    hint_clean = "".join(ch for ch in device_hint.strip() if ord(ch) >= 32)
    hint_bytes = hint_clean.encode("utf-8")
    while len(hint_bytes) > MAX_DEVICE_HINT_BYTES:
        hint_clean = hint_clean[:-1]
        hint_bytes = hint_clean.encode("utf-8")

    body = bytearray()
    body += _MAGIC
    body += bytes([_FORMAT_VERSION, _MSG_TYPE_PHONE_OFFER, flags])
    body += nonce
    body += struct.pack(">Q", ts)
    body += sign_comp
    if not single_key:
        body += ecdh_comp
    body += bytes([len(hint_bytes)]) + hint_bytes

    binary = bytes(body)
    qr_text = PHONE_QR_PREFIX + base45_encode(binary)
    return PhoneQrOffer(
        session_nonce=nonce,
        issued_at=ts,
        phone_sign_pubkey=phone_sign_pubkey,
        phone_ecdh_pubkey=phone_ecdh_pubkey,
        device_hint=hint_clean,
        qr_text=qr_text,
        binary_bytes=len(binary),
    )


def decode_phone_qr_offer(raw_qr_text: str) -> PhoneQrOffer:
    """Decode and strictly validate a phone public-key QR payload (`WG1P:...`)."""
    trimmed = raw_qr_text.strip()
    if not trimmed.startswith(PHONE_QR_PREFIX):
        if trimmed.startswith(RETURN_QR_PREFIX):
            raise ProtocolError("输入的是大脑端回程码 (WG1R)，不是手机端公钥码 (WG1P)")
        raise ProtocolError("不是有效的 WishGhost 手机公钥二维码（缺少 WG1P: 前缀）")

    binary = base45_decode(trimmed[len(PHONE_QR_PREFIX) :])
    min_len = 2 + 1 + 1 + 1 + SESSION_NONCE_LEN + 8 + 33 + 1
    if len(binary) < min_len:
        raise ProtocolError(f"手机公钥配对码长度不足: {len(binary)} 字节")
    if binary[0:2] != _MAGIC or binary[2] != _FORMAT_VERSION or binary[3] != _MSG_TYPE_PHONE_OFFER:
        raise ProtocolError("手机公钥配对码协议头或版本非法")

    flags = binary[4]
    single_key = bool(flags & FLAG_PHONE_SINGLE_KEY)
    offset = 5
    session_nonce = binary[offset : offset + SESSION_NONCE_LEN]
    offset += SESSION_NONCE_LEN
    (issued_at,) = struct.unpack(">Q", binary[offset : offset + 8])
    offset += 8
    if issued_at <= 0:
        raise ProtocolError("手机公钥配对码时间戳非法")

    sign_comp = binary[offset : offset + 33]
    offset += 33
    phone_sign_pubkey = compressed_to_spki_b64(sign_comp)

    if single_key:
        phone_ecdh_pubkey = phone_sign_pubkey
    else:
        if offset + 33 + 1 > len(binary):
            raise ProtocolError("手机公钥配对码缺少协商公钥")
        ecdh_comp = binary[offset : offset + 33]
        offset += 33
        phone_ecdh_pubkey = compressed_to_spki_b64(ecdh_comp)

    if offset >= len(binary):
        raise ProtocolError("手机公钥配对码缺少 hint 长度")
    hint_len = binary[offset]
    offset += 1
    if hint_len > MAX_DEVICE_HINT_BYTES or offset + hint_len != len(binary):
        raise ProtocolError("手机公钥配对码 hint 长度非法或存在尾字节")
    device_hint = binary[offset : offset + hint_len].decode("utf-8", errors="strict") if hint_len else ""

    return PhoneQrOffer(
        session_nonce=session_nonce,
        issued_at=issued_at,
        phone_sign_pubkey=phone_sign_pubkey,
        phone_ecdh_pubkey=phone_ecdh_pubkey,
        device_hint=device_hint,
        qr_text=trimmed,
        binary_bytes=len(binary),
    )


def verify_phone_fingerprint_confirmation(
    offer: PhoneQrOffer,
    confirmed_fingerprint: str | None,
) -> None:
    """Enforce mandatory human confirmation of the phone's short fingerprint on the brain side.

    Accepts either `<sign_fp>` (12 hex chars) or `<sign_fp>:<ecdh_fp>`.
    """
    if not confirmed_fingerprint or not confirmed_fingerprint.strip():
        raise ConfigError(
            "未确认手机公钥指纹：必须先展示手机指纹并由人工核对确认后才能登记配对并生成回程码。"
            f"当前手机指纹: sign={offer.phone_sign_fingerprint}, ecdh={offer.phone_ecdh_fingerprint}"
        )
    cleaned = confirmed_fingerprint.strip().lower()
    expected_sign = offer.phone_sign_fingerprint.lower()
    expected_both = f"{expected_sign}:{offer.phone_ecdh_fingerprint.lower()}"
    if cleaned not in (expected_sign, expected_both):
        raise ConfigError(
            "手机公钥指纹确认不匹配，已拒绝登记配对！"
            f"传入={cleaned!r}，二维码实际为 sign={expected_sign}, ecdh={offer.phone_ecdh_fingerprint.lower()}"
        )


def issue_encrypted_return_qr(
    *,
    phone_offer: PhoneQrOffer,
    confirmed_phone_fingerprint: str,
    brain_sign_key_path: str | Path,
    brain_ecdh_key_path: str | Path | None = None,
    relay_url: str,
    device_id: str,
    brain_id: str = "brain-main",
    device_token: str,
    tls_ca_file: str | Path | None = None,
    ttl_seconds: int = DEFAULT_RETURN_TTL_SECONDS,
    issued_at: int | None = None,
    force_compression: bool | None = None,
) -> IssuedReturnQr:
    """Create an encrypted, signed, session-bound return QR payload (`WG1R:...`).

    Requires explicit `confirmed_phone_fingerprint` matching `phone_offer` so brain-side
    human confirmation cannot be bypassed.
    """
    verify_phone_fingerprint_confirmation(phone_offer, confirmed_phone_fingerprint)

    if not is_valid_safe_id(brain_id, 1, 64):
        raise ConfigError(f"非法 brain_id: {brain_id!r}")
    if not is_valid_safe_id(device_id, 1, 64):
        raise ConfigError(f"非法 device_id: {device_id!r}")
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not (1 <= ttl_seconds <= MAX_RETURN_TTL_SECONDS):
        raise ConfigError(f"ttl_seconds 必须在 1..{MAX_RETURN_TTL_SECONDS} 秒之间")

    ws_url = derive_ws_relay_url(relay_url)
    clean_token = validate_device_token_for_pairing(device_token)
    if "REPLACE_WITH_" in clean_token.upper() or "PLACEHOLDER" in clean_token.upper():
        raise ConfigError("回程码必须写入真实 device_token，禁止使用占位符")

    sign_priv = load_private_key(brain_sign_key_path, warn_permissions=False)
    sign_pub_b64 = public_key_to_spki_b64(sign_priv.public_key())
    sign_pub_comp = p256_public_key_to_compressed(sign_priv.public_key())

    if brain_ecdh_key_path:
        ecdh_priv = load_private_key(brain_ecdh_key_path, warn_permissions=False)
        ecdh_pub_b64 = public_key_to_spki_b64(ecdh_priv.public_key())
        ecdh_pub_comp = p256_public_key_to_compressed(ecdh_priv.public_key())
    else:
        ecdh_pub_b64 = sign_pub_b64
        ecdh_pub_comp = sign_pub_comp

    separate_ecdh = ecdh_pub_comp != sign_pub_comp

    ca_ders: list[bytes] = []
    if tls_ca_file:
        ca_path = Path(tls_ca_file)
        if not ca_path.is_file():
            raise ConfigError(f"CA 证书文件不存在: {ca_path}")
        ca_ders = _pem_certs_to_der_list(ca_path.read_text(encoding="utf-8"))
        if len(ca_ders) > 8:
            raise ConfigError("tls_ca_file 最多支持 8 张证书")

    base_flags = (FLAG_RETURN_SEPARATE_ECDH if separate_ecdh else 0) | (
        FLAG_RETURN_HAS_TLS_CA if ca_ders else 0
    )

    # Encode plaintext fields
    fields = bytearray()
    for val, fmt in (
        (ws_url, ">H"),
        (device_id, ">B"),
        (brain_id, ">B"),
        (clean_token, ">H"),
    ):
        b = val.encode("utf-8")
        fields += struct.pack(fmt, len(b)) + b
    fields += sign_pub_comp
    if separate_ecdh:
        fields += ecdh_pub_comp
    if ca_ders:
        fields.append(len(ca_ders))
        for der in ca_ders:
            fields += struct.pack(">H", len(der)) + der
    payload_fields = bytes(fields)

    now_ts = int(time.time()) if issued_at is None else int(issued_at)
    if now_ts <= 0:
        raise ConfigError("issued_at 必须为正整数")
    expires_at = now_ts + ttl_seconds

    eph_priv = ec.generate_private_key(ec.SECP256R1())
    eph_pub_comp = p256_public_key_to_compressed(eph_priv.public_key())
    gcm_nonce = os.urandom(GCM_NONCE_LEN)

    header_base = (
        _MAGIC
        + bytes([_FORMAT_VERSION, _MSG_TYPE_RETURN_OFFER, base_flags])
        + phone_offer.session_nonce
        + struct.pack(">QQ", now_ts, expires_at)
        + eph_pub_comp
        + gcm_nonce
    )
    assert len(header_base) == RETURN_HEADER_LEN

    phone_sign_comp = spki_b64_to_compressed(phone_offer.phone_sign_pubkey)
    phone_ecdh_comp = spki_b64_to_compressed(phone_offer.phone_ecdh_pubkey)
    phone_ecdh_pub = p256_compressed_to_public_key(phone_ecdh_comp)

    sig_input = _build_return_signing_input(
        header=header_base,
        payload_fields=payload_fields,
        phone_sign_pub_comp=phone_sign_comp,
        phone_ecdh_pub_comp=phone_ecdh_comp,
    )
    sig_der = sign_priv.sign(sig_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig_der)
    raw_sig64 = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    plain_bytes = payload_fields + raw_sig64
    compressed_bytes = zlib.compress(plain_bytes, level=9)
    use_zlib = (len(compressed_bytes) < len(plain_bytes)) if force_compression is None else bool(force_compression)
    final_flags = (base_flags | FLAG_RETURN_ZLIB) if use_zlib else base_flags
    final_plain = compressed_bytes if use_zlib else plain_bytes

    final_header = bytearray(header_base)
    final_header[4] = final_flags
    final_header_bytes = bytes(final_header)

    shared_secret = eph_priv.exchange(ec.ECDH(), phone_ecdh_pub)
    aes_key = _derive_pairing_aes_key(
        shared_secret=shared_secret,
        gcm_nonce=gcm_nonce,
        session_nonce=phone_offer.session_nonce,
        phone_sign_pub_comp=phone_sign_comp,
        phone_ecdh_pub_comp=phone_ecdh_comp,
    )
    ct_with_tag = AESGCM(aes_key).encrypt(gcm_nonce, final_plain, final_header_bytes)
    packet = final_header_bytes + ct_with_tag
    qr_text = RETURN_QR_PREFIX + base45_encode(packet)
    offer_digest_hex = hashlib.sha256(packet).hexdigest()

    return IssuedReturnQr(
        qr_text=qr_text,
        binary_bytes=len(packet),
        plaintext_bytes=len(plain_bytes),
        compressed=use_zlib,
        offer_digest_hex=offer_digest_hex,
        session_short_id=phone_offer.session_short_id,
        issued_at=now_ts,
        expires_at=expires_at,
        relay_ws_url=ws_url,
        device_id=device_id,
        brain_id=brain_id,
        brain_sign_fingerprint=pubkey_short_fingerprint(sign_pub_b64),
        brain_ecdh_fingerprint=pubkey_short_fingerprint(ecdh_pub_b64),
        phone_sign_fingerprint=phone_offer.phone_sign_fingerprint,
        phone_ecdh_fingerprint=phone_offer.phone_ecdh_fingerprint,
        tls_ca_pinned=bool(ca_ders),
    )


def decrypt_return_qr_for_test(
    raw_qr_text: str,
    *,
    expected_session_nonce: bytes,
    phone_sign_pubkey: str,
    phone_ecdh_private_key: ec.EllipticCurvePrivateKey,
    now_sec: int | None = None,
) -> dict[str, Any]:
    """Reference Python decryptor matching Android PairingQrProtocol.decryptAndVerifyReturnOffer."""
    trimmed = raw_qr_text.strip()
    if not trimmed.startswith(RETURN_QR_PREFIX):
        raise ProtocolError("NOT_PAIRING_QR: missing WG1R prefix")
    packet = base45_decode(trimmed[len(RETURN_QR_PREFIX) :])
    if len(packet) < RETURN_HEADER_LEN + GCM_TAG_LEN + 1:
        raise ProtocolError("NOT_PAIRING_QR: packet too short")
    if packet[0:2] != _MAGIC or packet[2] != _FORMAT_VERSION or packet[3] != _MSG_TYPE_RETURN_OFFER:
        raise ProtocolError("NOT_PAIRING_QR: bad magic/version/type")

    flags = packet[4]
    session_nonce = packet[5 : 5 + SESSION_NONCE_LEN]
    if session_nonce != expected_session_nonce:
        raise ProtocolError("SESSION_NONCE_MISMATCH")

    issued_at, expires_at = struct.unpack(">QQ", packet[21:37])
    now_ts = int(time.time()) if now_sec is None else int(now_sec)
    if issued_at <= 0 or expires_at <= issued_at or (expires_at - issued_at) > MAX_RETURN_TTL_SECONDS:
        raise ProtocolError("RETURN_QR_EXPIRED: invalid window")
    if issued_at > now_ts + 30 or now_ts > expires_at + 15:
        raise ProtocolError("RETURN_QR_EXPIRED")

    header = packet[:RETURN_HEADER_LEN]
    eph_pub = p256_compressed_to_public_key(packet[37:70])
    gcm_nonce = packet[70:82]
    ct_with_tag = packet[82:]

    phone_sign_comp = spki_b64_to_compressed(phone_sign_pubkey)
    phone_ecdh_comp = p256_public_key_to_compressed(phone_ecdh_private_key.public_key())

    shared_secret = phone_ecdh_private_key.exchange(ec.ECDH(), eph_pub)
    aes_key = _derive_pairing_aes_key(
        shared_secret=shared_secret,
        gcm_nonce=gcm_nonce,
        session_nonce=session_nonce,
        phone_sign_pub_comp=phone_sign_comp,
        phone_ecdh_pub_comp=phone_ecdh_comp,
    )
    try:
        dec = AESGCM(aes_key).decrypt(gcm_nonce, ct_with_tag, header)
    except InvalidTag as exc:
        raise ProtocolError("CRYPTO_VERIFY_FAILED: aead_bad_tag") from exc

    if flags & FLAG_RETURN_ZLIB:
        decomp = zlib.decompressobj()
        plain = decomp.decompress(dec, MAX_DECOMPRESSED_BYTES + 1)
        if len(plain) > MAX_DECOMPRESSED_BYTES or not decomp.eof or decomp.unused_data:
            raise ProtocolError("CRYPTO_VERIFY_FAILED: bad zlib stream")
    else:
        plain = dec

    if len(plain) <= 64:
        raise ProtocolError("CRYPTO_VERIFY_FAILED: plaintext too short")
    payload_fields = plain[:-64]
    raw_sig64 = plain[-64:]

    idx = 0
    (relay_len,) = struct.unpack(">H", payload_fields[idx : idx + 2])
    idx += 2
    relay_url = payload_fields[idx : idx + relay_len].decode("utf-8")
    idx += relay_len

    device_len = payload_fields[idx]
    idx += 1
    device_id = payload_fields[idx : idx + device_len].decode("utf-8")
    idx += device_len

    brain_len = payload_fields[idx]
    idx += 1
    brain_id = payload_fields[idx : idx + brain_len].decode("utf-8")
    idx += brain_len

    (tok_len,) = struct.unpack(">H", payload_fields[idx : idx + 2])
    idx += 2
    device_token = payload_fields[idx : idx + tok_len].decode("utf-8")
    idx += tok_len

    brain_sign_comp = payload_fields[idx : idx + 33]
    idx += 33
    brain_sign_pub = p256_compressed_to_public_key(brain_sign_comp)
    brain_sign_b64 = public_key_to_spki_b64(brain_sign_pub)

    brain_ecdh_b64: str | None = None
    if flags & FLAG_RETURN_SEPARATE_ECDH:
        brain_ecdh_comp = payload_fields[idx : idx + 33]
        idx += 33
        brain_ecdh_b64 = compressed_to_spki_b64(brain_ecdh_comp)

    tls_ca_pem: str | None = None
    if flags & FLAG_RETURN_HAS_TLS_CA:
        cert_count = payload_fields[idx]
        idx += 1
        pems: list[str] = []
        for _ in range(cert_count):
            (clen,) = struct.unpack(">H", payload_fields[idx : idx + 2])
            idx += 2
            pems.append(_der_cert_to_pem(payload_fields[idx : idx + clen]))
            idx += clen
        tls_ca_pem = "\n".join(pems)

    if idx != len(payload_fields):
        raise ProtocolError("CRYPTO_VERIFY_FAILED: trailing bytes")

    sig_input = _build_return_signing_input(
        header=header,
        payload_fields=payload_fields,
        phone_sign_pub_comp=phone_sign_comp,
        phone_ecdh_pub_comp=phone_ecdh_comp,
    )
    r = int.from_bytes(raw_sig64[:32], "big")
    s = int.from_bytes(raw_sig64[32:], "big")
    try:
        brain_sign_pub.verify(encode_dss_signature(r, s), sig_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ProtocolError("CRYPTO_VERIFY_FAILED: bad brain signature") from exc

    out: dict[str, Any] = {
        "relay_url": relay_url,
        "device_id": device_id,
        "brain_id": brain_id,
        "device_token": device_token,
        "brain_sign_pubkey": brain_sign_b64,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "offer_digest_hex": hashlib.sha256(packet).hexdigest(),
    }
    if brain_ecdh_b64:
        out["brain_ecdh_pubkey"] = brain_ecdh_b64
    if tls_ca_pem:
        out["tls_ca_pem"] = tls_ca_pem
    return out


def register_phone_keys_in_brain_config(
    config_path: str | Path,
    *,
    phone_offer: PhoneQrOffer,
    confirmed_phone_fingerprint: str,
    device_id: str | None = None,
) -> Path:
    """Register confirmed phone public keys into a brain-client JSON config file atomically.

    Requires explicit `confirmed_phone_fingerprint`; preserves all other config fields intact.
    """
    verify_phone_fingerprint_confirmation(phone_offer, confirmed_phone_fingerprint)
    target = Path(config_path)
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ConfigError(f"配置文件顶层不是 JSON 对象: {target}")
    else:
        data = {}
        target.parent.mkdir(parents=True, exist_ok=True)

    data["phone_sign_pubkey"] = phone_offer.phone_sign_pubkey
    data["phone_ecdh_pubkey"] = phone_offer.phone_ecdh_pubkey
    if device_id:
        if not is_valid_safe_id(device_id, 1, 64):
            raise ConfigError(f"非法 device_id: {device_id!r}")
        data["device_id"] = device_id

    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target
