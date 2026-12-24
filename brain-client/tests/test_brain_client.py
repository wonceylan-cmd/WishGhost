"""Unit tests for phone-executor brain-client (all temp keys created in TemporaryDirectory)."""

from __future__ import annotations

import base64
import contextlib
import gzip
import io
import json
import ssl
import tempfile
import threading
import time
import unittest
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from brain_client.cli import main as cli_main
from brain_client.client import BrainClient
from brain_client.config import ClientConfig, MonotonicSeqStore, build_pairing_template
from brain_client.crypto import (
    MSG_TYPE_EVENT_NOTIFICATION,
    MSG_TYPE_EVENT_UI_CHANGED,
    MSG_TYPE_REQUEST,
    MSG_TYPE_RESPONSE,
    ReplayGuard,
    build_aad,
    build_envelope,
    check_private_key_permissions,
    generate_brain_keyset,
    load_private_key,
    load_public_key,
    open_envelope,
    public_key_to_spki_b64,
)
from brain_client.errors import (
    ActionNotAllowedError,
    ConfigError,
    ERR_BAD_SIGNATURE,
    ERR_DECRYPT_FAILED,
    ERR_ENVELOPE_EXPIRED,
    ERR_INVALID_TIMESTAMP,
    ERR_NOT_IMPLEMENTED_PHASE1,
    ERR_REPLAY_DETECTED,
    ProtocolError,
)
from brain_client.policy import evaluate_phase1_action


class SimulatedPhonePeer:
    """Simulates the Android Phone Executor side with separate sign & ECDH P-256 keys."""

    def __init__(
        self,
        *,
        device_id: str,
        brain_sender_id: str,
        brain_sign_pubkey: ec.EllipticCurvePublicKey,
        brain_ecdh_pubkey: ec.EllipticCurvePublicKey,
    ) -> None:
        self.device_id = device_id
        self.brain_sender_id = brain_sender_id
        self.brain_sign_pubkey = brain_sign_pubkey
        self.brain_ecdh_pubkey = brain_ecdh_pubkey
        self.sign_priv = ec.generate_private_key(ec.SECP256R1())
        self.ecdh_priv = ec.generate_private_key(ec.SECP256R1())
        self.replay_guard = ReplayGuard()

    @property
    def sign_pubkey_b64(self) -> str:
        return public_key_to_spki_b64(self.sign_priv.public_key())

    @property
    def ecdh_pubkey_b64(self) -> str:
        return public_key_to_spki_b64(self.ecdh_priv.public_key())

    def handle_request_envelope(
        self,
        req_envelope: dict,
        *,
        now: int | None = None,
        response_payload: dict | None = None,
        response_ttl: int = 60,
        sign_key_override: ec.EllipticCurvePrivateKey | None = None,
        recipient_ecdh_override: ec.EllipticCurvePublicKey | None = None,
    ) -> tuple[dict, dict]:
        meta, inner_req = open_envelope(
            req_envelope,
            expected_msg_type=MSG_TYPE_REQUEST,
            expected_sender_id=self.brain_sender_id,
            expected_recipient_id=self.device_id,
            sender_sign_pubkey=self.brain_sign_pubkey,
            recipient_ecdh_key=self.ecdh_priv,
            replay_guard=self.replay_guard,
            now=now,
        )

        if response_payload is None:
            if inner_req["action"] == "appops.query":
                response_payload = {
                    "ok": False,
                    "code": "ERR_SHIZUKU_INACTIVE",
                    "message": "Shizuku/AppOps is inactive in Phase 1",
                    "policy": {"local_requires_approval": True, "redacted_count": 0},
                    "data": {},
                }
            else:
                response_payload = {
                    "ok": True,
                    "code": "OK",
                    "message": "success",
                    "policy": {"local_requires_approval": False, "redacted_count": 1},
                    "data": {"echo_action": inner_req["action"], "params": inner_req["params"]},
                }

        resp_env = build_envelope(
            msg_type=MSG_TYPE_RESPONSE,
            task_id=meta["task_id"],
            seq=meta["seq"],
            sender_id=self.device_id,
            recipient_id=self.brain_sender_id,
            inner_payload=response_payload,
            sender_sign_key=sign_key_override or self.sign_priv,
            recipient_ecdh_pubkey=recipient_ecdh_override or self.brain_ecdh_pubkey,
            issued_at=now,
            ttl_seconds=response_ttl,
        )
        return inner_req, resp_env


class BrainClientCryptoAndProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="brain_client_test_")
        self.tmp = Path(self._tmpdir.name)
        self.keys_dir = self.tmp / "keys"
        self.keyset = generate_brain_keyset(
            self.keys_dir,
            sender_id="brain-main",
            device_id="phone-01",
            relay_url="https://relay.test.local:8443",
        )
        self.brain_sign_pub = load_public_key(self.keyset["brain_sign_pubkey"])
        self.brain_ecdh_pub = load_public_key(self.keyset["brain_ecdh_pubkey"])
        self.phone = SimulatedPhonePeer(
            device_id="phone-01",
            brain_sender_id="brain-main",
            brain_sign_pubkey=self.brain_sign_pub,
            brain_ecdh_pubkey=self.brain_ecdh_pub,
        )
        self.config = ClientConfig(
            relay_url="https://relay.test.local:8443",
            brain_token="test-brain-secret-token-never-print-0123456789",
            sender_id="brain-main",
            device_id="phone-01",
            brain_sign_key_path=self.keyset["brain_sign_key_path"],
            brain_ecdh_key_path=self.keyset["brain_ecdh_key_path"],
            phone_sign_pubkey=self.phone.sign_pubkey_b64,
            phone_ecdh_pubkey=self.phone.ecdh_pubkey_b64,
            seq_state_path=str(self.tmp / "seq.json"),
        )
        self.client = BrainClient(self.config, warn_key_permissions=False)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_encrypt_sign_roundtrip_and_phone_simulation(self) -> None:
        fixed_now = 1797336600
        req_env, decision = self.client.create_task_envelope(
            "ui.tree",
            {"max_depth": 8},
            ttl_seconds=60,
            now=fixed_now,
        )
        self.assertFalse(decision.requires_approval)
        self.assertEqual(req_env["v"], 1)
        self.assertEqual(req_env["msg_type"], MSG_TYPE_REQUEST)
        self.assertEqual(req_env["seq"], 1)
        self.assertEqual(req_env["issued_at"], fixed_now)
        self.assertEqual(req_env["expires_at"], fixed_now + 60)

        # Phone verifies signature, decrypts request, encrypts & signs response.
        inner_req, resp_env = self.phone.handle_request_envelope(req_env, now=fixed_now + 2)
        self.assertEqual(inner_req["action"], "ui.tree")
        self.assertEqual(inner_req["params"], {"max_depth": 8, "accept_encoding": "gzip"})
        self.assertFalse(inner_req["requires_approval"])

        # Brain verifies phone signature, checks task_id/seq/expiry, decrypts response.
        resp_meta, inner_resp = self.client.verify_and_decrypt_response(
            resp_env,
            expected_task_id=req_env["task_id"],
            expected_seq=req_env["seq"],
            now=fixed_now + 5,
        )
        self.assertEqual(resp_meta["task_id"], req_env["task_id"])
        self.assertTrue(inner_resp["ok"])
        self.assertEqual(inner_resp["code"], "OK")
        self.assertEqual(inner_resp["data"]["echo_action"], "ui.tree")

        # Replaying the exact same response must be rejected.
        with self.assertRaises(ProtocolError) as ctx:
            self.client.verify_and_decrypt_response(
                resp_env,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 6,
            )
        self.assertEqual(ctx.exception.code, ERR_REPLAY_DETECTED)

    def test_appops_query_allowed_and_expects_shizuku_inactive(self) -> None:
        fixed_now = 1797336700
        req_env, decision = self.client.create_task_envelope(
            "appops.query",
            {"package": "com.tencent.mm"},
            now=fixed_now,
        )
        self.assertTrue(decision.requires_approval)
        inner_req, resp_env = self.phone.handle_request_envelope(req_env, now=fixed_now + 1)
        self.assertTrue(inner_req["requires_approval"])

        _, inner_resp = self.client.verify_and_decrypt_response(
            resp_env,
            expected_task_id=req_env["task_id"],
            expected_seq=req_env["seq"],
            now=fixed_now + 2,
        )
        self.assertFalse(inner_resp["ok"])
        self.assertEqual(inner_resp["code"], "ERR_SHIZUKU_INACTIVE")

    def test_tampered_ciphertext_rejected(self) -> None:
        fixed_now = 1797336800
        req_env, _ = self.client.create_task_envelope("device.status", {}, now=fixed_now)
        _, resp_env = self.phone.handle_request_envelope(req_env, now=fixed_now + 1)

        # Case 1: Tamper ciphertext without re-signing -> rejected at signature check first.
        tampered = dict(resp_env)
        raw_ct = bytearray(base64.b64decode(tampered["ciphertext"]))
        raw_ct[0] ^= 0xFF
        tampered["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

        with self.assertRaises(ProtocolError) as ctx1:
            self.client.verify_and_decrypt_response(
                tampered,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx1.exception.code, ERR_BAD_SIGNATURE)

        # Case 2: Re-sign tampered ciphertext with phone's real signing key -> rejected at AES-GCM tag verification.
        aad_str = build_aad(
            v=tampered["v"],
            msg_type=tampered["msg_type"],
            task_id=tampered["task_id"],
            seq=tampered["seq"],
            sender_id=tampered["sender_id"],
            recipient_id=tampered["recipient_id"],
            issued_at=tampered["issued_at"],
            expires_at=tampered["expires_at"],
            ephemeral_pubkey=tampered["ephemeral_pubkey"],
            nonce=tampered["nonce"],
        )
        resigned_sig = self.phone.sign_priv.sign(
            f"{aad_str}\n{tampered['ciphertext']}".encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        tampered["signature"] = base64.b64encode(resigned_sig).decode("ascii")

        with self.assertRaises(ProtocolError) as ctx2:
            self.client.verify_and_decrypt_response(
                tampered,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx2.exception.code, ERR_DECRYPT_FAILED)

    def test_tampered_outer_fields_rejected(self) -> None:
        fixed_now = 1797336900
        req_env, _ = self.client.create_task_envelope("apps.list", {}, now=fixed_now)
        _, resp_env = self.phone.handle_request_envelope(req_env, now=fixed_now + 1)

        # Mutating expires_at breaks signature (and AAD).
        tampered_exp = dict(resp_env)
        tampered_exp["expires_at"] = resp_env["expires_at"] + 1
        with self.assertRaises(ProtocolError) as ctx_exp:
            self.client.verify_and_decrypt_response(
                tampered_exp,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx_exp.exception.code, ERR_BAD_SIGNATURE)

        # Mutating expires_at AND re-signing still fails AES-GCM AAD verification!
        aad_mut = build_aad(
            v=tampered_exp["v"],
            msg_type=tampered_exp["msg_type"],
            task_id=tampered_exp["task_id"],
            seq=tampered_exp["seq"],
            sender_id=tampered_exp["sender_id"],
            recipient_id=tampered_exp["recipient_id"],
            issued_at=tampered_exp["issued_at"],
            expires_at=tampered_exp["expires_at"],
            ephemeral_pubkey=tampered_exp["ephemeral_pubkey"],
            nonce=tampered_exp["nonce"],
        )
        resigned = self.phone.sign_priv.sign(
            f"{aad_mut}\n{tampered_exp['ciphertext']}".encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        tampered_exp["signature"] = base64.b64encode(resigned).decode("ascii")
        with self.assertRaises(ProtocolError) as ctx_aad:
            self.client.verify_and_decrypt_response(
                tampered_exp,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx_aad.exception.code, ERR_DECRYPT_FAILED)

        # Mutating seq breaks signature.
        tampered_seq = dict(resp_env)
        tampered_seq["seq"] = resp_env["seq"] + 99
        with self.assertRaises(ProtocolError) as ctx_seq:
            self.client.verify_and_decrypt_response(
                tampered_seq,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx_seq.exception.code, ERR_BAD_SIGNATURE)

    def test_expired_and_invalid_timestamp_rejected(self) -> None:
        fixed_now = 1797337000
        req_env, _ = self.client.create_task_envelope("app.foreground", {}, ttl_seconds=60, now=fixed_now)
        _, resp_env = self.phone.handle_request_envelope(req_env, now=fixed_now, response_ttl=60)

        # Past expires_at + MAX_CLOCK_SKEW (15s) -> ERR_ENVELOPE_EXPIRED
        with self.assertRaises(ProtocolError) as ctx_expired:
            self.client.verify_and_decrypt_response(
                resp_env,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 60 + 16,
            )
        self.assertEqual(ctx_expired.exception.code, ERR_ENVELOPE_EXPIRED)

        # Issued too far in the future (> now + 15s) -> ERR_INVALID_TIMESTAMP
        with self.assertRaises(ProtocolError) as ctx_future:
            self.client.verify_and_decrypt_response(
                resp_env,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now - 20,
            )
        self.assertEqual(ctx_future.exception.code, ERR_INVALID_TIMESTAMP)

    def test_wrong_public_key_rejected(self) -> None:
        fixed_now = 1797337100
        req_env, _ = self.client.create_task_envelope("device.status", {}, now=fixed_now)
        wrong_sign_priv = ec.generate_private_key(ec.SECP256R1())

        # Phone signs with wrong key -> brain rejects with ERR_BAD_SIGNATURE.
        _, resp_wrong_sig = self.phone.handle_request_envelope(
            req_env,
            now=fixed_now + 1,
            sign_key_override=wrong_sign_priv,
        )
        with self.assertRaises(ProtocolError) as ctx_sig:
            self.client.verify_and_decrypt_response(
                resp_wrong_sig,
                expected_task_id=req_env["task_id"],
                expected_seq=req_env["seq"],
                now=fixed_now + 2,
            )
        self.assertEqual(ctx_sig.exception.code, ERR_BAD_SIGNATURE)

        # Phone encrypts to wrong ECDH public key (still signs with valid phone sign key) -> ERR_DECRYPT_FAILED.
        req_env2, _ = self.client.create_task_envelope("device.status", {}, now=fixed_now + 3)
        wrong_ecdh_pub = ec.generate_private_key(ec.SECP256R1()).public_key()
        _, resp_wrong_ecdh = self.phone.handle_request_envelope(
            req_env2,
            now=fixed_now + 4,
            recipient_ecdh_override=wrong_ecdh_pub,
        )
        with self.assertRaises(ProtocolError) as ctx_dec:
            self.client.verify_and_decrypt_response(
                resp_wrong_ecdh,
                expected_task_id=req_env2["task_id"],
                expected_seq=req_env2["seq"],
                now=fixed_now + 5,
            )
        self.assertEqual(ctx_dec.exception.code, ERR_DECRYPT_FAILED)

    def test_phase1_whitelist_and_operation_actions_rejected(self) -> None:
        for allowed in (
            "ui.tree",
            "apps.list",
            "device.status",
            "app.foreground",
            "battery.stats",
            "privacy.audit_report",
        ):
            decision = evaluate_phase1_action(allowed)
            self.assertFalse(decision.requires_approval)

        appops = evaluate_phase1_action("appops.query")
        self.assertTrue(appops.requires_approval)
        self.assertEqual(appops.expected_degraded_code, "ERR_SHIZUKU_INACTIVE")

        forbidden_actions = (
            "ui.tap",
            "ui.input",
            "ui.swipe",
            "message.send",
            "file.delete",
            "app.install",
            "settings.modify",
            "shell.exec",
            "unknown.action",
        )
        for act in forbidden_actions:
            with self.assertRaises(ActionNotAllowedError) as ctx:
                self.client.create_task_envelope(act, {})
            self.assertEqual(ctx.exception.code, ERR_NOT_IMPLEMENTED_PHASE1)
            self.assertIn("第二阶段", str(ctx.exception))

        # Rejected actions must NOT advance seq!
        self.assertEqual(self.client._seq_store.current, 0)

    def test_seq_strictly_monotonic_in_memory_and_persisted(self) -> None:
        seq_file = self.tmp / "mono_seq.json"
        store1 = MonotonicSeqStore(seq_file)
        seqs = [store1.next_seq() for _ in range(5)]
        self.assertEqual(seqs, [1, 2, 3, 4, 5])

        # New instance reloading from the same state file continues monotonically.
        store2 = MonotonicSeqStore(seq_file)
        self.assertEqual(store2.next_seq(), 6)
        self.assertEqual(store2.next_seq(), 7)

        # Envelopes built by client also carry strictly increasing seq.
        env1, _ = self.client.create_task_envelope("device.status")
        env2, _ = self.client.create_task_envelope("app.foreground")
        env3, _ = self.client.create_task_envelope("apps.list")
        self.assertEqual([env1["seq"], env2["seq"], env3["seq"]], [1, 2, 3])

    def test_keygen_refuses_overwrite_and_checks_permissions(self) -> None:
        # Calling keygen again on the same directory must refuse to overwrite existing private keys.
        with self.assertRaises(FileExistsError):
            generate_brain_keyset(self.keys_dir)

        # Verify pairing template only contains placeholder tokens.
        pairing_path = Path(self.keyset["pairing_template_path"])
        pairing_data = json.loads(pairing_path.read_text(encoding="utf-8"))
        self.assertIn("REPLACE_WITH_", pairing_data["brain_token"])
        self.assertIn("REPLACE_WITH_", pairing_data["device_token"])
        self.assertEqual(pairing_data["brain_sign_pubkey"], self.keyset["brain_sign_pubkey"])

        # Permission warning check (simulate POSIX 0644 vs 0600 deterministically on any OS).
        sign_path = Path(self.keyset["brain_sign_key_path"])
        with warnings.catch_warnings(record=True) as caught_wide:
            warnings.simplefilter("always")
            warn_msg = check_private_key_permissions(sign_path, _stat_mode=0o100644, _os_name="posix")
            self.assertIsNotNone(warn_msg)
            self.assertTrue(any("chmod 600" in str(w.message) for w in caught_wide))

        with warnings.catch_warnings(record=True) as caught_strict:
            warnings.simplefilter("always")
            warn_msg_ok = check_private_key_permissions(sign_path, _stat_mode=0o100600, _os_name="posix")
            self.assertIsNone(warn_msg_ok)
            self.assertEqual(len(caught_strict), 0)

        # Also verify key reload succeeds.
        reloaded = load_private_key(sign_path, warn_permissions=False)
        self.assertEqual(
            public_key_to_spki_b64(reloaded.public_key()),
            self.keyset["brain_sign_pubkey"],
        )

    def test_token_never_printed_and_plaintext_http_blocked_by_default(self) -> None:
        secret = "ultra-secret-brain-token-998877665544332211"
        cfg = ClientConfig(
            relay_url="http://127.0.0.1:8080",
            brain_token=secret,
            device_id="phone-01",
            brain_sign_key_path=self.keyset["brain_sign_key_path"],
            phone_sign_pubkey=self.phone.sign_pubkey_b64,
            allow_insecure_http=False,
        )
        self.assertNotIn(secret, repr(cfg))
        self.assertNotIn(secret, str(cfg))
        with self.assertRaises(ConfigError):
            cfg.validate_relay_url()

        # Pairing template builder never leaks brain_token.
        tpl = build_pairing_template(
            brain_sign_key_path=self.keyset["brain_sign_key_path"],
            brain_ecdh_key_path=self.keyset["brain_ecdh_key_path"],
        )
        self.assertNotIn(secret, json.dumps(tpl))

    def test_verify_and_decrypt_notification_and_ui_changed_events(self) -> None:
        fixed_now = 1797337500
        notif_env = build_envelope(
            msg_type=MSG_TYPE_EVENT_NOTIFICATION,
            task_id="evt-notif-0001",
            seq=1,
            sender_id=self.phone.device_id,
            recipient_id=self.config.sender_id,
            inner_payload={
                "event": "notification",
                "package": "com.google.android.googlequicksearchbox",
                "title": "Gemini",
                "text": "Deep Research is ready",
                "postTime": 1797337500000,
                "isOngoing": False,
                "merged_count": 2,
            },
            sender_sign_key=self.phone.sign_priv,
            recipient_ecdh_pubkey=self.brain_ecdh_pub,
            issued_at=fixed_now,
            ttl_seconds=60,
        )
        meta, inner = self.client.verify_and_decrypt_event(notif_env, now=fixed_now + 2)
        self.assertEqual(meta["msg_type"], MSG_TYPE_EVENT_NOTIFICATION)
        self.assertEqual(inner["package"], "com.google.android.googlequicksearchbox")
        self.assertEqual(inner["title"], "Gemini")
        self.assertEqual(inner["text"], "Deep Research is ready")
        self.assertFalse(inner["isOngoing"])

        # Replaying the exact same notification event must be rejected
        with self.assertRaises(ProtocolError) as ctx:
            self.client.verify_and_decrypt_event(notif_env, now=fixed_now + 3)
        self.assertEqual(ctx.exception.code, ERR_REPLAY_DETECTED)

        # Backwards compatibility: event.ui_changed still decrypts via the same channel
        ui_env = build_envelope(
            msg_type=MSG_TYPE_EVENT_UI_CHANGED,
            task_id="evt-ui-0002",
            seq=2,
            sender_id=self.phone.device_id,
            recipient_id=self.config.sender_id,
            inner_payload={
                "event": "ui_changed",
                "display_id": 0,
                "package_name": "com.google.android.googlequicksearchbox",
                "event_types": ["window_state_changed"],
                "merged_count": 1,
                "first_event_ms": 1797337501000,
                "last_event_ms": 1797337501000,
            },
            sender_sign_key=self.phone.sign_priv,
            recipient_ecdh_pubkey=self.brain_ecdh_pub,
            issued_at=fixed_now + 1,
            ttl_seconds=60,
        )
        ui_meta, ui_inner = self.client.verify_and_decrypt_event(ui_env, now=fixed_now + 3)
        self.assertEqual(ui_meta["msg_type"], MSG_TYPE_EVENT_UI_CHANGED)
        self.assertEqual(ui_inner["package_name"], "com.google.android.googlequicksearchbox")


class BrainClientHTTPAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="brain_client_http_test_")
        self.tmp = Path(self._tmpdir.name)
        self.keys_dir = self.tmp / "keys"
        self.keyset = generate_brain_keyset(
            self.keys_dir,
            sender_id="brain-main",
            device_id="phone-01",
        )
        self.brain_token = "local-test-brain-token-0123456789abcdef"
        self.phone = SimulatedPhonePeer(
            device_id="phone-01",
            brain_sender_id="brain-main",
            brain_sign_pubkey=load_public_key(self.keyset["brain_sign_pubkey"]),
            brain_ecdh_pubkey=load_public_key(self.keyset["brain_ecdh_pubkey"]),
        )
        self._stored_responses: dict[str, bytes] = {}
        self._stored_events: list[dict] = []
        self._start_mock_relay()

        self.cfg_path = self.tmp / "client_config.json"
        self.cfg_path.write_text(
            json.dumps(
                {
                    "relay_url": f"http://127.0.0.1:{self.server.server_port}",
                    "brain_token": self.brain_token,
                    "sender_id": "brain-main",
                    "device_id": "phone-01",
                    "brain_sign_key_path": self.keyset["brain_sign_key_path"],
                    "brain_ecdh_key_path": self.keyset["brain_ecdh_key_path"],
                    "phone_sign_pubkey": self.phone.sign_pubkey_b64,
                    "phone_ecdh_pubkey": self.phone.ecdh_pubkey_b64,
                    "allow_insecure_http": True,
                    "seq_state_path": str(self.tmp / "seq_state.json"),
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmpdir.cleanup()

    def _start_mock_relay(self) -> None:
        test_case = self

        class MockRelayHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                return

            def _send_json(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._send_json(200, b'{"ok":true}')
                    return
                if self.path.startswith("/v1/events"):
                    if self.headers.get("Authorization") != f"Bearer {test_case.brain_token}":
                        self._send_json(401, b'{"ok":false,"code":"ERR_UNAUTHORIZED","message":"unauthorized"}')
                        return
                    drained = list(test_case._stored_events)
                    test_case._stored_events.clear()
                    body = json.dumps(drained, separators=(",", ":")).encode("utf-8")
                    self._send_json(200, body)
                    return
                if self.path.startswith("/v1/tasks/") and self.path.endswith("/response"):
                    if self.headers.get("Authorization") != f"Bearer {test_case.brain_token}":
                        self._send_json(401, b'{"ok":false,"code":"ERR_UNAUTHORIZED","message":"unauthorized"}')
                        return
                    task_id = self.path.split("/")[3]
                    payload = test_case._stored_responses.pop(task_id, None)
                    if payload is not None:
                        self._send_json(200, payload)
                    else:
                        self._send_json(404, b'{"ok":false,"code":"ERR_RELAY_TIMEOUT","message":"not found"}')
                    return
                self._send_json(404, b'{"ok":false,"code":"ERR_NOT_FOUND"}')

            def do_POST(self) -> None:
                if not self.path.startswith("/v1/tasks"):
                    self._send_json(404, b'{"ok":false}')
                    return
                if self.headers.get("Authorization") != f"Bearer {test_case.brain_token}":
                    self._send_json(401, b'{"ok":false,"code":"ERR_UNAUTHORIZED","message":"unauthorized"}')
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                req_env = json.loads(raw.decode("utf-8"))
                _, resp_env = test_case.phone.handle_request_envelope(req_env)
                resp_bytes = json.dumps(resp_env, separators=(",", ":")).encode("utf-8")
                if "wait_ms=0" in self.path:
                    test_case._stored_responses[req_env["task_id"]] = resp_bytes
                    pending = json.dumps(
                        {"status": "pending", "task_id": req_env["task_id"], "device_online": True}
                    ).encode("utf-8")
                    self._send_json(202, pending)
                    return
                self._send_json(200, resp_bytes)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockRelayHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def test_cli_health_submit_poll_and_token_not_printed(self) -> None:
        # 1. health
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(["health", "--config", str(self.cfg_path)])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue()), {"ok": True})
        self.assertNotIn(self.brain_token, stdout.getvalue() + stderr.getvalue())

        # 2. submit with wait_ms > 0 -> 200 completed + decrypted
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "submit",
                    "--config",
                    str(self.cfg_path),
                    "--action",
                    "device.status",
                    "--params",
                    '{"detail":true}',
                    "--wait-ms",
                    "5000",
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        out_json = json.loads(stdout.getvalue())
        self.assertEqual(out_json["status"], "completed")
        self.assertEqual(out_json["seq"], 1)
        self.assertTrue(out_json["response"]["ok"])
        self.assertEqual(out_json["response"]["data"]["echo_action"], "device.status")
        self.assertNotIn(self.brain_token, stdout.getvalue() + stderr.getvalue())

        # 3. submit with wait_ms=0 -> 202 pending, then poll -> 200 completed
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "submit",
                    "--config",
                    str(self.cfg_path),
                    "--action",
                    "appops.query",
                    "--wait-ms",
                    "0",
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        pending_out = json.loads(stdout.getvalue())
        self.assertEqual(pending_out["status"], "pending")
        self.assertEqual(pending_out["seq"], 2)

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "poll",
                    "--config",
                    str(self.cfg_path),
                    "--task-id",
                    pending_out["task_id"],
                    "--seq",
                    str(pending_out["seq"]),
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        poll_out = json.loads(stdout.getvalue())
        self.assertEqual(poll_out["status"], "completed")
        self.assertEqual(poll_out["response"]["code"], "ERR_SHIZUKU_INACTIVE")

        # 4. CLI rejects Phase 2 operation action directly
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "submit",
                    "--config",
                    str(self.cfg_path),
                    "--action",
                    "ui.tap",
                    "--params",
                    '{"x":10,"y":20}',
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn(ERR_NOT_IMPLEMENTED_PHASE1, stderr.getvalue())
        self.assertIn("第二阶段", stderr.getvalue())
        self.assertNotIn(self.brain_token, stdout.getvalue() + stderr.getvalue())

        # 5. CLI pairing subcommand outputs placeholder template without real token
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(["pairing", "--config", str(self.cfg_path)])
        self.assertEqual(rc, 0, stderr.getvalue())
        pairing_out = json.loads(stdout.getvalue())
        self.assertIn("REPLACE_WITH_", pairing_out["brain_token"])
        self.assertNotIn(self.brain_token, stdout.getvalue())

        # 6. CLI keygen generates keys into explicit --out-dir and refuses overwrite
        cli_keys_dir = self.tmp / "cli_keygen_out"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(["keygen", "--out-dir", str(cli_keys_dir)])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertTrue((cli_keys_dir / "brain_sign.pem").is_file())
        self.assertTrue((cli_keys_dir / "pairing-template.json").is_file())

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(["keygen", "--out-dir", str(cli_keys_dir)])
        self.assertEqual(rc, 1)
        self.assertIn("拒绝覆盖", stderr.getvalue())

    def test_ssl_context_defaults_and_custom_ca_mtls_validation(self) -> None:
        cfg = ClientConfig(
            relay_url="https://relay.test.local:8443",
            brain_token="test-brain-secret-token-0123456789abcdef",
            device_id="phone-01",
            brain_sign_key_path=self.keyset["brain_sign_key_path"],
            phone_sign_pubkey=self.phone.sign_pubkey_b64,
        )
        client = BrainClient(cfg, warn_key_permissions=False)
        ctx = client.build_ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

        # Missing custom CA file fails loudly.
        cfg.tls_ca_file = str(self.tmp / "nonexistent-ca.pem")
        with self.assertRaises(ConfigError):
            client.build_ssl_context()

    def test_cli_events_receives_and_filters_notification_and_ui_changed(self) -> None:
        now = int(time.time())
        ui_env = build_envelope(
            msg_type=MSG_TYPE_EVENT_UI_CHANGED,
            task_id="evt-ui-http-0001",
            seq=1,
            sender_id=self.phone.device_id,
            recipient_id="brain-main",
            inner_payload={
                "event": "ui_changed",
                "display_id": 0,
                "package_name": "com.example.reader",
                "event_types": ["window_content_changed"],
                "merged_count": 1,
                "first_event_ms": now * 1000,
                "last_event_ms": now * 1000,
            },
            sender_sign_key=self.phone.sign_priv,
            recipient_ecdh_pubkey=load_public_key(self.keyset["brain_ecdh_pubkey"]),
            issued_at=now,
            ttl_seconds=60,
        )
        notif_env = build_envelope(
            msg_type=MSG_TYPE_EVENT_NOTIFICATION,
            task_id="evt-notif-http-0002",
            seq=2,
            sender_id=self.phone.device_id,
            recipient_id="brain-main",
            inner_payload={
                "event": "notification",
                "package": "com.google.android.googlequicksearchbox",
                "title": "Gemini",
                "text": "Done generating response",
                "postTime": now * 1000,
                "isOngoing": False,
                "merged_count": 1,
            },
            sender_sign_key=self.phone.sign_priv,
            recipient_ecdh_pubkey=load_public_key(self.keyset["brain_ecdh_pubkey"]),
            issued_at=now,
            ttl_seconds=60,
        )
        self._stored_events.extend([ui_env, notif_env])

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "events",
                    "--config",
                    str(self.cfg_path),
                    "--wait-ms",
                    "0",
                    "--event-type",
                    MSG_TYPE_EVENT_NOTIFICATION,
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        events_out = json.loads(stdout.getvalue())
        self.assertEqual(len(events_out), 1)
        self.assertEqual(events_out[0]["msg_type"], MSG_TYPE_EVENT_NOTIFICATION)
        self.assertEqual(events_out[0]["payload"]["package"], "com.google.android.googlequicksearchbox")
        self.assertEqual(events_out[0]["payload"]["title"], "Gemini")
        self.assertFalse(events_out[0]["payload"]["isOngoing"])

    def test_ui_tree_diff_and_ref_helpers(self) -> None:
        from brain_client import (
            ERR_REF_EXPIRED,
            ERR_SCREEN_CHANGED,
            build_tap_by_ref_params,
            build_ui_tree_params,
            parse_ui_tree_data,
        )

        self.assertEqual(ERR_SCREEN_CHANGED, "ERR_SCREEN_CHANGED")
        self.assertEqual(ERR_REF_EXPIRED, "ERR_REF_EXPIRED")

        tree_params = build_ui_tree_params(
            max_nodes=400,
            since_fingerprint="fp_0123456789abcdef",
            diff=True,
            display_id=2,
        )
        self.assertEqual(
            tree_params,
            {
                "display_id": 2,
                "max_nodes": 400,
                "since_fingerprint": "fp_0123456789abcdef",
                "diff": True,
            },
        )

        tap_params = build_tap_by_ref_params(
            "e_a1b2c3d4",
            fingerprint="fp_0123456789abcdef",
            display_id=2,
        )
        self.assertEqual(
            tap_params,
            {
                "ref": "e_a1b2c3d4",
                "fingerprint": "fp_0123456789abcdef",
                "display_id": 2,
            },
        )

        unchanged = parse_ui_tree_data(
            {
                "unchanged": True,
                "diff_mode": "unchanged",
                "fingerprint": "fp_0123456789abcdef",
                "previous_fingerprint": "fp_0123456789abcdef",
                "node_count": 10,
                "ref_count": 4,
            }
        )
        self.assertTrue(unchanged.unchanged)
        self.assertEqual(unchanged.diff_mode, "unchanged")

        delta = parse_ui_tree_data(
            {
                "unchanged": False,
                "diff_mode": "delta",
                "fingerprint": "fp_fedcba9876543210",
                "previous_fingerprint": "fp_0123456789abcdef",
                "diff": {
                    "added_count": 1,
                    "removed_count": 0,
                    "changed_count": 1,
                    "added": [{"ref": "e_11112222", "text": "新增"}],
                    "removed": [],
                    "changed": [{"ref": "e_33334444", "node": {"ref": "e_33334444", "text": "已变"}, "changed_fields": ["text"]}],
                },
            }
        )
        self.assertFalse(delta.unchanged)
        self.assertEqual(delta.diff_mode, "delta")
        refs = delta.refs_map()
        self.assertEqual(refs["e_11112222"]["text"], "新增")
        self.assertEqual(refs["e_33334444"]["text"], "已变")

    def test_guarded_program_helpers_and_policy(self) -> None:
        from brain_client import (
            ERR_EXPECT_FAILED,
            ERR_MISSING_PARAM,
            ERR_PROGRAM_NOT_FOUND,
            PROGRAM_ACTIONS,
            build_program_delete_params,
            build_program_run_params,
            build_program_save_params,
            evaluate_action,
        )

        self.assertEqual(ERR_PROGRAM_NOT_FOUND, "ERR_PROGRAM_NOT_FOUND")
        self.assertEqual(ERR_EXPECT_FAILED, "ERR_EXPECT_FAILED")
        self.assertEqual(ERR_MISSING_PARAM, "ERR_MISSING_PARAM")
        self.assertEqual(
            PROGRAM_ACTIONS,
            frozenset({"program.save", "program.list", "program.run", "program.delete"}),
        )

        for act in PROGRAM_ACTIONS:
            with self.assertRaises(ActionNotAllowedError):
                evaluate_action(act, allow_program=False)
            dec = evaluate_action(act, allow_program=True)
            self.assertEqual(dec.action, act)
            self.assertFalse(dec.requires_approval)

        prog = {"name": "demo", "steps": [{"action": "ui.back"}]}
        self.assertEqual(build_program_save_params(prog), {"program": prog})
        self.assertEqual(
            build_program_run_params(name="demo", args={"q": "hi"}),
            {"name": "demo", "args": {"q": "hi"}},
        )
        self.assertEqual(
            build_program_run_params(program=prog, save_on_success=True),
            {"program": prog, "save_on_success": True},
        )
        self.assertEqual(build_program_delete_params("demo"), {"name": "demo"})

    def test_handoff_event_and_resume_helpers(self) -> None:
        from brain_client import (
            ALLOWED_EVENT_MSG_TYPES,
            ERR_HANDOFF_TIMEOUT,
            HANDOFF_ACTIONS,
            MSG_TYPE_EVENT_HANDOFF,
            build_handoff_resume_params,
            evaluate_action,
        )

        self.assertEqual(MSG_TYPE_EVENT_HANDOFF, "event.handoff")
        self.assertIn(MSG_TYPE_EVENT_HANDOFF, ALLOWED_EVENT_MSG_TYPES)
        self.assertEqual(ERR_HANDOFF_TIMEOUT, "ERR_HANDOFF_TIMEOUT")
        self.assertEqual(HANDOFF_ACTIONS, frozenset({"handoff.resume"}))

        with self.assertRaises(ActionNotAllowedError):
            evaluate_action("handoff.resume", allow_handoff=False)
        dec = evaluate_action("handoff.resume", allow_handoff=True)
        self.assertEqual(dec.action, "handoff.resume")
        self.assertFalse(dec.requires_approval)

        self.assertEqual(build_handoff_resume_params(), {})
        self.assertEqual(build_handoff_resume_params("ho-123456"), {"handoff_id": "ho-123456"})

        now = int(time.time())
        handoff_env = build_envelope(
            msg_type=MSG_TYPE_EVENT_HANDOFF,
            task_id="evt-ho-test-0001",
            seq=10,
            sender_id=self.phone.device_id,
            recipient_id="brain-main",
            inner_payload={
                "event": "handoff",
                "handoff_id": "ho-123456",
                "task_id": "task-login-01",
                "package_name": "com.example.forum",
                "reason": "password_input",
                "timeout_sec": 180,
                "display_id": 0,
                "from_virtual_display": False,
                "brought_to_main_display": False,
            },
            sender_sign_key=self.phone.sign_priv,
            recipient_ecdh_pubkey=load_public_key(self.keyset["brain_ecdh_pubkey"]),
            issued_at=now,
            ttl_seconds=60,
        )
        self._stored_events.append(handoff_env)

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "events",
                    "--config",
                    str(self.cfg_path),
                    "--wait-ms",
                    "0",
                    "--event-type",
                    MSG_TYPE_EVENT_HANDOFF,
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        events_out = json.loads(stdout.getvalue())
        self.assertEqual(len(events_out), 1)
        self.assertEqual(events_out[0]["msg_type"], MSG_TYPE_EVENT_HANDOFF)
        self.assertEqual(events_out[0]["payload"]["handoff_id"], "ho-123456")
        self.assertEqual(events_out[0]["payload"]["reason"], "password_input")

    def test_ocr_fallback_and_tap_helpers(self) -> None:
        from brain_client import (
            ERR_OCR_AMBIGUOUS_MATCH,
            ERR_OCR_UNAVAILABLE,
            build_tap_text_ocr_params,
            build_tap_with_source_params,
            build_ui_tree_params,
            parse_ui_tree_data,
        )

        self.assertEqual(ERR_OCR_AMBIGUOUS_MATCH, "ERR_OCR_AMBIGUOUS_MATCH")
        self.assertEqual(ERR_OCR_UNAVAILABLE, "ERR_OCR_UNAVAILABLE")

        self.assertEqual(
            build_ui_tree_params(display_id=2, force_ocr=True),
            {"display_id": 2, "force_ocr": True},
        )
        self.assertEqual(
            build_tap_text_ocr_params("开始探索", display_id=2),
            {"text": "开始探索", "display_id": 2},
        )
        self.assertEqual(
            build_tap_with_source_params("设置", source="ocr"),
            {"text": "设置", "source": "ocr"},
        )

        parsed = parse_ui_tree_data(
            {
                "fingerprint": "fp_0123456789abcdef",
                "unchanged": False,
                "diff_mode": "full",
                "node_count": 1,
                "ref_count": 0,
                "ocr_triggered": True,
                "ocr_trigger_reason": "sparse_tree",
                "ocr_engine": "mlkit-chinese-ondevice",
                "ocr_block_count": 1,
                "ocr_blocks": [
                    {
                        "text": "开始探索",
                        "source": "ocr",
                        "bounds": {"left": 100, "top": 200, "right": 300, "bottom": 260},
                        "normalized_bounds": {"left": 0.0926, "top": 0.1042, "right": 0.2778, "bottom": 0.1354},
                        "redacted": False,
                    }
                ],
            }
        )
        self.assertTrue(parsed.ocr_triggered)
        self.assertEqual(parsed.ocr_trigger_reason, "sparse_tree")
        self.assertEqual(parsed.ocr_engine, "mlkit-chinese-ondevice")
        self.assertEqual(parsed.ocr_block_count, 1)
        self.assertEqual(len(parsed.ocr_blocks), 1)
        self.assertEqual(parsed.ocr_blocks[0]["source"], "ocr")

    def test_dhizuku_app_management_actions_policy(self) -> None:
        from brain_client.policy import PHASE2_OPERATION_ACTIONS, evaluate_action

        for act in ("app.freeze", "app.unfreeze", "app.hide", "app.unhide"):
            self.assertIn(act, PHASE2_OPERATION_ACTIONS)
            with self.assertRaises(ActionNotAllowedError):
                evaluate_action(act, allow_operations=False)
            dec = evaluate_action(act, allow_operations=True)
            self.assertEqual(dec.action, act)
            self.assertFalse(dec.requires_approval)

    def test_tree_gzip_negotiation_decompression_logging_and_debug_plaintext_switch(self) -> None:
        from brain_client.client import MAX_DECOMPRESSED_TREE_BYTES, parse_ui_tree_data

        client = BrainClient(ClientConfig.load(self.cfg_path), warn_key_permissions=False)
        fixed_now = 1797338000
        # 1. BrainClient automatically declares accept_encoding="gzip" for ui.tree / display.tree,
        #    and leaves non-tree actions (device.status) untouched.
        req_tree, _ = client.create_task_envelope("ui.tree", {"max_nodes": 100}, now=fixed_now)
        inner_req_tree, _ = self.phone.handle_request_envelope(req_tree, now=fixed_now + 1)
        self.assertEqual(inner_req_tree["params"]["accept_encoding"], "gzip")
        self.assertEqual(inner_req_tree["params"]["max_nodes"], 100)

        req_vd, _ = client.create_task_envelope(
            "display.tree", {"display_id": 2}, allow_virtual_display=True, now=fixed_now + 2
        )
        inner_req_vd, _ = self.phone.handle_request_envelope(req_vd, now=fixed_now + 3)
        self.assertEqual(inner_req_vd["params"]["accept_encoding"], "gzip")

        req_status, _ = client.create_task_envelope("device.status", {}, now=fixed_now + 4)
        inner_req_status, _ = self.phone.handle_request_envelope(req_status, now=fixed_now + 5)
        self.assertNotIn("accept_encoding", inner_req_status["params"])

        # 2. Compressed gzip level-1 response is decrypted, decompressed, logged, and restored
        pruned_tree = {
            "diff_mode": "full",
            "fingerprint": "fp_abcdef0123456789",
            "package_name": "com.example.shop",
            "node_count": 2,
            "ref_count": 1,
            "snapshot_ts_ms": 1797338000000,
            "nodes": [
                {
                    "index": 0,
                    "parent_index": -1,
                    "class_name": "FrameLayout",
                    "bounds": {"left": 0, "top": 0, "right": 1080, "bottom": 2400},
                },
                {
                    "index": 1,
                    "parent_index": 0,
                    "class_name": "Button",
                    "view_id": "com.example.shop:id/buy",
                    "text": "立即购买",
                    "bounds": {"left": 100, "top": 200, "right": 400, "bottom": 280},
                    "clickable": True,
                    "ref": "e_12345678",
                },
            ],
        }
        raw_json_bytes = json.dumps(pruned_tree, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        gz_bytes = gzip.compress(raw_json_bytes, compresslevel=1)
        gz_b64 = base64.b64encode(gz_bytes).decode("ascii")

        req_gz, _ = client.create_task_envelope("ui.tree", {}, now=fixed_now + 6)
        _, resp_gz = self.phone.handle_request_envelope(
            req_gz,
            now=fixed_now + 7,
            response_payload={
                "ok": True,
                "code": "OK",
                "message": "success",
                "policy": {"local_requires_approval": False, "redacted_count": 0},
                "data": {
                    "encoding": "gzip",
                    "compression_level": 1,
                    "pruned": True,
                    "raw_bytes": len(raw_json_bytes),
                    "compressed_bytes": len(gz_bytes),
                    "payload_base64": gz_b64,
                    "fingerprint": "fp_abcdef0123456789",
                    "node_count": 2,
                    "truncated": False,
                },
            },
        )

        with self.assertLogs("brain_client", level="INFO") as logs:
            meta, inner_resp = client.verify_and_decrypt_response(
                resp_gz,
                expected_task_id=req_gz["task_id"],
                expected_seq=req_gz["seq"],
                now=fixed_now + 8,
            )
        self.assertTrue(any("Decompressed tree response: encoding=gzip" in line for line in logs.output))
        self.assertEqual(inner_resp["data"], pruned_tree)
        self.assertEqual(meta["compression"]["encoding"], "gzip")
        self.assertEqual(meta["compression"]["compressed_bytes"], len(gz_bytes))
        self.assertEqual(meta["compression"]["decompressed_bytes"], len(raw_json_bytes))

        parsed = parse_ui_tree_data(inner_resp["data"])
        self.assertEqual(parsed.node_count, 2)
        self.assertEqual(parsed.refs_map()["e_12345678"]["text"], "立即购买")

        # 3. Debug plaintext switch (config, env, and CLI --plaintext-tree) omits accept_encoding
        plain_cfg = ClientConfig.load(
            self.cfg_path,
            env={"BRAIN_DEBUG_PLAINTEXT_TREE": "true"},
        )
        self.assertTrue(plain_cfg.debug_plaintext_tree)
        plain_client = BrainClient(plain_cfg, warn_key_permissions=False)
        req_plain, _ = plain_client.create_task_envelope("ui.tree", {}, now=fixed_now + 9)
        inner_plain, _ = self.phone.handle_request_envelope(req_plain, now=fixed_now + 10)
        self.assertNotIn("accept_encoding", inner_plain["params"])

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cli_main(
                [
                    "submit",
                    "--config",
                    str(self.cfg_path),
                    "--action",
                    "ui.tree",
                    "--plaintext-tree",
                    "--wait-ms",
                    "5000",
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        cli_out = json.loads(stdout.getvalue())
        self.assertNotIn("accept_encoding", cli_out["response"]["data"]["params"])

        # 4. Reject corrupt gzip stream & oversized gzip bomb
        req_bad, _ = client.create_task_envelope("ui.tree", {}, now=fixed_now + 11)
        _, resp_bad = self.phone.handle_request_envelope(
            req_bad,
            now=fixed_now + 12,
            response_payload={
                "ok": True,
                "code": "OK",
                "message": "success",
                "policy": {"local_requires_approval": False, "redacted_count": 0},
                "data": {"encoding": "gzip", "payload_base64": base64.b64encode(b"not-gzip").decode("ascii")},
            },
        )
        with self.assertRaises(ProtocolError):
            client.verify_and_decrypt_response(
                resp_bad,
                expected_task_id=req_bad["task_id"],
                expected_seq=req_bad["seq"],
                now=fixed_now + 13,
            )

        bomb_gz = gzip.compress(b"A" * (MAX_DECOMPRESSED_TREE_BYTES + 128), compresslevel=1)
        req_bomb, _ = client.create_task_envelope("ui.tree", {}, now=fixed_now + 14)
        _, resp_bomb = self.phone.handle_request_envelope(
            req_bomb,
            now=fixed_now + 15,
            response_payload={
                "ok": True,
                "code": "OK",
                "message": "success",
                "policy": {"local_requires_approval": False, "redacted_count": 0},
                "data": {"encoding": "gzip", "payload_base64": base64.b64encode(bomb_gz).decode("ascii")},
            },
        )
        with self.assertRaises(ProtocolError):
            client.verify_and_decrypt_response(
                resp_bomb,
                expected_task_id=req_bomb["task_id"],
                expected_seq=req_bomb["seq"],
                now=fixed_now + 16,
            )

    def test_device_wake_policy_params_and_tree_fallback_source_parsing(self) -> None:
        from brain_client.client import build_device_wake_params, parse_ui_tree_data
        from brain_client.policy import PHASE2_OPERATION_ACTIONS, evaluate_action

        self.assertIn("device.wake", PHASE2_OPERATION_ACTIONS)
        with self.assertRaises(ActionNotAllowedError):
            evaluate_action("device.wake", allow_operations=False)
        dec = evaluate_action("device.wake", allow_operations=True)
        self.assertEqual(dec.action, "device.wake")
        self.assertFalse(dec.requires_approval)

        self.assertEqual(build_device_wake_params(), {})
        self.assertEqual(
            build_device_wake_params(reason="miui_wake", method="KEYCODE_WAKEUP", force=True),
            {"reason": "miui_wake", "method": "keycode_wakeup", "force": True},
        )
        with self.assertRaises(ProtocolError):
            build_device_wake_params(method="power_toggle")
        with self.assertRaises(ProtocolError):
            build_device_wake_params(force="true")  # type: ignore[arg-type]

        parsed_fb = parse_ui_tree_data(
            {
                "fingerprint": "fp_xhs_001",
                "diff_mode": "full",
                "package_name": "com.xingin.xhs",
                "source": "uiautomation_fallback",
                "node_count": 1,
                "nodes": [],
            }
        )
        self.assertEqual(parsed_fb.source, "uiautomation_fallback")
        parsed_normal = parse_ui_tree_data({"fingerprint": "fp_xhs_002", "diff_mode": "full", "nodes": []})
        self.assertIsNone(parsed_normal.source)


if __name__ == "__main__":
    unittest.main()
