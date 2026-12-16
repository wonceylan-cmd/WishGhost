"""Offline unit tests for brain-client `pair` payload generation and `checkup` / `self-check`."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

from brain_client.checkup import (
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    run_checkup,
)
from brain_client.cli import main as cli_main
from brain_client.client import TaskResult
from brain_client.config import ClientConfig
from brain_client.crypto import generate_brain_keyset, public_key_to_spki_b64
from brain_client.errors import ConfigError, RelayHTTPError
from brain_client.pairing import (
    DEFAULT_DEVICE_TOKEN_PLACEHOLDER,
    build_android_pairing_payload,
    derive_ws_relay_url,
    generate_device_token,
    pubkey_short_fingerprint,
    render_pairing_payload,
)


def _make_fake_phone_pubkeys() -> tuple[str, str]:
    sign_priv = ec.generate_private_key(ec.SECP256R1())
    ecdh_priv = ec.generate_private_key(ec.SECP256R1())
    return (
        public_key_to_spki_b64(sign_priv.public_key()),
        public_key_to_spki_b64(ecdh_priv.public_key()),
    )


class TestPairingPayload(unittest.TestCase):
    def test_derive_ws_relay_url_converts_https_and_wss(self) -> None:
        self.assertEqual(
            derive_ws_relay_url("https://relay.example.com:8443"),
            "wss://relay.example.com:8443/v1/ws",
        )
        self.assertEqual(
            derive_ws_relay_url("https://relay.example.com:8443/"),
            "wss://relay.example.com:8443/v1/ws",
        )
        self.assertEqual(
            derive_ws_relay_url("wss://relay.example.com:8443/v1/ws"),
            "wss://relay.example.com:8443/v1/ws",
        )
        self.assertEqual(
            derive_ws_relay_url("https://relay.example.com/proxy"),
            "wss://relay.example.com/proxy/v1/ws",
        )

    def test_derive_ws_relay_url_rejects_plaintext(self) -> None:
        with self.assertRaises(ConfigError):
            derive_ws_relay_url("http://relay.example.com:8080")
        with self.assertRaises(ConfigError):
            derive_ws_relay_url("ws://relay.example.com:8080/v1/ws")

    def test_build_android_pairing_payload_matches_android_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-test-01")
            ca_file = Path(tmp) / "ca.crt"
            ca_file.write_text(
                "-----BEGIN CERTIFICATE-----\nMIIBFAKECERT\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            token = generate_device_token(24)
            payload, meta = build_android_pairing_payload(
                brain_sign_key_path=keys["brain_sign_key_path"],
                brain_ecdh_key_path=keys["brain_ecdh_key_path"],
                relay_url="https://relay.example.com:8443",
                device_id="phone-test-01",
                brain_id="brain-main",
                device_token=token,
                tls_ca_file=ca_file,
            )

            self.assertEqual(payload["relay_url"], "wss://relay.example.com:8443/v1/ws")
            self.assertEqual(payload["device_id"], "phone-test-01")
            self.assertEqual(payload["brain_id"], "brain-main")
            self.assertEqual(payload["device_token"], token)
            self.assertEqual(payload["brain_sign_pubkey"], keys["brain_sign_pubkey"])
            self.assertEqual(payload["brain_ecdh_pubkey"], keys["brain_ecdh_pubkey"])
            self.assertIn("-----BEGIN CERTIFICATE-----", payload["tls_ca_pem"])
            # Must NEVER include brain_token in Android pairing payload
            self.assertNotIn("brain_token", payload)

            expected_fp = hashlib.sha256(
                base64.b64decode(keys["brain_sign_pubkey"])
            ).hexdigest()[:12]
            self.assertEqual(meta["brain_sign_fingerprint"], expected_fp)
            self.assertEqual(pubkey_short_fingerprint(keys["brain_sign_pubkey"]), expected_fp)
            self.assertTrue(meta["contains_real_device_token"])
            self.assertTrue(meta["tls_ca_pinned"])

            compact = render_pairing_payload(payload, compact=True)
            self.assertNotIn("\n", compact)
            self.assertEqual(json.loads(compact), payload)

    def test_cli_pair_writes_file_without_echoing_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-test-01")
            out_file = Path(tmp) / "android-pairing.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "pair",
                        "--brain-sign-key",
                        keys["brain_sign_key_path"],
                        "--brain-ecdh-key",
                        keys["brain_ecdh_key_path"],
                        "--relay-url",
                        "https://relay.example.com:8443",
                        "--device-id",
                        "phone-test-01",
                        "--generate-device-token",
                        "--format",
                        "qr-compact",
                        "--out",
                        str(out_file),
                    ]
                )
            self.assertEqual(rc, 0)
            stdout_meta = json.loads(buf.getvalue())
            self.assertTrue(stdout_meta["contains_real_device_token"])
            self.assertNotIn("device_token", stdout_meta)

            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["relay_url"], "wss://relay.example.com:8443/v1/ws")
            self.assertNotEqual(written["device_token"], DEFAULT_DEVICE_TOKEN_PLACEHOLDER)
            self.assertGreaterEqual(len(written["device_token"]), 64)


class TestCheckup(unittest.TestCase):
    def _build_valid_config(self, tmp: str) -> ClientConfig:
        keys = generate_brain_keyset(tmp, sender_id="brain-main", device_id="phone-test-01")
        phone_sign, phone_ecdh = _make_fake_phone_pubkeys()
        return ClientConfig(
            relay_url="https://relay.internal.test:8443",
            brain_token="a" * 48,
            sender_id="brain-main",
            device_id="phone-test-01",
            brain_sign_key_path=keys["brain_sign_key_path"],
            brain_ecdh_key_path=keys["brain_ecdh_key_path"],
            phone_sign_pubkey=phone_sign,
            phone_ecdh_pubkey=phone_ecdh,
        )

    def test_checkup_placeholders_fail_with_exit_code_1(self) -> None:
        cfg = ClientConfig(
            relay_url="https://relay.example.com:8443",
            brain_token="REPLACE_WITH_BRAIN_TOKEN_MIN_24_CHARS",
            sender_id="brain-main",
            device_id="YOUR_DEVICE_ID",
            brain_sign_key_path="",
            phone_sign_pubkey="REPLACE_WITH_PHONE_SIGN_PUBKEY_SPKI_B64",
        )
        report = run_checkup(cfg, offline=True)
        self.assertFalse(report.ok)
        self.assertEqual(report.exit_code, 1)
        by_name = {c.name: c for c in report.checks}
        self.assertEqual(by_name["config_placeholders"].status, STATUS_FAIL)
        self.assertEqual(by_name["brain_keys"].status, STATUS_FAIL)
        self.assertEqual(by_name["phone_pubkeys"].status, STATUS_FAIL)
        self.assertEqual(by_name["relay_health"].status, STATUS_SKIP)
        self.assertTrue(by_name["config_placeholders"].hint)

    def test_checkup_offline_valid_config_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            report = run_checkup(
                cfg,
                offline=True,
                _os_name="posix",
                _stat_mode_fn=lambda _: 0o100600,
            )
            self.assertTrue(report.ok)
            self.assertEqual(report.exit_code, 0)
            by_name = {c.name: c for c in report.checks}
            self.assertEqual(by_name["config_placeholders"].status, STATUS_PASS)
            self.assertEqual(by_name["brain_keys"].status, STATUS_PASS)
            self.assertEqual(by_name["phone_pubkeys"].status, STATUS_PASS)
            self.assertEqual(by_name["tls_files"].status, STATUS_SKIP)
            self.assertEqual(by_name["relay_health"].status, STATUS_SKIP)
            self.assertEqual(by_name["device_status"].status, STATUS_SKIP)

    def test_checkup_detects_permissive_posix_key_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            report = run_checkup(
                cfg,
                offline=True,
                _os_name="posix",
                _stat_mode_fn=lambda _: 0o100644,
            )
            self.assertEqual(report.exit_code, 1)
            by_name = {c.name: c for c in report.checks}
            self.assertEqual(by_name["brain_keys"].status, STATUS_FAIL)
            self.assertIn("chmod 600", by_name["brain_keys"].hint)

    def test_checkup_mocked_online_all_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            fake_client = mock.MagicMock()
            fake_client.health.return_value = {"ok": True}
            fake_client.submit.return_value = TaskResult(
                status="completed",
                task_id="task-12345678",
                seq=1,
                action="device.status",
                response={
                    "ok": True,
                    "code": "OK",
                    "message": "success",
                    "data": {
                        "device_model": "TestPhone",
                        "battery_percent": 88,
                        "paused": False,
                        "accessibility_active": True,
                        "shizuku_status": "ready",
                        "shizuku_user_service_bound": True,
                        "notificationListener": {"status": "connected", "authorized": True},
                    },
                },
            )

            report = run_checkup(
                cfg,
                offline=False,
                client_factory=lambda _: fake_client,
                _os_name="posix",
                _stat_mode_fn=lambda _: 0o100600,
            )
            self.assertTrue(report.ok)
            self.assertEqual(report.exit_code, 0)
            by_name = {c.name: c for c in report.checks}
            self.assertEqual(by_name["relay_health"].status, STATUS_PASS)
            self.assertEqual(by_name["device_status"].status, STATUS_PASS)
            self.assertEqual(by_name["phone_accessibility"].status, STATUS_PASS)
            self.assertEqual(by_name["phone_shizuku"].status, STATUS_PASS)
            self.assertEqual(by_name["phone_notification_access"].status, STATUS_PASS)

    def test_checkup_mocked_online_surfaces_phone_permission_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            fake_client = mock.MagicMock()
            fake_client.health.return_value = {"ok": True}
            fake_client.submit.return_value = TaskResult(
                status="completed",
                task_id="task-12345678",
                seq=1,
                action="device.status",
                response={
                    "ok": True,
                    "code": "OK",
                    "message": "success",
                    "data": {
                        "device_model": "TestPhone",
                        "battery_percent": 50,
                        "paused": True,
                        "accessibility_active": False,
                        "shizuku_status": "not_running",
                        "notificationListener": {"status": "unauthorized", "authorized": False},
                    },
                },
            )

            report = run_checkup(
                cfg,
                offline=False,
                client_factory=lambda _: fake_client,
                _os_name="posix",
                _stat_mode_fn=lambda _: 0o100600,
            )
            self.assertFalse(report.ok)
            self.assertEqual(report.exit_code, 1)
            by_name = {c.name: c for c in report.checks}
            self.assertEqual(by_name["device_status"].status, STATUS_PASS)
            self.assertEqual(by_name["phone_executor_paused"].status, STATUS_FAIL)
            self.assertEqual(by_name["phone_accessibility"].status, STATUS_FAIL)
            self.assertEqual(by_name["phone_shizuku"].status, STATUS_FAIL)
            self.assertEqual(by_name["phone_notification_access"].status, STATUS_FAIL)

    def test_checkup_relay_unreachable_skips_device_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            fake_client = mock.MagicMock()
            fake_client.health.side_effect = RelayHTTPError("connection refused")

            report = run_checkup(
                cfg,
                offline=False,
                client_factory=lambda _: fake_client,
                _os_name="posix",
                _stat_mode_fn=lambda _: 0o100600,
            )
            self.assertEqual(report.exit_code, 1)
            by_name = {c.name: c for c in report.checks}
            self.assertEqual(by_name["relay_health"].status, STATUS_FAIL)
            self.assertEqual(by_name["device_status"].status, STATUS_SKIP)

    def test_cli_self_check_alias_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._build_valid_config(tmp)
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "relay_url": cfg.relay_url,
                        "brain_token": cfg.brain_token,
                        "sender_id": cfg.sender_id,
                        "device_id": cfg.device_id,
                        "brain_sign_key_path": cfg.brain_sign_key_path,
                        "brain_ecdh_key_path": cfg.brain_ecdh_key_path,
                        "phone_sign_pubkey": cfg.phone_sign_pubkey,
                        "phone_ecdh_pubkey": cfg.phone_ecdh_pubkey,
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["self-check", "--config", str(cfg_path), "--offline", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["summary"]["fail"], 0)
            self.assertGreaterEqual(parsed["summary"]["pass"], 3)


if __name__ == "__main__":
    unittest.main()
