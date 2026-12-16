"""Self-check (checkup) diagnostics for brain-client configuration, keys, relay, and phone status."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .client import BrainClient, TaskResult
from .config import ClientConfig, _looks_like_placeholder
from .crypto import (
    check_private_key_permissions,
    is_valid_safe_id,
    load_private_key,
    load_public_key,
    public_key_to_spki_b64,
)
from .errors import BrainClientError
from .pairing import pubkey_short_fingerprint

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"

_EXAMPLE_HOSTS = frozenset({"relay.example.com", "example.com"})
_EXAMPLE_DEVICE_IDS = frozenset({"YOUR_DEVICE_ID", "REPLACE_WITH_DEVICE_ID"})


@dataclass(frozen=True)
class CheckItem:
    """Single self-check diagnostic outcome."""

    name: str
    status: str  # PASS | FAIL | SKIP
    detail: str
    hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
        }
        if self.hint:
            out["hint"] = self.hint
        return out


@dataclass(frozen=True)
class CheckupReport:
    """Aggregated self-check report with summary counts and exit code."""

    checks: tuple[CheckItem, ...]

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.status == STATUS_PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.checks if c.status == STATUS_FAIL)

    @property
    def skipped(self) -> int:
        return sum(1 for c in self.checks if c.status == STATUS_SKIP)

    @property
    def ok(self) -> bool:
        return self.failed == 0

    @property
    def exit_code(self) -> int:
        return 0 if self.ok else 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "summary": {
                "pass": self.passed,
                "fail": self.failed,
                "skip": self.skipped,
            },
            "checks": [c.to_dict() for c in self.checks],
        }

    def format_text(self) -> str:
        lines: list[str] = ["WishGhost Self-Check"]
        for item in self.checks:
            lines.append(f"[{item.status}] {item.name}: {item.detail}")
            if item.hint:
                lines.append(f"       hint: {item.hint}")
        lines.append(
            f"Summary: {self.passed} passed, {self.failed} failed, {self.skipped} skipped"
        )
        return "\n".join(lines)


def _check_config_placeholders(cfg: ClientConfig) -> tuple[CheckItem, bool]:
    issues: list[str] = []
    if not cfg.relay_url:
        issues.append("relay_url is empty")
    else:
        parsed = urlparse(cfg.relay_url)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            issues.append("relay_url is not a valid http(s) URL")
        elif parsed.scheme == "http" and not cfg.allow_insecure_http:
            issues.append("relay_url uses plaintext http:// without allow_insecure_http=true")
        if (parsed.hostname or "").lower() in _EXAMPLE_HOSTS:
            issues.append("relay_url still points to example host")

    if not cfg.brain_token:
        issues.append("brain_token is empty")
    elif _looks_like_placeholder(cfg.brain_token):
        issues.append("brain_token still contains a placeholder")
    elif len(cfg.brain_token) < 24:
        issues.append("brain_token is shorter than 24 characters")
    elif any(ch.isspace() for ch in cfg.brain_token):
        issues.append("brain_token contains whitespace")

    if not is_valid_safe_id(cfg.sender_id, 1, 64):
        issues.append("sender_id is invalid")
    if not cfg.device_id or cfg.device_id in _EXAMPLE_DEVICE_IDS or _looks_like_placeholder(cfg.device_id):
        issues.append("device_id is unset or still a placeholder")
    elif not is_valid_safe_id(cfg.device_id, 1, 64):
        issues.append("device_id contains invalid characters")

    if not cfg.phone_sign_pubkey or _looks_like_placeholder(cfg.phone_sign_pubkey):
        issues.append("phone_sign_pubkey is unset or still a placeholder")
    if cfg.phone_ecdh_pubkey and _looks_like_placeholder(cfg.phone_ecdh_pubkey):
        issues.append("phone_ecdh_pubkey still contains a placeholder")

    if issues:
        return (
            CheckItem(
                name="config_placeholders",
                status=STATUS_FAIL,
                detail="; ".join(issues),
                hint="Copy brain-client/config.example.json (or .env.example) and replace all example/placeholder values.",
            ),
            False,
        )
    return (
        CheckItem(
            name="config_placeholders",
            status=STATUS_PASS,
            detail=f"sender_id={cfg.sender_id}, device_id={cfg.device_id}, relay_url configured (token redacted)",
        ),
        True,
    )


def _check_brain_keys(
    cfg: ClientConfig,
    *,
    _os_name: str | None = None,
    _stat_mode_fn: Callable[[Path], int] | None = None,
) -> tuple[CheckItem, bool]:
    if not cfg.brain_sign_key_path:
        return (
            CheckItem(
                name="brain_keys",
                status=STATUS_FAIL,
                detail="brain_sign_key_path is not configured",
                hint="Run `python -m brain_client keygen --out-dir <dir>` and set brain_sign_key_path.",
            ),
            False,
        )

    key_paths: list[tuple[str, Path]] = [("sign", Path(cfg.brain_sign_key_path))]
    if cfg.brain_ecdh_key_path:
        ecdh_path = Path(cfg.brain_ecdh_key_path)
        if ecdh_path.resolve() != key_paths[0][1].resolve():
            key_paths.append(("ecdh", ecdh_path))

    perm_issues: list[str] = []
    fingerprints: list[str] = []
    platform_name = _os_name if _os_name is not None else os.name

    for label, path in key_paths:
        if not path.is_file():
            return (
                CheckItem(
                    name="brain_keys",
                    status=STATUS_FAIL,
                    detail=f"missing {label} private key file: {path}",
                    hint="Run `python -m brain_client keygen --out-dir <dir>` or fix brain_sign_key_path / brain_ecdh_key_path.",
                ),
                False,
            )
        try:
            priv = load_private_key(path, warn_permissions=False)
            fp = pubkey_short_fingerprint(public_key_to_spki_b64(priv.public_key()))
            fingerprints.append(f"{label}={fp}")
        except BrainClientError as exc:
            return (
                CheckItem(
                    name="brain_keys",
                    status=STATUS_FAIL,
                    detail=f"invalid {label} private key ({path}): {exc.message}",
                    hint="Ensure the key is an unencrypted NIST P-256 PEM private key.",
                ),
                False,
            )

        mode_raw = _stat_mode_fn(path) if _stat_mode_fn is not None else None
        warn_msg = check_private_key_permissions(
            path,
            _stat_mode=mode_raw,
            _os_name=platform_name,
        )
        if warn_msg:
            perm_issues.append(f"{label} key ({path}) is group/world accessible")

    if perm_issues:
        return (
            CheckItem(
                name="brain_keys",
                status=STATUS_FAIL,
                detail="; ".join(perm_issues),
                hint="Restrict private key permissions: `chmod 600 <key.pem>`.",
            ),
            False,
        )

    perm_note = "NTFS ACL check skipped on Windows" if platform_name == "nt" else "permissions 0600 ok"
    return (
        CheckItem(
            name="brain_keys",
            status=STATUS_PASS,
            detail=f"P-256 private keys loaded ({', '.join(fingerprints)}; {perm_note})",
        ),
        True,
    )


def _check_phone_pubkeys(cfg: ClientConfig) -> tuple[CheckItem, bool]:
    if not cfg.phone_sign_pubkey or _looks_like_placeholder(cfg.phone_sign_pubkey):
        return (
            CheckItem(
                name="phone_pubkeys",
                status=STATUS_FAIL,
                detail="phone_sign_pubkey is missing or placeholder",
                hint="Open WishGhost on the phone, copy its public key JSON, and paste phone_sign_pubkey / phone_ecdh_pubkey into brain-client config.",
            ),
            False,
        )
    try:
        sign_pub = load_public_key(cfg.phone_sign_pubkey, source="phone_sign_pubkey")
        sign_fp = pubkey_short_fingerprint(public_key_to_spki_b64(sign_pub))
        ecdh_pub = load_public_key(cfg.effective_phone_ecdh_pubkey, source="phone_ecdh_pubkey")
        ecdh_fp = pubkey_short_fingerprint(public_key_to_spki_b64(ecdh_pub))
    except BrainClientError as exc:
        return (
            CheckItem(
                name="phone_pubkeys",
                status=STATUS_FAIL,
                detail=f"failed to parse phone public key: {exc.message}",
                hint="Copy single-line RFC 4648 Base64 SPKI DER P-256 public keys from the WishGhost app.",
            ),
            False,
        )

    return (
        CheckItem(
            name="phone_pubkeys",
            status=STATUS_PASS,
            detail=f"valid P-256 SPKI keys (sign={sign_fp}, ecdh={ecdh_fp})",
        ),
        True,
    )


def _check_tls_files(cfg: ClientConfig) -> CheckItem:
    configured: list[tuple[str, str]] = []
    if cfg.tls_ca_file:
        configured.append(("tls_ca_file", cfg.tls_ca_file))
    if cfg.tls_client_cert_file:
        configured.append(("tls_client_cert_file", cfg.tls_client_cert_file))
    if cfg.tls_client_key_file:
        configured.append(("tls_client_key_file", cfg.tls_client_key_file))

    if cfg.tls_client_key_file and not cfg.tls_client_cert_file:
        return CheckItem(
            name="tls_files",
            status=STATUS_FAIL,
            detail="tls_client_key_file is set without tls_client_cert_file",
            hint="Set tls_client_cert_file alongside tls_client_key_file for mTLS.",
        )

    if not configured:
        return CheckItem(
            name="tls_files",
            status=STATUS_SKIP,
            detail="using system default CA store (no custom tls_* files configured)",
        )

    missing = [f"{name}={path}" for name, path in configured if not Path(path).is_file()]
    if missing:
        return CheckItem(
            name="tls_files",
            status=STATUS_FAIL,
            detail=f"missing TLS file(s): {', '.join(missing)}",
            hint="Verify tls_ca_file / tls_client_cert_file / tls_client_key_file paths.",
        )

    return CheckItem(
        name="tls_files",
        status=STATUS_PASS,
        detail=f"{len(configured)} custom TLS file(s) present",
    )


def _evaluate_android_status_data(data: dict[str, Any]) -> list[CheckItem]:
    items: list[CheckItem] = []

    if data.get("paused") is True:
        items.append(
            CheckItem(
                name="phone_executor_paused",
                status=STATUS_FAIL,
                detail="executor is paused on the phone (kill switch active)",
                hint="Open WishGhost on the phone and turn off the pause switch.",
            )
        )

    a11y = data.get("accessibility_active")
    if a11y is True:
        items.append(
            CheckItem(
                name="phone_accessibility",
                status=STATUS_PASS,
                detail="AccessibilityService is active and bound",
            )
        )
    elif a11y is False:
        items.append(
            CheckItem(
                name="phone_accessibility",
                status=STATUS_FAIL,
                detail="AccessibilityService is inactive",
                hint="Enable WishGhost in Android Settings -> Accessibility.",
            )
        )

    shizuku_status = data.get("shizuku_status")
    if isinstance(shizuku_status, str):
        if shizuku_status == "ready":
            bound = data.get("shizuku_user_service_bound")
            items.append(
                CheckItem(
                    name="phone_shizuku",
                    status=STATUS_PASS,
                    detail=f"Shizuku ready (user_service_bound={bound})",
                )
            )
        else:
            items.append(
                CheckItem(
                    name="phone_shizuku",
                    status=STATUS_FAIL,
                    detail=f"Shizuku status={shizuku_status}",
                    hint="Start Shizuku and grant WishGhost permission in the Shizuku app (required for virtual display & AppOps).",
                )
            )

    notif = data.get("notificationListener")
    if isinstance(notif, dict):
        notif_status = str(notif.get("status") or "unknown")
        if notif_status == "connected":
            items.append(
                CheckItem(
                    name="phone_notification_access",
                    status=STATUS_PASS,
                    detail="NotificationListenerService connected",
                )
            )
        else:
            items.append(
                CheckItem(
                    name="phone_notification_access",
                    status=STATUS_FAIL,
                    detail=f"NotificationListenerService status={notif_status}",
                    hint="Grant Notification Access to WishGhost in Android Settings -> Notification access.",
                )
            )

    return items


def run_checkup(
    config: ClientConfig,
    *,
    offline: bool = False,
    wait_ms: int = 8000,
    client_factory: Callable[[ClientConfig], BrainClient] | None = None,
    _os_name: str | None = None,
    _stat_mode_fn: Callable[[Path], int] | None = None,
) -> CheckupReport:
    """Run local + optional network/device self-checks and return a structured CheckupReport."""
    checks: list[CheckItem] = []

    placeholder_item, config_ok = _check_config_placeholders(config)
    checks.append(placeholder_item)

    keys_item, keys_ok = _check_brain_keys(
        config,
        _os_name=_os_name,
        _stat_mode_fn=_stat_mode_fn,
    )
    checks.append(keys_item)

    pubkeys_item, pubkeys_ok = _check_phone_pubkeys(config)
    checks.append(pubkeys_item)

    tls_item = _check_tls_files(config)
    checks.append(tls_item)

    if offline:
        checks.append(
            CheckItem(
                name="relay_health",
                status=STATUS_SKIP,
                detail="skipped (--offline)",
                hint="Re-run without --offline to verify relay /healthz and phone round-trip.",
            )
        )
        checks.append(
            CheckItem(
                name="device_status",
                status=STATUS_SKIP,
                detail="skipped (--offline)",
            )
        )
        return CheckupReport(tuple(checks))

    # Relay /healthz check
    relay_ok = False
    try:
        config.validate_relay_url()
    except BrainClientError as exc:
        checks.append(
            CheckItem(
                name="relay_health",
                status=STATUS_FAIL,
                detail=f"cannot probe relay: {exc.message}",
                hint="Set a valid https:// relay_url in config or BRAIN_RELAY_URL.",
            )
        )
        client: BrainClient | None = None
    else:
        factory = client_factory or (lambda c: BrainClient(c, warn_key_permissions=False))
        client = factory(config)
        try:
            health_resp = client.health(timeout=10.0)
            if health_resp.get("ok") is True:
                relay_ok = True
                checks.append(
                    CheckItem(
                        name="relay_health",
                        status=STATUS_PASS,
                        detail="GET /healthz returned ok=true",
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="relay_health",
                        status=STATUS_FAIL,
                        detail=f"unexpected /healthz response: {health_resp}",
                        hint="Verify phone-relay is running and healthy.",
                    )
                )
        except BrainClientError as exc:
            checks.append(
                CheckItem(
                    name="relay_health",
                    status=STATUS_FAIL,
                    detail=exc.message,
                    hint="Check relay service status, firewall, DNS, and tls_ca_file.",
                )
            )

    # E2EE device.status round-trip
    if not (config_ok and keys_ok and pubkeys_ok and relay_ok and client is not None):
        checks.append(
            CheckItem(
                name="device_status",
                status=STATUS_SKIP,
                detail="skipped because prerequisite config/keys/relay checks did not pass",
                hint="Fix the failed checks above, then re-run checkup to test the E2EE phone round-trip.",
            )
        )
        return CheckupReport(tuple(checks))

    try:
        result: TaskResult = client.submit("device.status", {}, wait_ms=wait_ms)
    except BrainClientError as exc:
        checks.append(
            CheckItem(
                name="device_status",
                status=STATUS_FAIL,
                detail=f"device.status failed: {exc.message}",
                hint="Verify brain_token matches relay, phone is connected to relay, and both sides exchanged matching P-256 public keys.",
            )
        )
        return CheckupReport(tuple(checks))

    if result.status != "completed" or not isinstance(result.response, dict):
        reason = (result.relay_status or {}).get("reason", "timeout")
        checks.append(
            CheckItem(
                name="device_status",
                status=STATUS_FAIL,
                detail=f"phone did not respond in time (status={result.status}, reason={reason})",
                hint="Open WishGhost on the phone, verify pairing JSON was imported and WSS shows connected.",
            )
        )
        return CheckupReport(tuple(checks))

    if result.response.get("ok") is not True:
        checks.append(
            CheckItem(
                name="device_status",
                status=STATUS_FAIL,
                detail=f"phone returned error: {result.response.get('code')} ({result.response.get('message')})",
                hint="Inspect WishGhost console status and audit log on the phone.",
            )
        )
        return CheckupReport(tuple(checks))

    data = result.response.get("data")
    data_dict = data if isinstance(data, dict) else {}
    model = data_dict.get("device_model", "unknown")
    battery = data_dict.get("battery_percent", "?")
    checks.append(
        CheckItem(
            name="device_status",
            status=STATUS_PASS,
            detail=f"E2EE round-trip verified (model={model}, battery={battery}%)",
        )
    )
    checks.extend(_evaluate_android_status_data(data_dict))
    return CheckupReport(tuple(checks))
