"""Android-compatible pairing payload builder and verification helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from .crypto import is_valid_safe_id, load_private_key, public_key_to_spki_b64
from .errors import ConfigError

DEFAULT_DEVICE_TOKEN_PLACEHOLDER = "REPLACE_WITH_DEVICE_TOKEN_MIN_24_CHARS"
MIN_DEVICE_TOKEN_LEN = 24


def pubkey_short_fingerprint(spki_b64: str) -> str:
    """Return 12-hex-char SHA-256 fingerprint matching Android PairingConfig.safeDisplaySummary()."""
    raw = base64.b64decode(spki_b64.encode("ascii"), validate=True)
    return hashlib.sha256(raw).hexdigest()[:12]


def generate_device_token(num_bytes: int = 32) -> str:
    """Generate a high-entropy URL-safe hex device token (default 64 hex chars)."""
    if num_bytes < 16:
        raise ConfigError("num_bytes must be at least 16")
    return secrets.token_hex(num_bytes)


def derive_ws_relay_url(relay_url: str) -> str:
    """Convert an https:// or wss:// relay URL into the Android wss://.../v1/ws URL.

    Android's PairingConfigParser strictly requires wss:// (rejects ws:// and http://).
    """
    cleaned = relay_url.strip()
    if not cleaned:
        raise ConfigError("relay_url 不能为空")
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        ws_scheme = "wss"
    elif scheme == "wss":
        ws_scheme = "wss"
    else:
        raise ConfigError(
            f"Android 配对仅允许 https:// 或 wss:// 中继地址（不支持 {parsed.scheme or '空协议'}）"
        )
    if not parsed.netloc:
        raise ConfigError(f"非法 relay_url: {relay_url!r}")

    path = parsed.path.rstrip("/")
    if not path:
        path = "/v1/ws"
    elif not path.endswith("/v1/ws"):
        path = f"{path}/v1/ws"

    return urlunparse((ws_scheme, parsed.netloc, path, "", "", ""))


def validate_device_token_for_pairing(token: str) -> str:
    """Validate a real device_token (or accept the explicit placeholder when intended)."""
    cleaned = token.strip()
    if cleaned == DEFAULT_DEVICE_TOKEN_PLACEHOLDER:
        return cleaned
    if len(cleaned) < 16:
        raise ConfigError("device_token 长度至少 16 位（生产建议 >= 24 位随机令牌）")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ConfigError("device_token 不得包含空白或控制字符")
    if "PLACEHOLDER" in cleaned.upper():
        raise ConfigError("device_token 不能包含 PLACEHOLDER 字样")
    return cleaned


def build_android_pairing_payload(
    *,
    brain_sign_key_path: str | Path,
    brain_ecdh_key_path: str | Path | None = None,
    relay_url: str = "https://relay.example.com:8443",
    device_id: str = "YOUR_DEVICE_ID",
    brain_id: str = "brain-main",
    device_token: str | None = None,
    tls_ca_file: str | Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build an Android PairingConfigParser-compatible payload and non-secret metadata.

    Never includes ``brain_token`` (Android only needs ``device_token``).
    Returns ``(payload, meta)`` where ``meta`` contains safe display fingerprints.
    """
    if not is_valid_safe_id(brain_id, 1, 64):
        raise ConfigError(f"非法 brain_id / sender_id: {brain_id!r}")
    if not is_valid_safe_id(device_id, 1, 64):
        raise ConfigError(f"非法 device_id: {device_id!r}")

    ws_url = derive_ws_relay_url(relay_url)
    resolved_token = (
        validate_device_token_for_pairing(device_token)
        if device_token is not None
        else DEFAULT_DEVICE_TOKEN_PLACEHOLDER
    )
    has_real_token = resolved_token != DEFAULT_DEVICE_TOKEN_PLACEHOLDER

    sign_priv = load_private_key(brain_sign_key_path)
    sign_pub_b64 = public_key_to_spki_b64(sign_priv.public_key())

    if brain_ecdh_key_path:
        ecdh_priv = load_private_key(brain_ecdh_key_path)
        ecdh_pub_b64 = public_key_to_spki_b64(ecdh_priv.public_key())
    else:
        ecdh_pub_b64 = sign_pub_b64

    tls_ca_pem: str | None = None
    if tls_ca_file:
        ca_path = Path(tls_ca_file)
        if not ca_path.is_file():
            raise ConfigError(f"CA 证书文件不存在: {ca_path}")
        ca_text = ca_path.read_text(encoding="utf-8").strip()
        if "-----BEGIN CERTIFICATE-----" not in ca_text:
            raise ConfigError(f"CA 证书文件不是合法 PEM 格式: {ca_path}")
        tls_ca_pem = ca_text

    payload: dict[str, Any] = {
        "relay_url": ws_url,
        "device_id": device_id,
        "device_token": resolved_token,
        "brain_id": brain_id,
        "brain_sign_pubkey": sign_pub_b64,
        "brain_ecdh_pubkey": ecdh_pub_b64,
    }
    if tls_ca_pem:
        payload["tls_ca_pem"] = tls_ca_pem

    meta = {
        "relay_ws_url": ws_url,
        "device_id": device_id,
        "brain_id": brain_id,
        "brain_sign_fingerprint": pubkey_short_fingerprint(sign_pub_b64),
        "brain_ecdh_fingerprint": pubkey_short_fingerprint(ecdh_pub_b64),
        "contains_real_device_token": has_real_token,
        "tls_ca_pinned": tls_ca_pem is not None,
    }
    return payload, meta


def render_pairing_payload(payload: dict[str, Any], *, compact: bool = False) -> str:
    """Render pairing payload as pretty JSON (paste) or single-line compact JSON (QR-ready)."""
    if compact:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def write_pairing_file(
    out_path: str | Path,
    content: str,
    *,
    sensitive: bool = False,
    force: bool = False,
) -> Path:
    """Write pairing JSON to disk; uses 0600 on POSIX when ``sensitive`` is True."""
    target = Path(out_path)
    if target.exists() and not force:
        raise ConfigError(f"目标文件已存在（如需覆盖请显式传入 --force）: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    if sensitive:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
        fd = os.open(str(target), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        if os.name != "nt":
            os.chmod(target, 0o600)
    else:
        target.write_text(content, encoding="utf-8")
    return target
