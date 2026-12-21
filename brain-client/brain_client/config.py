"""Configuration loader (JSON + env), secret redaction, pairing templates, and seq state."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from .crypto import (
    DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
    PROTOCOL_VERSION,
    is_valid_safe_id,
    load_private_key,
    public_key_to_spki_b64,
)
from .errors import ConfigError

ENV_PREFIX = "BRAIN_"
_PLACEHOLDER_MARKERS = ("PLACEHOLDER", "REPLACE_WITH_")


def _parse_bool(value: Any, *, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off", ""):
            return False
    raise ConfigError(f"布尔配置项 {field_name} 值非法: {value!r}")


def _parse_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"整数配置项 {field_name} 不允许为布尔值")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"整数配置项 {field_name} 值非法: {value!r}") from exc


def _resolve_optional_path(raw: str | None, base_dir: Path | None) -> str | None:
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    p = Path(cleaned)
    if base_dir is not None and not p.is_absolute():
        return str((base_dir / p).resolve())
    return cleaned


def _looks_like_placeholder(value: str) -> bool:
    upper = value.upper()
    return any(marker in upper for marker in _PLACEHOLDER_MARKERS)


@dataclass
class ClientConfig:
    """Brain client runtime configuration. ``brain_token`` is always redacted in repr/str."""

    relay_url: str = ""
    brain_token: str = ""
    sender_id: str = "brain-main"
    device_id: str = ""
    brain_sign_key_path: str = ""
    brain_ecdh_key_path: str | None = None
    phone_sign_pubkey: str = ""
    phone_ecdh_pubkey: str | None = None
    tls_ca_file: str | None = None
    tls_client_cert_file: str | None = None
    tls_client_key_file: str | None = None
    allow_insecure_http: bool = False
    seq_state_path: str | None = None
    default_ttl_seconds: int = DEFAULT_TTL_SECONDS
    default_wait_ms: int = 15000
    debug_plaintext_tree: bool = False

    def __repr__(self) -> str:
        token_state = "***REDACTED***" if self.brain_token else "<unset>"
        return (
            "ClientConfig("
            f"relay_url={self.relay_url!r}, "
            f"brain_token={token_state!r}, "
            f"sender_id={self.sender_id!r}, "
            f"device_id={self.device_id!r}, "
            f"brain_sign_key_path={self.brain_sign_key_path!r}, "
            f"brain_ecdh_key_path={self.brain_ecdh_key_path!r}, "
            f"tls_ca_file={self.tls_ca_file!r}, "
            f"tls_client_cert_file={self.tls_client_cert_file!r}, "
            f"allow_insecure_http={self.allow_insecure_http!r})"
        )

    __str__ = __repr__

    @property
    def effective_brain_ecdh_key_path(self) -> str:
        """Per protocol.md §2, fallback to brain_sign_key_path if ecdh key is unset."""
        return self.brain_ecdh_key_path or self.brain_sign_key_path

    @property
    def effective_phone_ecdh_pubkey(self) -> str:
        """Fallback to phone_sign_pubkey when only a single phone pubkey is configured."""
        return self.phone_ecdh_pubkey or self.phone_sign_pubkey

    @classmethod
    def load(
        cls,
        config_path: str | Path | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> "ClientConfig":
        """Load configuration from JSON file and overlay BRAIN_* environment variables."""
        environ = os.environ if env is None else env
        resolved_cfg_path = config_path or environ.get("BRAIN_CLIENT_CONFIG")

        data: dict[str, Any] = {}
        base_dir: Path | None = None
        if resolved_cfg_path:
            cfg_file = Path(resolved_cfg_path)
            if not cfg_file.is_file():
                raise ConfigError(f"配置文件不存在: {cfg_file}")
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ConfigError(f"读取配置文件失败 ({cfg_file}): {exc}") from exc
            if not isinstance(loaded, dict):
                raise ConfigError("配置文件顶层必须为 JSON 对象")
            data = loaded
            base_dir = cfg_file.resolve().parent

        def pick_str(json_key: str, env_key: str, default: str = "", *, is_path: bool = False) -> str:
            if env_key in environ and environ[env_key] != "":
                return environ[env_key].strip()
            raw = data.get(json_key)
            if raw is None:
                return default
            if is_path:
                return _resolve_optional_path(str(raw), base_dir) or default
            return str(raw).strip()

        def pick_opt_str(json_key: str, env_key: str, *, is_path: bool = False) -> str | None:
            if env_key in environ and environ[env_key] != "":
                return environ[env_key].strip()
            raw = data.get(json_key)
            if raw is None or str(raw).strip() == "":
                return None
            if is_path:
                return _resolve_optional_path(str(raw), base_dir)
            return str(raw).strip()

        # Support single `phone_pubkey` alias in addition to separated sign/ecdh pubkeys.
        fallback_phone_pub = pick_opt_str("phone_pubkey", "BRAIN_PHONE_PUBKEY")
        phone_sign_pubkey = pick_str("phone_sign_pubkey", "BRAIN_PHONE_SIGN_PUBKEY", "")
        if not phone_sign_pubkey and fallback_phone_pub:
            phone_sign_pubkey = fallback_phone_pub
        phone_ecdh_pubkey = pick_opt_str("phone_ecdh_pubkey", "BRAIN_PHONE_ECDH_PUBKEY")
        if not phone_ecdh_pubkey and fallback_phone_pub:
            phone_ecdh_pubkey = fallback_phone_pub

        if "BRAIN_ALLOW_INSECURE_HTTP" in environ:
            allow_insecure = _parse_bool(
                environ["BRAIN_ALLOW_INSECURE_HTTP"],
                field_name="BRAIN_ALLOW_INSECURE_HTTP",
            )
        elif "allow_insecure_http" in data:
            allow_insecure = _parse_bool(
                data["allow_insecure_http"],
                field_name="allow_insecure_http",
            )
        else:
            allow_insecure = False

        if "BRAIN_DEFAULT_TTL_SECONDS" in environ and environ["BRAIN_DEFAULT_TTL_SECONDS"] != "":
            ttl = _parse_int(environ["BRAIN_DEFAULT_TTL_SECONDS"], field_name="BRAIN_DEFAULT_TTL_SECONDS")
        elif "default_ttl_seconds" in data:
            ttl = _parse_int(data["default_ttl_seconds"], field_name="default_ttl_seconds")
        else:
            ttl = DEFAULT_TTL_SECONDS

        if "BRAIN_DEFAULT_WAIT_MS" in environ and environ["BRAIN_DEFAULT_WAIT_MS"] != "":
            wait_ms = _parse_int(environ["BRAIN_DEFAULT_WAIT_MS"], field_name="BRAIN_DEFAULT_WAIT_MS")
        elif "default_wait_ms" in data:
            wait_ms = _parse_int(data["default_wait_ms"], field_name="default_wait_ms")
        else:
            wait_ms = 15000

        if "BRAIN_DEBUG_PLAINTEXT_TREE" in environ:
            debug_plaintext_tree = _parse_bool(
                environ["BRAIN_DEBUG_PLAINTEXT_TREE"],
                field_name="BRAIN_DEBUG_PLAINTEXT_TREE",
            )
        elif "debug_plaintext_tree" in data:
            debug_plaintext_tree = _parse_bool(
                data["debug_plaintext_tree"],
                field_name="debug_plaintext_tree",
            )
        else:
            debug_plaintext_tree = False

        return cls(
            relay_url=pick_str("relay_url", "BRAIN_RELAY_URL", ""),
            brain_token=pick_str("brain_token", "BRAIN_TOKEN", ""),
            sender_id=pick_str("sender_id", "BRAIN_SENDER_ID", "brain-main"),
            device_id=pick_str("device_id", "BRAIN_DEVICE_ID", ""),
            brain_sign_key_path=pick_str("brain_sign_key_path", "BRAIN_SIGN_KEY_PATH", "", is_path=True),
            brain_ecdh_key_path=pick_opt_str("brain_ecdh_key_path", "BRAIN_ECDH_KEY_PATH", is_path=True),
            phone_sign_pubkey=phone_sign_pubkey,
            phone_ecdh_pubkey=phone_ecdh_pubkey,
            tls_ca_file=pick_opt_str("tls_ca_file", "BRAIN_TLS_CA_FILE", is_path=True),
            tls_client_cert_file=pick_opt_str("tls_client_cert_file", "BRAIN_TLS_CLIENT_CERT_FILE", is_path=True),
            tls_client_key_file=pick_opt_str("tls_client_key_file", "BRAIN_TLS_CLIENT_KEY_FILE", is_path=True),
            allow_insecure_http=allow_insecure,
            seq_state_path=pick_opt_str("seq_state_path", "BRAIN_SEQ_STATE_PATH", is_path=True),
            default_ttl_seconds=ttl,
            default_wait_ms=wait_ms,
            debug_plaintext_tree=debug_plaintext_tree,
        )

    def validate_relay_url(self) -> str:
        if not self.relay_url:
            raise ConfigError("缺少中继地址 relay_url (或环境变量 BRAIN_RELAY_URL)")
        parsed = urlparse(self.relay_url)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ConfigError(f"非法 relay_url: {self.relay_url!r}")
        if parsed.scheme == "http" and not self.allow_insecure_http:
            raise ConfigError(
                "默认禁止明文 HTTP；请使用 https:// 中继地址，或仅在本地开发测试时显式启用 allow_insecure_http=true"
            )
        if self.tls_client_key_file and not self.tls_client_cert_file:
            raise ConfigError("配置了 tls_client_key_file 时必须同时配置 tls_client_cert_file")
        return self.relay_url.rstrip("/")

    def validate_for_submit(self) -> None:
        self.validate_relay_url()
        if not self.brain_token:
            raise ConfigError("缺少 brain_token (或环境变量 BRAIN_TOKEN)")
        if _looks_like_placeholder(self.brain_token):
            raise ConfigError("brain_token 仍为占位值，请替换为安全随机令牌")
        if any(ch.isspace() for ch in self.brain_token):
            raise ConfigError("brain_token 不允许包含空白字符")
        if not is_valid_safe_id(self.sender_id, 1, 64):
            raise ConfigError(f"非法 sender_id: {self.sender_id!r}")
        if not is_valid_safe_id(self.device_id, 1, 64):
            raise ConfigError(f"缺少或非法的 device_id: {self.device_id!r}")
        if not self.brain_sign_key_path:
            raise ConfigError("缺少 brain_sign_key_path (或环境变量 BRAIN_SIGN_KEY_PATH)")
        if not self.phone_sign_pubkey or _looks_like_placeholder(self.phone_sign_pubkey):
            raise ConfigError("缺少有效的 phone_sign_pubkey (或环境变量 BRAIN_PHONE_SIGN_PUBKEY)")
        if not (0 <= self.default_ttl_seconds <= MAX_TTL_SECONDS):
            raise ConfigError(f"default_ttl_seconds 必须在 0..{MAX_TTL_SECONDS} 范围内")
        if not (0 <= self.default_wait_ms <= 30000):
            raise ConfigError("default_wait_ms 必须在 0..30000 范围内")


def build_pairing_template(
    *,
    brain_sign_key_path: str | Path,
    brain_ecdh_key_path: str | Path | None = None,
    sender_id: str = "brain-main",
    device_id: str = "YOUR_DEVICE_ID",
    relay_url: str = "https://relay.example.com:8443",
) -> dict[str, Any]:
    """Build a pairing JSON template from existing brain PEM key(s) with placeholder tokens."""
    if not is_valid_safe_id(sender_id, 1, 64):
        raise ConfigError(f"非法 sender_id: {sender_id!r}")
    if not is_valid_safe_id(device_id, 1, 64):
        raise ConfigError(f"非法 device_id: {device_id!r}")

    sign_priv = load_private_key(brain_sign_key_path)
    sign_pub_b64 = public_key_to_spki_b64(sign_priv.public_key())

    if brain_ecdh_key_path:
        ecdh_priv = load_private_key(brain_ecdh_key_path)
        ecdh_pub_b64 = public_key_to_spki_b64(ecdh_priv.public_key())
    else:
        ecdh_pub_b64 = sign_pub_b64

    return {
        "v": PROTOCOL_VERSION,
        "relay_url": relay_url,
        "sender_id": sender_id,
        "device_id": device_id,
        "brain_sign_pubkey": sign_pub_b64,
        "brain_ecdh_pubkey": ecdh_pub_b64,
        "brain_token": "REPLACE_WITH_BRAIN_TOKEN_MIN_24_CHARS",
        "device_token": "REPLACE_WITH_DEVICE_TOKEN_MIN_24_CHARS",
        "phone_sign_pubkey": "REPLACE_WITH_PHONE_SIGN_PUBKEY_SPKI_B64",
        "phone_ecdh_pubkey": "REPLACE_WITH_PHONE_ECDH_PUBKEY_SPKI_B64",
        "notes": (
            "配对模板仅含占位令牌；请通过安全带外通道填充真实令牌与手机端公钥，"
            "严禁提交真实令牌或私钥到版本库。"
        ),
    }


class MonotonicSeqStore:
    """Thread-safe monotonic positive sequence counter with optional disk persistence."""

    def __init__(self, state_path: str | Path | None = None, *, initial: int = 0) -> None:
        if initial < 0:
            raise ConfigError("initial seq 不能为负数")
        self._lock = threading.Lock()
        self._state_path = Path(state_path) if state_path else None
        self._last_seq = initial
        if self._state_path is not None and self._state_path.is_file():
            self._last_seq = max(self._last_seq, self._read_disk_seq())

    @property
    def current(self) -> int:
        with self._lock:
            return self._last_seq

    def next_seq(self) -> int:
        with self._lock:
            if self._state_path is not None and self._state_path.is_file():
                self._last_seq = max(self._last_seq, self._read_disk_seq())
            self._last_seq += 1
            if self._state_path is not None:
                self._write_disk_seq(self._last_seq)
            return self._last_seq

    def _read_disk_seq(self) -> int:
        assert self._state_path is not None
        try:
            payload = json.loads(self._state_path.read_text(encoding="utf-8"))
            val = payload.get("last_seq", 0)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                return val
        except Exception as exc:
            raise ConfigError(f"读取 seq 状态文件失败 ({self._state_path}): {exc}") from exc
        raise ConfigError(f"seq 状态文件格式非法: {self._state_path}")

    def _write_disk_seq(self, seq: int) -> None:
        assert self._state_path is not None
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps({"last_seq": seq}) + "\n", encoding="utf-8")
        os.replace(tmp_path, self._state_path)
