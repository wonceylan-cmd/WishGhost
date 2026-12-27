"""Brain HTTP/TLS client over urllib for the blind relay (protocol.md Section 7)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .config import ClientConfig, MonotonicSeqStore
from .crypto import (
    ALLOWED_EVENT_MSG_TYPES,
    MAX_ENVELOPE_BYTES,
    MSG_TYPE_EVENT_HANDOFF,
    MSG_TYPE_EVENT_NOTIFICATION,
    MSG_TYPE_EVENT_UI_CHANGED,
    MSG_TYPE_REQUEST,
    MSG_TYPE_RESPONSE,
    ReplayGuard,
    build_envelope,
    decode_b64_strict,
    load_private_key,
    load_public_key,
    open_envelope,
)
from .errors import (
    ConfigError,
    ERR_EMERGENCY_CALL_BLOCKED,
    ERR_INVALID_PARAMS,
    ERR_RELAY_TIMEOUT,
    ERR_REPLAY_DETECTED,
    ProtocolError,
    RelayHTTPError,
)
from .policy import ActionPolicyDecision, evaluate_action, evaluate_phase1_action

MAX_WAIT_MS = 30000
MAX_EVENTS_BATCH_BYTES = 4 * 1024 * 1024  # Up to 200 envelopes in GET /v1/events
MAX_DECOMPRESSED_TREE_BYTES = 8 * 1024 * 1024  # 8 MiB zip-bomb guard
TREE_ACTIONS = frozenset({"ui.tree", "display.tree"})
ALLOWED_DEVICE_WAKE_METHODS = frozenset({"auto", "power_manager", "keycode_wakeup"})
MAX_DEVICE_WAKE_REASON_LENGTH = 64
MAX_CAPTURE_DIMENSION = 8192
ALLOWED_GLOBAL_ACTIONS = frozenset(
    {
        "notifications",
        "quick_settings",
        "recents",
        "split_screen",
        "lock_screen",
        "power_dialog",
    }
)
ALLOWED_MEDIA_COMMANDS = frozenset({"play_pause", "next", "previous", "stop"})
MIN_VIBRATE_DURATION_MS = 1
MAX_VIBRATE_DURATION_MS = 5000
MIN_VIBRATE_AMPLITUDE = 1
MAX_VIBRATE_AMPLITUDE = 255
MAX_TTS_TEXT_LENGTH = 500
MAX_TTS_LANGUAGE_LENGTH = 32
MIN_TTS_RATE_OR_PITCH = 0.25
MAX_TTS_RATE_OR_PITCH = 4.0
_TTS_LANGUAGE_RE = re.compile(r"^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$")
MAX_FILE_CHUNK_BYTES = 122_880  # 120 KiB, aligned with 256 KiB E2EE envelope budget
MAX_FILE_WRITE_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_FILE_LIST_ENTRIES = 500
MAX_FILE_PATH_LENGTH = 1024
ALLOWED_APP_CHANNELS = frozenset({"auto", "dhizuku", "shizuku"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_UPLOAD_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_PACKAGE_NAME_RE = re.compile(r"^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$")
_ACTIVITY_NAME_RE = re.compile(r"^[A-Za-z0-9_.$]{1,256}$")
_URI_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]{0,31}):(.*)$", re.DOTALL)
_APPOP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_:]{1,95}$")
_PERMISSION_NAME_RE = re.compile(r"^android\.permission\.[A-Z0-9_]{2,96}$")
_SHELL_META_CHARS = frozenset(";|&$`()<>\\'\"*?[]{}~!#\n\r\x00")
_SAFE_PM_QUERY_RE = re.compile(r"^[A-Za-z0-9._]{1,64}$")
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)

ALLOWED_NOTIFICATION_ACTIONS = frozenset({"dismiss", "open", "action_button", "reply"})
ALLOWED_PROGRAM_TRIGGER_OPS = frozenset({"bind", "list", "delete", "enable", "disable"})
ALLOWED_PROGRAM_TRIGGER_TYPES = frozenset({"schedule", "notification", "app_open"})
ALLOWED_SCHEDULE_MODES = frozenset({"once", "daily"})
ALLOWED_TRIGGER_MATCH_MODES = frozenset({"any", "all"})
MIN_TRIGGER_COOLDOWN_SEC = 10
MAX_TRIGGER_COOLDOWN_SEC = 86_400
MAX_TRIGGER_KEYWORDS = 10
MAX_TRIGGER_KEYWORD_LENGTH = 64
MAX_NOTIFICATION_LIST_LIMIT = 100
MAX_NOTIFICATION_REPLY_LENGTH = 500
MAX_LAUNCH_URI_LENGTH = 2048
MAX_LAUNCH_EXTRAS_COUNT = 20
BLOCKED_LAUNCH_URI_SCHEMES = frozenset(
    {
        "file",
        "content",
        "javascript",
        "data",
        "intent",
        "tel",
        "telprompt",
        "sms",
        "smsto",
        "mms",
        "mmsto",
        "sip",
        "voicemail",
        "package",
        "blob",
        "about",
        "alipays",
        "alipay",
        "alipayqr",
        "upwrp",
        "uppaywallet",
        "bankabc",
        "icbc",
        "cmbmobilebank",
        "bocmbc",
        "ccbmobilebank",
    }
)
_FORBIDDEN_EXTRA_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "passcode",
    "pincode",
    "pin",
    "otp",
    "totp",
    "hotp",
    "cvv",
    "cvc",
    "secret",
    "token",
    "authcode",
    "verifycode",
    "verificationcode",
    "smscode",
    "securitycode",
    "credential",
    "privatekey",
    "sessionkey",
    "cookie",
    "密码",
    "口令",
    "验证码",
    "校验码",
    "安全码",
    "动态码",
)
ALLOWED_SETTING_KEYS = frozenset(
    {
        "brightness",
        "brightness_mode",
        "volume",
        "volume_media",
        "volume_ring",
        "volume_alarm",
        "volume_notification",
        "auto_rotate",
        "dnd",
        "wifi",
        "bluetooth",
        "location",
        "airplane_mode",
    }
)
ALLOWED_VOLUME_STREAMS = frozenset(
    {"media", "music", "ring", "ringtone", "alarm", "notification", "notif"}
)
ALLOWED_DND_MODES = frozenset({"off", "priority", "alarms", "none"})
ALLOWED_APPOPS_MODES = frozenset({"allow", "ignore", "deny", "default", "foreground"})
ALLOWED_PERMISSION_STATES = frozenset({"grant", "revoke"})
ALLOWED_PROCESS_SORT_BY = frozenset({"rss", "pid", "name"})
ALLOWED_LOCATION_PROVIDERS = frozenset({"auto", "fused", "gps", "network", "passive"})
ALLOWED_READONLY_SHELL_TEMPLATES = frozenset(
    {"dumpsys_service", "settings_get", "pm_list", "getprop", "ping"}
)
ALLOWED_DUMPSYS_SERVICES = frozenset(
    {
        "battery",
        "power",
        "display",
        "window",
        "activity",
        "connectivity",
        "wifi",
        "bluetooth_manager",
        "audio",
        "meminfo",
        "cpuinfo",
        "diskstats",
        "thermalservice",
        "netstats",
        "usagestats",
        "package",
        "notification",
        "alarm",
        "jobscheduler",
    }
)
ALLOWED_SETTINGS_NAMESPACES = frozenset({"system", "global", "secure"})
ALLOWED_PM_LIST_TARGETS = frozenset(
    {"packages", "features", "libraries", "users", "instrumentation"}
)
ALLOWED_PM_PACKAGE_FILTERS = frozenset({"third_party", "system", "enabled", "disabled"})
MAX_PROCESS_LIST_LIMIT = 300
MAX_WIFI_SCAN_LIMIT = 100
MIN_SHELL_TIMEOUT_MS = 1000
MAX_SHELL_TIMEOUT_MS = 10000
MIN_SHELL_OUTPUT_BYTES = 256
MAX_SHELL_OUTPUT_BYTES = 65536

logger = logging.getLogger("brain_client")


@dataclass(frozen=True)
class DeviceEvent:
    """Verified & decrypted proactive device event (event.ui_changed / event.notification / event.handoff)."""

    msg_type: str
    task_id: str
    seq: int
    payload: dict[str, Any]
    envelope_meta: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "msg_type": self.msg_type,
            "task_id": self.task_id,
            "seq": self.seq,
            "payload": self.payload,
            "envelope_meta": self.envelope_meta,
        }


@dataclass(frozen=True)
class PendingTask:
    """Tracks an in-flight request for strict (task_id, seq) response verification."""

    task_id: str
    seq: int
    action: str
    requires_approval: bool


@dataclass(frozen=True)
class TaskResult:
    """Result of submitting or polling a task via the blind relay."""

    status: str  # "completed" | "pending"
    task_id: str
    seq: int
    action: str | None = None
    requires_approval: bool | None = None
    response: dict[str, Any] | None = None
    relay_status: dict[str, Any] | None = None
    response_envelope_meta: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "status": self.status,
            "task_id": self.task_id,
            "seq": self.seq,
        }
        if self.action is not None:
            out["action"] = self.action
        if self.requires_approval is not None:
            out["requires_approval"] = self.requires_approval
        if self.response is not None:
            out["response"] = self.response
        if self.relay_status is not None:
            out["relay_status"] = self.relay_status
        return out


@dataclass(frozen=True)
class UiTreeSnapshotSummary:
    """Parsed ui.tree / display.tree response metadata for ref/fingerprint/diff workflows."""

    fingerprint: str
    unchanged: bool
    diff_mode: str
    previous_fingerprint: str | None = None
    package_name: str | None = None
    activity_class: str | None = None
    source: str | None = None
    node_count: int = 0
    ref_count: int = 0
    snapshot_ts_ms: int = 0
    nodes: tuple[dict[str, Any], ...] = ()
    diff: dict[str, Any] | None = None
    ocr_triggered: bool = False
    ocr_trigger_reason: str | None = None
    ocr_engine: str | None = None
    ocr_block_count: int = 0
    ocr_blocks: tuple[dict[str, Any], ...] = ()
    ocr_error: str | None = None
    degraded: bool = False
    partial: bool = False
    degrade_reason: str | None = None
    timing_ms: dict[str, Any] | None = None

    def refs_map(self) -> dict[str, dict[str, Any]]:
        """Return a mapping of element ref -> node dict from full nodes or delta added/changed."""
        out: dict[str, dict[str, Any]] = {}
        for node in self.nodes:
            ref = node.get("ref")
            if isinstance(ref, str) and ref:
                out[ref] = node
        if isinstance(self.diff, dict):
            for node in self.diff.get("added") or ():
                if isinstance(node, dict) and isinstance(node.get("ref"), str):
                    out[node["ref"]] = node
            for item in self.diff.get("changed") or ():
                if isinstance(item, dict) and isinstance(item.get("ref"), str):
                    node = item.get("node")
                    if isinstance(node, dict):
                        out[item["ref"]] = node
        return out


def build_ui_tree_params(
    *,
    max_nodes: int | None = None,
    since_fingerprint: str | None = None,
    diff: bool | None = None,
    display_id: int | None = None,
    force_ocr: bool | None = None,
    accept_encoding: str | None = None,
    debug_plaintext: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for ui.tree / display.tree with optional incremental diff, force_ocr, and encoding."""
    params: dict[str, Any] = {}
    if display_id is not None:
        params["display_id"] = display_id
    if max_nodes is not None:
        params["max_nodes"] = max_nodes
    if since_fingerprint is not None and since_fingerprint.strip():
        params["since_fingerprint"] = since_fingerprint.strip()
    if diff is not None:
        params["diff"] = bool(diff)
    if force_ocr is not None:
        params["force_ocr"] = bool(force_ocr)
    if debug_plaintext is True:
        params["accept_encoding"] = "identity"
    elif accept_encoding is not None and accept_encoding.strip():
        params["accept_encoding"] = accept_encoding.strip()
    elif debug_plaintext is False:
        params["accept_encoding"] = "gzip"
    return params


def decompress_gzip_tree_data(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode and decompress a gzip-encoded tree response data dict with zip-bomb guard."""
    payload_b64 = data.get("payload_base64")
    if not isinstance(payload_b64, str) or not payload_b64:
        raise ProtocolError("gzip 读树响应缺少有效的 payload_base64", code=ERR_INVALID_PARAMS)

    compressed_bytes = decode_b64_strict(payload_b64, "payload_base64")
    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw_bytes = decomp.decompress(compressed_bytes, MAX_DECOMPRESSED_TREE_BYTES + 1)
        if len(raw_bytes) > MAX_DECOMPRESSED_TREE_BYTES or decomp.unconsumed_tail:
            raise ProtocolError("gzip 读树解压后体积超出安全上限", code=ERR_INVALID_PARAMS)
        tail = decomp.flush(MAX_DECOMPRESSED_TREE_BYTES + 1 - len(raw_bytes))
        raw_bytes += tail
        if len(raw_bytes) > MAX_DECOMPRESSED_TREE_BYTES or not decomp.eof:
            raise ProtocolError("gzip 读树解压流不完整或超出安全上限", code=ERR_INVALID_PARAMS)
    except ProtocolError:
        raise
    except Exception as exc:
        raise ProtocolError(f"gzip 读树响应解压失败: {exc}", code=ERR_INVALID_PARAMS) from exc

    try:
        restored = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError(f"gzip 读树解压后 JSON 解析失败: {exc}", code=ERR_INVALID_PARAMS) from exc
    if not isinstance(restored, dict):
        raise ProtocolError("gzip 读树解压后载荷必须为 JSON 对象", code=ERR_INVALID_PARAMS)

    if isinstance(data.get("timing_ms"), dict):
        restored["timing_ms"] = data["timing_ms"]
    if data.get("degraded") is True:
        restored["degraded"] = True
    if data.get("partial") is True:
        restored["partial"] = True
    if isinstance(data.get("degrade_reason"), str) and data["degrade_reason"].strip():
        restored.setdefault("degrade_reason", data["degrade_reason"])

    stats: dict[str, Any] = {
        "encoding": "gzip",
        "compressed_bytes": len(compressed_bytes),
        "decompressed_bytes": len(raw_bytes),
        "raw_bytes": data.get("raw_bytes", len(raw_bytes)),
        "pruned": bool(data.get("pruned", True)),
        "node_count": restored.get("node_count"),
        "truncated": bool(restored.get("truncated", False)),
    }
    return restored, stats


def build_tap_text_ocr_params(
    text: str,
    *,
    display_id: int | None = None,
) -> dict[str, Any]:
    """Build params dict for ui.tap_text_ocr / display.tap_text_ocr (v0.4.8+)."""
    cleaned = text.strip() if isinstance(text, str) else ""
    if not cleaned:
        raise ProtocolError("text 必须为非空字符串", code=ERR_INVALID_PARAMS)
    params: dict[str, Any] = {"text": cleaned}
    if display_id is not None:
        params["display_id"] = display_id
    return params


def build_tap_with_source_params(
    text: str,
    *,
    source: str = "ocr",
    display_id: int | None = None,
) -> dict[str, Any]:
    """Build params dict for ui.tap / display.tap with explicit source ('ocr' or 'a11y')."""
    cleaned_text = text.strip() if isinstance(text, str) else ""
    if not cleaned_text:
        raise ProtocolError("text 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned_source = source.strip().lower() if isinstance(source, str) else ""
    if cleaned_source not in {"ocr", "a11y"}:
        raise ProtocolError("source 仅支持 'ocr' 或 'a11y'", code=ERR_INVALID_PARAMS)
    params: dict[str, Any] = {"text": cleaned_text, "source": cleaned_source}
    if display_id is not None:
        params["display_id"] = display_id
    return params


def build_tap_by_ref_params(
    ref: str,
    *,
    fingerprint: str | None = None,
    display_id: int | None = None,
) -> dict[str, Any]:
    """Build params dict for ui.tap / display.tap by stable element ref."""
    cleaned_ref = ref.strip() if isinstance(ref, str) else ""
    if not cleaned_ref:
        raise ProtocolError("ref 必须为非空字符串", code=ERR_INVALID_PARAMS)
    params: dict[str, Any] = {"ref": cleaned_ref}
    if fingerprint is not None and fingerprint.strip():
        params["fingerprint"] = fingerprint.strip()
    if display_id is not None:
        params["display_id"] = display_id
    return params


def build_program_save_params(program: dict[str, Any]) -> dict[str, Any]:
    """Build params dict for program.save."""
    if not isinstance(program, dict):
        raise ProtocolError("program 必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)
    return {"program": program}


def build_program_run_params(
    *,
    name: str | None = None,
    program: dict[str, Any] | None = None,
    args: dict[str, Any] | None = None,
    save_on_success: bool = False,
) -> dict[str, Any]:
    """Build params dict for program.run (saved program name or inline program)."""
    params: dict[str, Any] = {}
    if program is not None:
        if not isinstance(program, dict):
            raise ProtocolError("program 必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)
        params["program"] = program
    elif name is not None and isinstance(name, str) and name.strip():
        params["name"] = name.strip()
    else:
        raise ProtocolError("program.run 必须提供 name 或 program", code=ERR_INVALID_PARAMS)
    if args is not None:
        if not isinstance(args, dict):
            raise ProtocolError("args 必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)
        params["args"] = args
    if save_on_success:
        params["save_on_success"] = True
    return params


def build_program_delete_params(name: str) -> dict[str, Any]:
    """Build params dict for program.delete."""
    cleaned = name.strip() if isinstance(name, str) else ""
    if not cleaned:
        raise ProtocolError("name 必须为非空字符串", code=ERR_INVALID_PARAMS)
    return {"name": cleaned}


def build_program_trigger_params(
    op: str,
    *,
    trigger_id: str | None = None,
    program_name: str | None = None,
    trigger_type: str | None = None,
    config: dict[str, Any] | None = None,
    enabled: bool | None = None,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and validate params dict for program.trigger (bind/list/delete/enable/disable)."""
    if not isinstance(op, str) or not op.strip():
        raise ProtocolError("op 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned_op = op.strip().lower()
    if cleaned_op not in ALLOWED_PROGRAM_TRIGGER_OPS:
        raise ProtocolError(
            f"op 仅支持 {sorted(ALLOWED_PROGRAM_TRIGGER_OPS)} 之一",
            code=ERR_INVALID_PARAMS,
        )

    params: dict[str, Any] = {"op": cleaned_op}

    if cleaned_op == "bind":
        if not isinstance(program_name, str) or not program_name.strip():
            raise ProtocolError("program.trigger(bind) 必须提供非空 program_name", code=ERR_INVALID_PARAMS)
        params["program_name"] = program_name.strip()

        if not isinstance(trigger_type, str) or trigger_type.strip().lower() not in ALLOWED_PROGRAM_TRIGGER_TYPES:
            raise ProtocolError(
                f"type 仅支持 {sorted(ALLOWED_PROGRAM_TRIGGER_TYPES)} 之一",
                code=ERR_INVALID_PARAMS,
            )
        cleaned_type = trigger_type.strip().lower()
        params["type"] = cleaned_type

        if not isinstance(config, dict):
            raise ProtocolError("program.trigger(bind) 必须提供 config 对象", code=ERR_INVALID_PARAMS)
        validated_cfg: dict[str, Any] = {}
        if "cooldown_sec" in config and config["cooldown_sec"] is not None:
            cd = config["cooldown_sec"]
            if isinstance(cd, bool) or not isinstance(cd, int) or not (MIN_TRIGGER_COOLDOWN_SEC <= cd <= MAX_TRIGGER_COOLDOWN_SEC):
                raise ProtocolError(
                    f"cooldown_sec 必须为 {MIN_TRIGGER_COOLDOWN_SEC}..{MAX_TRIGGER_COOLDOWN_SEC} 之间的整数",
                    code=ERR_INVALID_PARAMS,
                )
            validated_cfg["cooldown_sec"] = cd

        if cleaned_type == "schedule":
            mode = config.get("mode")
            if not isinstance(mode, str) or mode.strip().lower() not in ALLOWED_SCHEDULE_MODES:
                raise ProtocolError("schedule.mode 仅支持 'once' 或 'daily'", code=ERR_INVALID_PARAMS)
            cleaned_mode = mode.strip().lower()
            validated_cfg["mode"] = cleaned_mode
            if cleaned_mode == "once":
                at_ms = config.get("trigger_at_ms")
                if isinstance(at_ms, bool) or not isinstance(at_ms, int) or at_ms <= 0:
                    raise ProtocolError("schedule(once) 必须提供正整数 trigger_at_ms", code=ERR_INVALID_PARAMS)
                validated_cfg["trigger_at_ms"] = at_ms
            else:
                hour = config.get("hour")
                minute = config.get("minute")
                if isinstance(hour, bool) or not isinstance(hour, int) or not (0 <= hour <= 23):
                    raise ProtocolError("schedule(daily).hour 必须为 0..23 之间的整数", code=ERR_INVALID_PARAMS)
                if isinstance(minute, bool) or not isinstance(minute, int) or not (0 <= minute <= 59):
                    raise ProtocolError("schedule(daily).minute 必须为 0..59 之间的整数", code=ERR_INVALID_PARAMS)
                validated_cfg["hour"] = hour
                validated_cfg["minute"] = minute
        elif cleaned_type == "notification":
            pkg = config.get("package_name")
            if not isinstance(pkg, str) or not _PACKAGE_NAME_RE.match(pkg.strip()):
                raise ProtocolError("notification.package_name 必须为合法 Android 包名", code=ERR_INVALID_PARAMS)
            validated_cfg["package_name"] = pkg.strip()
            keywords = config.get("keywords")
            if not isinstance(keywords, list) or not (1 <= len(keywords) <= MAX_TRIGGER_KEYWORDS):
                raise ProtocolError(
                    f"notification.keywords 必须为 1..{MAX_TRIGGER_KEYWORDS} 项非空字符串数组",
                    code=ERR_INVALID_PARAMS,
                )
            cleaned_kws: list[str] = []
            for kw in keywords:
                if not isinstance(kw, str) or not (1 <= len(kw.strip()) <= MAX_TRIGGER_KEYWORD_LENGTH):
                    raise ProtocolError(
                        f"notification.keywords 每项必须为 1..{MAX_TRIGGER_KEYWORD_LENGTH} 位非空字符串",
                        code=ERR_INVALID_PARAMS,
                    )
                cleaned_kws.append(kw.strip())
            validated_cfg["keywords"] = cleaned_kws
            if "match_mode" in config and config["match_mode"] is not None:
                mm = config["match_mode"]
                if not isinstance(mm, str) or mm.strip().lower() not in ALLOWED_TRIGGER_MATCH_MODES:
                    raise ProtocolError("notification.match_mode 仅支持 'any' 或 'all'", code=ERR_INVALID_PARAMS)
                validated_cfg["match_mode"] = mm.strip().lower()
            if "ignore_case" in config and config["ignore_case"] is not None:
                if not isinstance(config["ignore_case"], bool):
                    raise ProtocolError("notification.ignore_case 必须为布尔值", code=ERR_INVALID_PARAMS)
                validated_cfg["ignore_case"] = config["ignore_case"]
            if "ignore_ongoing" in config and config["ignore_ongoing"] is not None:
                if not isinstance(config["ignore_ongoing"], bool):
                    raise ProtocolError("notification.ignore_ongoing 必须为布尔值", code=ERR_INVALID_PARAMS)
                validated_cfg["ignore_ongoing"] = config["ignore_ongoing"]
        elif cleaned_type == "app_open":
            pkg = config.get("package_name")
            if not isinstance(pkg, str) or not _PACKAGE_NAME_RE.match(pkg.strip()):
                raise ProtocolError("app_open.package_name 必须为合法 Android 包名", code=ERR_INVALID_PARAMS)
            validated_cfg["package_name"] = pkg.strip()

        params["config"] = validated_cfg

        if trigger_id is not None:
            if not isinstance(trigger_id, str) or not trigger_id.strip():
                raise ProtocolError("trigger_id 必须为非空字符串", code=ERR_INVALID_PARAMS)
            params["trigger_id"] = trigger_id.strip()
        if enabled is not None:
            if not isinstance(enabled, bool):
                raise ProtocolError("enabled 必须为布尔值", code=ERR_INVALID_PARAMS)
            params["enabled"] = enabled
        if args is not None:
            if not isinstance(args, dict):
                raise ProtocolError("args 必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)
            params["args"] = args
        return params

    if cleaned_op == "list":
        if program_name is not None:
            if not isinstance(program_name, str) or not program_name.strip():
                raise ProtocolError("program_name 必须为非空字符串", code=ERR_INVALID_PARAMS)
            params["program_name"] = program_name.strip()
        if trigger_type is not None:
            if not isinstance(trigger_type, str) or trigger_type.strip().lower() not in ALLOWED_PROGRAM_TRIGGER_TYPES:
                raise ProtocolError(
                    f"type 仅支持 {sorted(ALLOWED_PROGRAM_TRIGGER_TYPES)} 之一",
                    code=ERR_INVALID_PARAMS,
                )
            params["type"] = trigger_type.strip().lower()
        if enabled is not None:
            if not isinstance(enabled, bool):
                raise ProtocolError("enabled 必须为布尔值", code=ERR_INVALID_PARAMS)
            params["enabled"] = enabled
        return params

    # delete / enable / disable
    if not isinstance(trigger_id, str) or not trigger_id.strip():
        raise ProtocolError(f"program.trigger({cleaned_op}) 必须提供非空 trigger_id", code=ERR_INVALID_PARAMS)
    params["trigger_id"] = trigger_id.strip()
    return params


def build_handoff_resume_params(handoff_id: str | None = None) -> dict[str, Any]:
    """Build params dict for handoff.resume."""
    if handoff_id is None:
        return {}
    if not isinstance(handoff_id, str) or not handoff_id.strip():
        raise ProtocolError("handoff_id 必须为非空字符串", code=ERR_INVALID_PARAMS)
    return {"handoff_id": handoff_id.strip()}


def build_device_wake_params(
    *,
    reason: str | None = None,
    method: str | None = None,
    force: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for device.wake (MIUI/AOSP screen wake via Shizuku)."""
    params: dict[str, Any] = {}
    if reason is not None:
        if not isinstance(reason, str) or not reason.strip():
            raise ProtocolError("reason 必须为非空字符串", code=ERR_INVALID_PARAMS)
        cleaned_reason = reason.strip()
        if len(cleaned_reason) > MAX_DEVICE_WAKE_REASON_LENGTH:
            raise ProtocolError(
                f"reason 长度不能超过 {MAX_DEVICE_WAKE_REASON_LENGTH} 字符",
                code=ERR_INVALID_PARAMS,
            )
        params["reason"] = cleaned_reason
    if method is not None:
        if not isinstance(method, str) or not method.strip():
            raise ProtocolError("method 必须为非空字符串", code=ERR_INVALID_PARAMS)
        cleaned_method = method.strip().lower()
        if cleaned_method not in ALLOWED_DEVICE_WAKE_METHODS:
            raise ProtocolError(
                "method 仅支持 'auto'、'power_manager' 或 'keycode_wakeup'",
                code=ERR_INVALID_PARAMS,
            )
        params["method"] = cleaned_method
    if force is not None:
        if not isinstance(force, bool):
            raise ProtocolError("force 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["force"] = force
    return params


def build_ui_capture_params(
    *,
    max_width: int | None = None,
    quality: int | None = None,
) -> dict[str, Any]:
    """Build params dict for ui.capture (main-display accessibility JPEG screenshot)."""
    params: dict[str, Any] = {}
    if max_width is not None:
        if isinstance(max_width, bool) or not isinstance(max_width, int) or not (1 <= max_width <= MAX_CAPTURE_DIMENSION):
            raise ProtocolError(
                f"max_width 必须为 1..{MAX_CAPTURE_DIMENSION} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["max_width"] = max_width
    if quality is not None:
        if isinstance(quality, bool) or not isinstance(quality, int) or not (1 <= quality <= 100):
            raise ProtocolError("quality 必须为 1..100 之间的整数", code=ERR_INVALID_PARAMS)
        params["quality"] = quality
    return params


def build_ui_global_action_params(action: str) -> dict[str, Any]:
    """Build params dict for ui.global_action."""
    if not isinstance(action, str) or not action.strip():
        raise ProtocolError("action 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = action.strip().lower()
    if cleaned not in ALLOWED_GLOBAL_ACTIONS:
        raise ProtocolError(
            f"action 不支持 '{cleaned}'，仅支持: {', '.join(sorted(ALLOWED_GLOBAL_ACTIONS))}",
            code=ERR_INVALID_PARAMS,
        )
    return {"action": cleaned}


def build_media_control_params(
    command: str,
    *,
    package_name: str | None = None,
) -> dict[str, Any]:
    """Build params dict for media.control."""
    if not isinstance(command, str) or not command.strip():
        raise ProtocolError("command 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = command.strip().lower()
    if cleaned not in ALLOWED_MEDIA_COMMANDS:
        raise ProtocolError(
            f"command 不支持 '{cleaned}'，仅支持: {', '.join(sorted(ALLOWED_MEDIA_COMMANDS))}",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"command": cleaned}
    if package_name is not None:
        if not isinstance(package_name, str) or not package_name.strip():
            raise ProtocolError("package_name 必须为非空字符串", code=ERR_INVALID_PARAMS)
        cleaned_pkg = package_name.strip()
        if len(cleaned_pkg) > 256 or any(ch.isspace() for ch in cleaned_pkg):
            raise ProtocolError("package_name 格式非法", code=ERR_INVALID_PARAMS)
        params["package_name"] = cleaned_pkg
    return params


def build_device_torch_params(enabled: bool) -> dict[str, Any]:
    """Build params dict for device.torch."""
    if not isinstance(enabled, bool):
        raise ProtocolError("enabled 必须为布尔值", code=ERR_INVALID_PARAMS)
    return {"enabled": enabled}


def build_device_vibrate_params(
    *,
    duration_ms: int | None = None,
    amplitude: int | None = None,
) -> dict[str, Any]:
    """Build params dict for device.vibrate."""
    params: dict[str, Any] = {}
    if duration_ms is not None:
        if (
            isinstance(duration_ms, bool)
            or not isinstance(duration_ms, int)
            or not (MIN_VIBRATE_DURATION_MS <= duration_ms <= MAX_VIBRATE_DURATION_MS)
        ):
            raise ProtocolError(
                f"duration_ms 必须为 {MIN_VIBRATE_DURATION_MS}..{MAX_VIBRATE_DURATION_MS} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["duration_ms"] = duration_ms
    if amplitude is not None:
        if (
            isinstance(amplitude, bool)
            or not isinstance(amplitude, int)
            or not (MIN_VIBRATE_AMPLITUDE <= amplitude <= MAX_VIBRATE_AMPLITUDE)
        ):
            raise ProtocolError(
                f"amplitude 必须为 {MIN_VIBRATE_AMPLITUDE}..{MAX_VIBRATE_AMPLITUDE} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["amplitude"] = amplitude
    return params


def build_device_tts_params(
    text: str,
    *,
    language: str | None = None,
    speech_rate: float | None = None,
    pitch: float | None = None,
) -> dict[str, Any]:
    """Build params dict for device.tts (on-device lazy TTS, released after speech)."""
    if not isinstance(text, str) or not text.strip():
        raise ProtocolError("text 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned_text = text.strip()
    if len(cleaned_text) > MAX_TTS_TEXT_LENGTH:
        raise ProtocolError(
            f"text 长度不能超过 {MAX_TTS_TEXT_LENGTH} 字符",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"text": cleaned_text}
    if language is not None:
        if not isinstance(language, str) or not language.strip():
            raise ProtocolError("language 必须为非空字符串", code=ERR_INVALID_PARAMS)
        cleaned_lang = language.strip()
        if len(cleaned_lang) > MAX_TTS_LANGUAGE_LENGTH or not _TTS_LANGUAGE_RE.match(cleaned_lang):
            raise ProtocolError("language 必须为合法语言标签（如 zh-CN / en-US）", code=ERR_INVALID_PARAMS)
        params["language"] = cleaned_lang
    for key, val in (("speech_rate", speech_rate), ("pitch", pitch)):
        if val is not None:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ProtocolError(
                    f"{key} 必须为 {MIN_TTS_RATE_OR_PITCH}..{MAX_TTS_RATE_OR_PITCH} 之间的数值",
                    code=ERR_INVALID_PARAMS,
                )
            fval = float(val)
            if not math.isfinite(fval) or not (MIN_TTS_RATE_OR_PITCH <= fval <= MAX_TTS_RATE_OR_PITCH):
                raise ProtocolError(
                    f"{key} 必须为 {MIN_TTS_RATE_OR_PITCH}..{MAX_TTS_RATE_OR_PITCH} 之间的有限数值",
                    code=ERR_INVALID_PARAMS,
                )
            params[key] = fval
    return params


def _validate_package_name(package_name: str, field: str = "package_name") -> str:
    if not isinstance(package_name, str) or not package_name.strip():
        raise ProtocolError(f"{field} 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = package_name.strip()
    if len(cleaned) > 256 or not _PACKAGE_NAME_RE.match(cleaned):
        raise ProtocolError(f"{field} 格式非法", code=ERR_INVALID_PARAMS)
    return cleaned


def _validate_file_path(path: str, field: str = "path") -> str:
    if not isinstance(path, str) or not path.strip():
        raise ProtocolError(f"{field} 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = path.strip()
    if len(cleaned) > MAX_FILE_PATH_LENGTH or "\x00" in cleaned or "\r" in cleaned or "\n" in cleaned:
        raise ProtocolError(f"{field} 长度超限或包含非法控制字符", code=ERR_INVALID_PARAMS)
    if "\\" in cleaned or not cleaned.startswith("/"):
        raise ProtocolError(f"{field} 必须为白名单内的绝对 Unix 路径", code=ERR_INVALID_PARAMS)
    if any(seg in ("..", ".") for seg in cleaned.split("/")):
        raise ProtocolError(f"{field} 禁止包含 '..' 或 '.' 路径穿越段", code=ERR_INVALID_PARAMS)
    return cleaned


def build_app_force_stop_params(package_name: str) -> dict[str, Any]:
    """Build params dict for app.force_stop."""
    return {"package_name": _validate_package_name(package_name)}


def build_app_install_params(
    apk_path: str,
    *,
    expected_package_name: str | None = None,
    expected_sha256: str | None = None,
    channel: str | None = None,
) -> dict[str, Any]:
    """Build params dict for app.install (whitelisted local APK file only; remote bytes/URL forbidden)."""
    cleaned_path = _validate_file_path(apk_path, "apk_path")
    if not cleaned_path.lower().endswith(".apk"):
        raise ProtocolError("apk_path 必须指向 .apk 文件", code=ERR_INVALID_PARAMS)
    params: dict[str, Any] = {"apk_path": cleaned_path}
    if expected_package_name is not None:
        params["expected_package_name"] = _validate_package_name(
            expected_package_name, "expected_package_name"
        )
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.match(expected_sha256.strip().lower()):
            raise ProtocolError("expected_sha256 必须为 64 位十六进制 SHA-256 摘要", code=ERR_INVALID_PARAMS)
        params["expected_sha256"] = expected_sha256.strip().lower()
    if channel is not None:
        if not isinstance(channel, str) or channel.strip().lower() not in ALLOWED_APP_CHANNELS:
            raise ProtocolError("channel 仅支持 auto / dhizuku / shizuku", code=ERR_INVALID_PARAMS)
        params["channel"] = channel.strip().lower()
    return params


def build_app_uninstall_params(
    package_name: str,
    *,
    channel: str | None = None,
) -> dict[str, Any]:
    """Build params dict for app.uninstall."""
    params: dict[str, Any] = {"package_name": _validate_package_name(package_name)}
    if channel is not None:
        if not isinstance(channel, str) or channel.strip().lower() not in ALLOWED_APP_CHANNELS:
            raise ProtocolError("channel 仅支持 auto / dhizuku / shizuku", code=ERR_INVALID_PARAMS)
        params["channel"] = channel.strip().lower()
    return params


def build_app_clear_cache_params(package_name: str) -> dict[str, Any]:
    """Build params dict for app.clear_cache (cache only, never app data)."""
    return {"package_name": _validate_package_name(package_name)}


def build_file_list_params(
    path: str,
    *,
    limit: int | None = None,
    include_hidden: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for file.list."""
    params: dict[str, Any] = {"path": _validate_file_path(path)}
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_FILE_LIST_ENTRIES):
            raise ProtocolError(
                f"limit 必须为 1..{MAX_FILE_LIST_ENTRIES} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["limit"] = limit
    if include_hidden is not None:
        if not isinstance(include_hidden, bool):
            raise ProtocolError("include_hidden 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["include_hidden"] = include_hidden
    return params


def build_file_read_params(
    path: str,
    *,
    offset: int | None = None,
    length: int | None = None,
) -> dict[str, Any]:
    """Build params dict for file.read (chunked within 256 KiB E2EE envelope budget)."""
    params: dict[str, Any] = {"path": _validate_file_path(path)}
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ProtocolError("offset 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["offset"] = offset
    if length is not None:
        if isinstance(length, bool) or not isinstance(length, int) or not (1 <= length <= MAX_FILE_CHUNK_BYTES):
            raise ProtocolError(
                f"length 必须为 1..{MAX_FILE_CHUNK_BYTES} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["length"] = length
    return params


def build_file_write_params(
    path: str,
    data_base64: str,
    *,
    offset: int | None = None,
    upload_id: str | None = None,
    total_size: int | None = None,
    sha256: str | None = None,
    chunk_sha256: str | None = None,
    final: bool | None = None,
    overwrite: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for file.write (chunked temp-file write + SHA-256 verify + atomic rename)."""
    cleaned_path = _validate_file_path(path)
    if not isinstance(data_base64, str):
        raise ProtocolError("data_base64 必须为字符串", code=ERR_INVALID_PARAMS)
    raw = b"" if data_base64 == "" else decode_b64_strict(data_base64, "data_base64")
    if len(raw) > MAX_FILE_CHUNK_BYTES:
        raise ProtocolError(
            f"单片写入字节数 ({len(raw)}) 超出上限 ({MAX_FILE_CHUNK_BYTES})",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"path": cleaned_path, "data_base64": data_base64}
    eff_offset = 0 if offset is None else offset
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ProtocolError("offset 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["offset"] = offset
    eff_final = True if final is None else final
    if final is not None:
        if not isinstance(final, bool):
            raise ProtocolError("final 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["final"] = final
    if overwrite is not None:
        if not isinstance(overwrite, bool):
            raise ProtocolError("overwrite 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["overwrite"] = overwrite
    if total_size is not None:
        if isinstance(total_size, bool) or not isinstance(total_size, int) or not (0 <= total_size <= MAX_FILE_WRITE_BYTES):
            raise ProtocolError(
                f"total_size 必须为 0..{MAX_FILE_WRITE_BYTES} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["total_size"] = total_size
    if upload_id is not None:
        if not isinstance(upload_id, str) or not _SAFE_UPLOAD_ID_RE.match(upload_id.strip()):
            raise ProtocolError("upload_id 必须为 8..64 位 [A-Za-z0-9._-] 字符串", code=ERR_INVALID_PARAMS)
        params["upload_id"] = upload_id.strip()
    elif eff_offset > 0 or not eff_final:
        raise ProtocolError("多片写入必须提供 upload_id", code=ERR_INVALID_PARAMS)
    if sha256 is not None:
        if not isinstance(sha256, str) or not _SHA256_HEX_RE.match(sha256.strip().lower()):
            raise ProtocolError("sha256 必须为 64 位十六进制 SHA-256 摘要", code=ERR_INVALID_PARAMS)
        params["sha256"] = sha256.strip().lower()
    elif eff_final:
        raise ProtocolError("final=true 时必须提供 64 位十六进制 sha256 校验摘要", code=ERR_INVALID_PARAMS)
    if chunk_sha256 is not None:
        if not isinstance(chunk_sha256, str) or not _SHA256_HEX_RE.match(chunk_sha256.strip().lower()):
            raise ProtocolError("chunk_sha256 必须为 64 位十六进制 SHA-256 摘要", code=ERR_INVALID_PARAMS)
        params["chunk_sha256"] = chunk_sha256.strip().lower()
    return params


def build_file_delete_params(path: str) -> dict[str, Any]:
    """Build params dict for file.delete (whitelisted regular file + on-device confirmation)."""
    return {"path": _validate_file_path(path)}


def reassemble_file_read_chunks(chunks: list[dict[str, Any]]) -> tuple[bytes, str]:
    """Reassemble sequential file.read response data dicts and verify total_size + SHA-256."""
    if not chunks:
        raise ProtocolError("chunks 不能为空", code=ERR_INVALID_PARAMS)
    first = chunks[0]
    expected_total = first.get("total_size")
    expected_sha = first.get("sha256")
    if isinstance(expected_total, bool) or not isinstance(expected_total, int) or expected_total < 0:
        raise ProtocolError("分片缺少合法的 total_size", code=ERR_INVALID_PARAMS)
    if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.match(expected_sha.lower()):
        raise ProtocolError("分片缺少合法的 sha256", code=ERR_INVALID_PARAMS)
    expected_sha = expected_sha.lower()

    buf = bytearray()
    expected_offset = 0
    for idx, chunk in enumerate(chunks):
        offset = chunk.get("offset")
        length = chunk.get("length")
        b64 = chunk.get("data_base64")
        if offset != expected_offset:
            raise ProtocolError(
                f"分片 #{idx} offset 不连续: expected={expected_offset}, actual={offset}",
                code=ERR_INVALID_PARAMS,
            )
        if chunk.get("total_size") != expected_total or str(chunk.get("sha256", "")).lower() != expected_sha:
            raise ProtocolError("分片读取期间文件大小或 sha256 发生变化", code=ERR_INVALID_PARAMS)
        if not isinstance(b64, str):
            raise ProtocolError(f"分片 #{idx} 缺少 data_base64", code=ERR_INVALID_PARAMS)
        raw = b"" if b64 == "" else decode_b64_strict(b64, "data_base64")
        if length is not None and len(raw) != length:
            raise ProtocolError(
                f"分片 #{idx} 解码长度不匹配: expected={length}, actual={len(raw)}",
                code=ERR_INVALID_PARAMS,
            )
        chunk_sha = chunk.get("chunk_sha256")
        if isinstance(chunk_sha, str) and chunk_sha:
            actual_chunk_sha = hashlib.sha256(raw).hexdigest()
            if actual_chunk_sha != chunk_sha.lower():
                raise ProtocolError(f"分片 #{idx} chunk_sha256 校验失败", code=ERR_INVALID_PARAMS)
        buf.extend(raw)
        expected_offset += len(raw)

    if len(buf) != expected_total:
        raise ProtocolError(
            f"拼装总字节数不匹配: expected={expected_total}, actual={len(buf)}",
            code=ERR_INVALID_PARAMS,
        )
    full_bytes = bytes(buf)
    actual_sha = hashlib.sha256(full_bytes).hexdigest()
    if actual_sha != expected_sha:
        raise ProtocolError(
            f"拼装文件 SHA-256 校验失败: expected={expected_sha}, actual={actual_sha}",
            code=ERR_INVALID_PARAMS,
        )
    return full_bytes, actual_sha


def split_file_write_chunks(
    path: str,
    payload: bytes,
    *,
    chunk_size: int = MAX_FILE_CHUNK_BYTES,
    upload_id: str | None = None,
    overwrite: bool = True,
) -> list[dict[str, Any]]:
    """Split bytes into envelope-safe file.write request param dicts with per-chunk and final SHA-256."""
    cleaned_path = _validate_file_path(path)
    if not isinstance(payload, (bytes, bytearray)):
        raise ProtocolError("payload 必须为 bytes", code=ERR_INVALID_PARAMS)
    raw_bytes = bytes(payload)
    if len(raw_bytes) > MAX_FILE_WRITE_BYTES:
        raise ProtocolError(
            f"文件大小 ({len(raw_bytes)}) 超出上限 ({MAX_FILE_WRITE_BYTES})",
            code=ERR_INVALID_PARAMS,
        )
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not (1 <= chunk_size <= MAX_FILE_CHUNK_BYTES):
        raise ProtocolError(
            f"chunk_size 必须为 1..{MAX_FILE_CHUNK_BYTES} 之间的整数",
            code=ERR_INVALID_PARAMS,
        )
    full_sha = hashlib.sha256(raw_bytes).hexdigest()
    total_size = len(raw_bytes)
    if total_size <= chunk_size:
        b64 = "" if total_size == 0 else base64.b64encode(raw_bytes).decode("ascii")
        return [
            build_file_write_params(
                cleaned_path,
                b64,
                offset=0,
                upload_id=upload_id,
                total_size=total_size,
                sha256=full_sha,
                chunk_sha256=full_sha,
                final=True,
                overwrite=overwrite,
            )
        ]

    eff_upload_id = upload_id or f"upl-{uuid.uuid4().hex[:16]}"
    out: list[dict[str, Any]] = []
    offset = 0
    while offset < total_size:
        piece = raw_bytes[offset : offset + chunk_size]
        is_final = (offset + len(piece)) >= total_size
        out.append(
            build_file_write_params(
                cleaned_path,
                base64.b64encode(piece).decode("ascii"),
                offset=offset,
                upload_id=eff_upload_id,
                total_size=total_size,
                sha256=full_sha if is_final else None,
                chunk_sha256=hashlib.sha256(piece).hexdigest(),
                final=is_final,
                overwrite=overwrite,
            )
        )
        offset += len(piece)
    return out


def _is_forbidden_extra_key(key: str) -> bool:
    lower = key.strip().lower()
    if not lower:
        return True
    compact = re.sub(r"[_\-.\s]+", "", lower)
    segments = [seg for seg in re.split(r"[^a-z0-9\u4e00-\u9fff]+", lower) if seg]
    for tok in _FORBIDDEN_EXTRA_KEY_TOKENS:
        if tok in {"pin", "otp", "pwd", "cvv", "cvc"}:
            if tok in segments or compact == tok:
                return True
        elif tok in compact:
            return True
    return False


def build_notifications_list_params(
    *,
    package_name: str | None = None,
    limit: int | None = None,
    include_ongoing: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for notifications.list."""
    params: dict[str, Any] = {}
    if package_name is not None:
        params["package_name"] = _validate_package_name(package_name)
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_NOTIFICATION_LIST_LIMIT):
            raise ProtocolError(
                f"limit 必须为 1..{MAX_NOTIFICATION_LIST_LIMIT} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["limit"] = limit
    if include_ongoing is not None:
        if not isinstance(include_ongoing, bool):
            raise ProtocolError("include_ongoing 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["include_ongoing"] = include_ongoing
    return params


def build_notifications_act_params(
    key: str,
    action: str,
    *,
    action_index: int | None = None,
    action_title: str | None = None,
    reply_text: str | None = None,
) -> dict[str, Any]:
    """Build params dict for notifications.act (dismiss / open / action_button / reply)."""
    if not isinstance(key, str) or not key.strip() or len(key.strip()) > 512:
        raise ProtocolError("key 必须为 1..512 字符的非空字符串", code=ERR_INVALID_PARAMS)
    if not isinstance(action, str) or action.strip().lower() not in ALLOWED_NOTIFICATION_ACTIONS:
        raise ProtocolError(
            f"action 仅支持: {', '.join(sorted(ALLOWED_NOTIFICATION_ACTIONS))}",
            code=ERR_INVALID_PARAMS,
        )
    cleaned_action = action.strip().lower()
    params: dict[str, Any] = {"key": key.strip(), "action": cleaned_action}
    if action_index is not None:
        if isinstance(action_index, bool) or not isinstance(action_index, int) or action_index < 0:
            raise ProtocolError("action_index 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["action_index"] = action_index
    if action_title is not None:
        if not isinstance(action_title, str) or not action_title.strip():
            raise ProtocolError("action_title 必须为非空字符串", code=ERR_INVALID_PARAMS)
        params["action_title"] = action_title.strip()
    if reply_text is not None:
        if not isinstance(reply_text, str) or not reply_text.strip() or len(reply_text.strip()) > MAX_NOTIFICATION_REPLY_LENGTH:
            raise ProtocolError(
                f"reply_text 必须为 1..{MAX_NOTIFICATION_REPLY_LENGTH} 字符的非空字符串",
                code=ERR_INVALID_PARAMS,
            )
        params["reply_text"] = reply_text.strip()
    if cleaned_action == "action_button" and action_index is None and action_title is None:
        raise ProtocolError("action_button 必须提供 action_index 或 action_title", code=ERR_INVALID_PARAMS)
    if cleaned_action == "reply" and reply_text is None:
        raise ProtocolError("reply 必须提供非空 reply_text", code=ERR_INVALID_PARAMS)
    return params


def build_app_launch_params(
    *,
    package_name: str | None = None,
    uri: str | None = None,
    activity_name: str | None = None,
    extras: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build params dict for app.launch (classic launcher, explicit Activity, or ACTION_VIEW deep link)."""
    params: dict[str, Any] = {}
    if package_name is not None:
        params["package_name"] = _validate_package_name(package_name)
    if activity_name is not None:
        if package_name is None:
            raise ProtocolError("指定 activity_name 时必须同时提供 package_name", code=ERR_INVALID_PARAMS)
        if not isinstance(activity_name, str) or not activity_name.strip() or not _ACTIVITY_NAME_RE.match(activity_name.strip()) or ".." in activity_name:
            raise ProtocolError("activity_name 格式非法", code=ERR_INVALID_PARAMS)
        params["activity_name"] = activity_name.strip()
    if uri is not None:
        if not isinstance(uri, str) or not uri.strip() or len(uri.strip()) > MAX_LAUNCH_URI_LENGTH:
            raise ProtocolError("uri 必须为合法非空深链字符串", code=ERR_INVALID_PARAMS)
        cleaned_uri = uri.strip()
        if any(ord(c) < 32 for c in cleaned_uri):
            raise ProtocolError("uri 不允许包含控制字符", code=ERR_INVALID_PARAMS)
        m = _URI_SCHEME_RE.match(cleaned_uri)
        if not m:
            raise ProtocolError("uri 必须包含合法 scheme", code=ERR_INVALID_PARAMS)
        if m.group(1).lower() in BLOCKED_LAUNCH_URI_SCHEMES:
            raise ProtocolError(f"uri scheme '{m.group(1).lower()}' 被安全策略禁止", code=ERR_INVALID_PARAMS)
        params["uri"] = cleaned_uri
    if "package_name" not in params and "uri" not in params:
        raise ProtocolError("app.launch 至少需要提供 package_name 或 uri", code=ERR_INVALID_PARAMS)
    if extras is not None:
        if not isinstance(extras, dict):
            raise ProtocolError("extras 必须为字符串键值字典", code=ERR_INVALID_PARAMS)
        if len(extras) > MAX_LAUNCH_EXTRAS_COUNT:
            raise ProtocolError(f"extras 数量不能超过 {MAX_LAUNCH_EXTRAS_COUNT}", code=ERR_INVALID_PARAMS)
        clean_extras: dict[str, str] = {}
        for k, v in extras.items():
            if not isinstance(k, str) or not k.strip() or len(k.strip()) > 128:
                raise ProtocolError("extras 键名必须为 1..128 字符的非空字符串", code=ERR_INVALID_PARAMS)
            ck = k.strip()
            if _is_forbidden_extra_key(ck):
                raise ProtocolError(f"extras 禁止传入密码/验证码/凭证类敏感键名: {ck}", code=ERR_INVALID_PARAMS)
            if not isinstance(v, str) or len(v) > 1024:
                raise ProtocolError(f"extras['{ck}'] 必须为长度 <= 1024 的字符串", code=ERR_INVALID_PARAMS)
            clean_extras[ck] = v
        params["extras"] = clean_extras
    return params


def build_settings_get_params(
    *,
    key: str | None = None,
    keys: list[str] | None = None,
    stream: str | None = None,
) -> dict[str, Any]:
    """Build params dict for settings.get."""
    if key is not None and keys is not None:
        raise ProtocolError("key 与 keys 不能同时传入", code=ERR_INVALID_PARAMS)
    params: dict[str, Any] = {}
    if key is not None:
        if not isinstance(key, str) or key.strip().lower() not in ALLOWED_SETTING_KEYS:
            raise ProtocolError(
                f"key 不在白名单内（支持: {', '.join(sorted(ALLOWED_SETTING_KEYS))}）",
                code=ERR_INVALID_PARAMS,
            )
        params["key"] = key.strip().lower()
    if keys is not None:
        if not isinstance(keys, list) or not keys:
            raise ProtocolError("keys 必须为非空字符串列表", code=ERR_INVALID_PARAMS)
        cleaned_keys: list[str] = []
        for item in keys:
            if not isinstance(item, str) or item.strip().lower() not in ALLOWED_SETTING_KEYS:
                raise ProtocolError(f"keys 包含不支持的设置项: {item}", code=ERR_INVALID_PARAMS)
            cleaned_keys.append(item.strip().lower())
        params["keys"] = cleaned_keys
    if stream is not None:
        if not isinstance(stream, str) or stream.strip().lower() not in ALLOWED_VOLUME_STREAMS:
            raise ProtocolError(
                f"stream 仅支持: {', '.join(sorted(ALLOWED_VOLUME_STREAMS))}",
                code=ERR_INVALID_PARAMS,
            )
        params["stream"] = stream.strip().lower()
    return params


def build_settings_set_params(
    key: str,
    value: int | bool | str,
    *,
    stream: str | None = None,
    disable_auto: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for settings.set (whitelisted keys only; high-impact keys require confirmation)."""
    if not isinstance(key, str) or key.strip().lower() not in ALLOWED_SETTING_KEYS:
        raise ProtocolError(
            f"key 不在白名单内（支持: {', '.join(sorted(ALLOWED_SETTING_KEYS))}）",
            code=ERR_INVALID_PARAMS,
        )
    cleaned_key = key.strip().lower()
    if cleaned_key == "brightness":
        if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 255):
            raise ProtocolError("brightness 必须为 0..255 之间的整数", code=ERR_INVALID_PARAMS)
    elif cleaned_key == "brightness_mode":
        if not isinstance(value, str) or value.strip().lower() not in {"auto", "manual"}:
            raise ProtocolError("brightness_mode 仅支持 'auto' 或 'manual'", code=ERR_INVALID_PARAMS)
        value = value.strip().lower()
    elif cleaned_key in {"volume", "volume_media", "volume_ring", "volume_alarm", "volume_notification"}:
        if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 100):
            raise ProtocolError(f"{cleaned_key} 必须为 0..100 之间的整数", code=ERR_INVALID_PARAMS)
    elif cleaned_key in {"auto_rotate", "wifi", "bluetooth", "location", "airplane_mode"}:
        if not isinstance(value, bool):
            raise ProtocolError(f"{cleaned_key} 必须为布尔值", code=ERR_INVALID_PARAMS)
    elif cleaned_key == "dnd":
        if isinstance(value, bool):
            value = "priority" if value else "off"
        elif isinstance(value, str) and value.strip().lower() in ALLOWED_DND_MODES:
            value = value.strip().lower()
        else:
            raise ProtocolError("dnd 仅支持 off / priority / alarms / none 或布尔值", code=ERR_INVALID_PARAMS)

    params: dict[str, Any] = {"key": cleaned_key, "value": value}
    if stream is not None:
        if not isinstance(stream, str) or stream.strip().lower() not in ALLOWED_VOLUME_STREAMS:
            raise ProtocolError(
                f"stream 仅支持: {', '.join(sorted(ALLOWED_VOLUME_STREAMS))}",
                code=ERR_INVALID_PARAMS,
            )
        params["stream"] = stream.strip().lower()
    if disable_auto is not None:
        if not isinstance(disable_auto, bool):
            raise ProtocolError("disable_auto 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["disable_auto"] = disable_auto
    return params


def build_appops_set_params(package_name: str, op: str, mode: str) -> dict[str, Any]:
    """Build params dict for appops.set."""
    pkg = _validate_package_name(package_name)
    if not isinstance(op, str) or not _APPOP_NAME_RE.match(op.strip()):
        raise ProtocolError("op 名称格式非法", code=ERR_INVALID_PARAMS)
    if not isinstance(mode, str) or mode.strip().lower() not in ALLOWED_APPOPS_MODES:
        raise ProtocolError(
            f"mode 仅支持: {', '.join(sorted(ALLOWED_APPOPS_MODES))}",
            code=ERR_INVALID_PARAMS,
        )
    return {"package_name": pkg, "op": op.strip(), "mode": mode.strip().lower()}


def build_app_permission_set_params(package_name: str, permission: str, state: str) -> dict[str, Any]:
    """Build params dict for app.permission_set (grant / revoke runtime permission)."""
    pkg = _validate_package_name(package_name)
    if not isinstance(permission, str) or not _PERMISSION_NAME_RE.match(permission.strip()):
        raise ProtocolError("permission 必须为标准 android.permission.* 运行时权限名", code=ERR_INVALID_PARAMS)
    if not isinstance(state, str) or state.strip().lower() not in ALLOWED_PERMISSION_STATES:
        raise ProtocolError("state 仅支持 'grant' 或 'revoke'", code=ERR_INVALID_PARAMS)
    return {"package_name": pkg, "permission": permission.strip(), "state": state.strip().lower()}


def build_apps_usage_params(
    *,
    hours: int | None = None,
    top_n: int | None = None,
    package_name: str | None = None,
) -> dict[str, Any]:
    """Build params dict for apps.usage."""
    params: dict[str, Any] = {}
    if hours is not None:
        if isinstance(hours, bool) or not isinstance(hours, int) or not (1 <= hours <= 720):
            raise ProtocolError("hours 必须为 1..720 之间的整数", code=ERR_INVALID_PARAMS)
        params["hours"] = hours
    if top_n is not None:
        if isinstance(top_n, bool) or not isinstance(top_n, int) or not (1 <= top_n <= 100):
            raise ProtocolError("top_n 必须为 1..100 之间的整数", code=ERR_INVALID_PARAMS)
        params["top_n"] = top_n
    if package_name is not None:
        params["package_name"] = _validate_package_name(package_name)
    return params


def build_device_processes_params(
    *,
    package_name: str | None = None,
    limit: int | None = None,
    sort_by: str | None = None,
) -> dict[str, Any]:
    """Build params dict for device.processes."""
    params: dict[str, Any] = {}
    if package_name is not None:
        if not isinstance(package_name, str) or not package_name.strip() or len(package_name.strip()) > 128 or any(ch.isspace() for ch in package_name.strip()):
            raise ProtocolError("package_name 格式非法", code=ERR_INVALID_PARAMS)
        params["package_name"] = package_name.strip()
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_PROCESS_LIST_LIMIT):
            raise ProtocolError(f"limit 必须为 1..{MAX_PROCESS_LIST_LIMIT} 之间的整数", code=ERR_INVALID_PARAMS)
        params["limit"] = limit
    if sort_by is not None:
        if not isinstance(sort_by, str) or sort_by.strip().lower() not in ALLOWED_PROCESS_SORT_BY:
            raise ProtocolError("sort_by 仅支持 rss / pid / name", code=ERR_INVALID_PARAMS)
        params["sort_by"] = sort_by.strip().lower()
    return params


def build_device_wifi_params(
    *,
    include_scan: bool | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Build params dict for device.wifi (SSID/BSSID redacted on-device)."""
    params: dict[str, Any] = {}
    if include_scan is not None:
        if not isinstance(include_scan, bool):
            raise ProtocolError("include_scan 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["include_scan"] = include_scan
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_WIFI_SCAN_LIMIT):
            raise ProtocolError(f"limit 必须为 1..{MAX_WIFI_SCAN_LIMIT} 之间的整数", code=ERR_INVALID_PARAMS)
        params["limit"] = limit
    return params


def build_device_location_params(*, provider: str | None = None) -> dict[str, Any]:
    """Build params dict for device.location (last known location only; never stealth-enabled)."""
    params: dict[str, Any] = {}
    if provider is not None:
        if not isinstance(provider, str) or provider.strip().lower() not in ALLOWED_LOCATION_PROVIDERS:
            raise ProtocolError(
                f"provider 仅支持: {', '.join(sorted(ALLOWED_LOCATION_PROVIDERS))}",
                code=ERR_INVALID_PARAMS,
            )
        params["provider"] = provider.strip().lower()
    return params


def _check_no_shell_metachars(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProtocolError(f"{field} 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = value.strip()
    if len(cleaned) > 256 or cleaned.startswith("-") or any(ch.isspace() or ch in _SHELL_META_CHARS for ch in cleaned):
        raise ProtocolError(f"{field} 包含非法字符、空白或选项前缀", code=ERR_INVALID_PARAMS)
    return cleaned


def build_shell_readonly_params(
    template: str,
    *,
    service: str | None = None,
    sub_arg: str | None = None,
    namespace: str | None = None,
    key: str | None = None,
    target: str | None = None,
    filter: str | None = None,
    query: str | None = None,
    host: str | None = None,
    count: int | None = None,
    timeout_sec: int | None = None,
    timeout_ms: int | None = None,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Build params dict for shell.readonly (strict preset read-only templates, anti-injection)."""
    if not isinstance(template, str) or template.strip().lower() not in ALLOWED_READONLY_SHELL_TEMPLATES:
        raise ProtocolError(
            f"template 仅支持: {', '.join(sorted(ALLOWED_READONLY_SHELL_TEMPLATES))}",
            code=ERR_INVALID_PARAMS,
        )
    tpl = template.strip().lower()
    params: dict[str, Any] = {"template": tpl}

    if timeout_ms is not None:
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not (MIN_SHELL_TIMEOUT_MS <= timeout_ms <= MAX_SHELL_TIMEOUT_MS):
            raise ProtocolError(
                f"timeout_ms 必须为 {MIN_SHELL_TIMEOUT_MS}..{MAX_SHELL_TIMEOUT_MS} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["timeout_ms"] = timeout_ms
    if max_output_bytes is not None:
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not (MIN_SHELL_OUTPUT_BYTES <= max_output_bytes <= MAX_SHELL_OUTPUT_BYTES):
            raise ProtocolError(
                f"max_output_bytes 必须为 {MIN_SHELL_OUTPUT_BYTES}..{MAX_SHELL_OUTPUT_BYTES} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["max_output_bytes"] = max_output_bytes

    if tpl == "dumpsys_service":
        svc = _check_no_shell_metachars(service or "", "service").lower()
        if svc not in ALLOWED_DUMPSYS_SERVICES:
            raise ProtocolError(f"dumpsys service '{svc}' 不在只读白名单内", code=ERR_INVALID_PARAMS)
        params["service"] = svc
        if sub_arg is not None:
            params["sub_arg"] = _check_no_shell_metachars(sub_arg, "sub_arg")
    elif tpl == "settings_get":
        ns = _check_no_shell_metachars(namespace or "", "namespace").lower()
        if ns not in ALLOWED_SETTINGS_NAMESPACES:
            raise ProtocolError("namespace 仅支持 system / global / secure", code=ERR_INVALID_PARAMS)
        params["namespace"] = ns
        params["key"] = _check_no_shell_metachars(key or "", "key").lower()
    elif tpl == "pm_list":
        tgt = (target or "packages").strip().lower()
        if tgt not in ALLOWED_PM_LIST_TARGETS:
            raise ProtocolError(f"target 仅支持: {', '.join(sorted(ALLOWED_PM_LIST_TARGETS))}", code=ERR_INVALID_PARAMS)
        params["target"] = tgt
        if filter is not None:
            flt = filter.strip().lower()
            if flt not in ALLOWED_PM_PACKAGE_FILTERS:
                raise ProtocolError(f"filter 仅支持: {', '.join(sorted(ALLOWED_PM_PACKAGE_FILTERS))}", code=ERR_INVALID_PARAMS)
            params["filter"] = flt
        if query is not None:
            q = _check_no_shell_metachars(query, "query")
            if not _SAFE_PM_QUERY_RE.match(q):
                raise ProtocolError("query 仅允许 1..64 位字母/数字/点/下划线", code=ERR_INVALID_PARAMS)
            params["query"] = q
    elif tpl == "getprop":
        params["key"] = _check_no_shell_metachars(key or "", "key")
    elif tpl == "ping":
        h = _check_no_shell_metachars(host or "", "host")
        ip_m = _IPV4_RE.match(h)
        if ip_m:
            if not all(0 <= int(ip_m.group(i)) <= 255 for i in range(1, 5)):
                raise ProtocolError("ping host IPv4 地址非法", code=ERR_INVALID_PARAMS)
        elif not _HOSTNAME_RE.match(h) or len(h) > 253:
            raise ProtocolError("ping host 格式非法", code=ERR_INVALID_PARAMS)
        params["host"] = h
        if count is not None:
            if isinstance(count, bool) or not isinstance(count, int) or not (1 <= count <= 5):
                raise ProtocolError("count 必须为 1..5 之间的整数", code=ERR_INVALID_PARAMS)
            params["count"] = count
        if timeout_sec is not None:
            if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or not (1 <= timeout_sec <= 5):
                raise ProtocolError("timeout_sec 必须为 1..5 之间的整数", code=ERR_INVALID_PARAMS)
            params["timeout_sec"] = timeout_sec
    return params


# Batch 4 High-Risk constants & param builders
MAX_SHELL_EXEC_COMMAND_LENGTH = 2048
MIN_SHELL_EXEC_TIMEOUT_MS = 1000
MAX_SHELL_EXEC_TIMEOUT_MS = 30000
ALLOWED_SMS_BOXES = frozenset({"all", "inbox", "sent"})
MAX_PERSONAL_DATA_LIMIT = 50
MAX_PERSONAL_DATA_OFFSET = 10_000
MAX_CONTACT_QUERY_LENGTH = 64
MAX_CALENDAR_SPAN_MS = 365 * 24 * 3600 * 1000
MAX_SMS_SEND_LENGTH = 500
EMERGENCY_NUMBERS = frozenset(
    {
        "110",
        "119",
        "120",
        "122",
        "911",
        "112",
        "999",
        "000",
        "118",
        "08",
        "100",
        "101",
        "102",
        "108",
        "111",
        "117",
        "995",
        "997",
        "998",
        "12395",
    }
)
_PHONE_NUMBER_RE = re.compile(r"^\+?[0-9]{3,20}$")
ALLOWED_CAMERA_FACINGS = frozenset({"back", "front"})
ALLOWED_MIC_FORMATS = frozenset({"m4a", "3gp"})
MIN_MIC_RECORD_SEC = 1
MAX_MIC_RECORD_SEC = 60
MAX_CLIPBOARD_SET_LENGTH = 4096
MAX_CLIPBOARD_LABEL_LENGTH = 64
MAX_WIPE_REASON_LENGTH = 128


def _validate_phone_number_and_block_emergency(phone_number: str) -> str:
    if not isinstance(phone_number, str) or not phone_number.strip():
        raise ProtocolError("phone_number 必须为非空字符串", code=ERR_INVALID_PARAMS)
    raw = phone_number.strip()
    digits = "".join(ch for ch in raw if ch.isdigit())
    stripped_cn = (
        digits[4:]
        if digits.startswith("0086") and len(digits) > 4
        else (digits[2:] if digits.startswith("86") and 5 <= len(digits) <= 7 else None)
    )
    if digits in EMERGENCY_NUMBERS or (stripped_cn is not None and stripped_cn in EMERGENCY_NUMBERS):
        raise ProtocolError(
            "禁止向紧急号码拨号或发短信（永不放宽硬拒绝）",
            code=ERR_EMERGENCY_CALL_BLOCKED,
        )
    if len(raw) > 32 or any(ch in "*#\x00\n\r" or ord(ch) < 32 for ch in raw):
        raise ProtocolError("phone_number 格式非法或包含禁止的 USSD/控制字符", code=ERR_INVALID_PARAMS)
    cleaned = re.sub(r"[\s\-().]+", "", raw)
    if not _PHONE_NUMBER_RE.match(cleaned):
        raise ProtocolError("phone_number 必须为 3..20 位有效电话号码", code=ERR_INVALID_PARAMS)
    return cleaned


def build_shell_exec_params(
    command: str,
    *,
    timeout_ms: int | None = None,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Build params dict for shell.exec (Shizuku full shell; phone switch + per-call confirm)."""
    if not isinstance(command, str) or not command.strip():
        raise ProtocolError("command 必须为非空字符串", code=ERR_INVALID_PARAMS)
    if len(command) > MAX_SHELL_EXEC_COMMAND_LENGTH or "\x00" in command:
        raise ProtocolError(
            f"command 长度不可超过 {MAX_SHELL_EXEC_COMMAND_LENGTH} 字符且不可含 NUL 字节",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"command": command}
    if timeout_ms is not None:
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not (
            MIN_SHELL_EXEC_TIMEOUT_MS <= timeout_ms <= MAX_SHELL_EXEC_TIMEOUT_MS
        ):
            raise ProtocolError(
                f"timeout_ms 必须为 {MIN_SHELL_EXEC_TIMEOUT_MS}..{MAX_SHELL_EXEC_TIMEOUT_MS} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["timeout_ms"] = timeout_ms
    if max_output_bytes is not None:
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not (
            MIN_SHELL_OUTPUT_BYTES <= max_output_bytes <= MAX_SHELL_OUTPUT_BYTES
        ):
            raise ProtocolError(
                f"max_output_bytes 必须为 {MIN_SHELL_OUTPUT_BYTES}..{MAX_SHELL_OUTPUT_BYTES} 之间的整数",
                code=ERR_INVALID_PARAMS,
            )
        params["max_output_bytes"] = max_output_bytes
    return params


def build_data_sms_list_params(
    *,
    box: str | None = None,
    since_ms: int | None = None,
    limit: int | None = None,
    offset: int | None = None,
) -> dict[str, Any]:
    """Build params dict for data.sms_list."""
    params: dict[str, Any] = {}
    if box is not None:
        if not isinstance(box, str) or box.strip().lower() not in ALLOWED_SMS_BOXES:
            raise ProtocolError(f"box 仅支持: {', '.join(sorted(ALLOWED_SMS_BOXES))}", code=ERR_INVALID_PARAMS)
        params["box"] = box.strip().lower()
    if since_ms is not None:
        if isinstance(since_ms, bool) or not isinstance(since_ms, int) or since_ms < 0:
            raise ProtocolError("since_ms 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["since_ms"] = since_ms
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_PERSONAL_DATA_LIMIT):
            raise ProtocolError(f"limit 必须为 1..{MAX_PERSONAL_DATA_LIMIT} 之间的整数", code=ERR_INVALID_PARAMS)
        params["limit"] = limit
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or not (0 <= offset <= MAX_PERSONAL_DATA_OFFSET):
            raise ProtocolError(f"offset 必须为 0..{MAX_PERSONAL_DATA_OFFSET} 之间的整数", code=ERR_INVALID_PARAMS)
        params["offset"] = offset
    return params


def build_data_contacts_params(
    *,
    query: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
) -> dict[str, Any]:
    """Build params dict for data.contacts."""
    params: dict[str, Any] = {}
    if query is not None:
        if not isinstance(query, str) or len(query.strip()) > MAX_CONTACT_QUERY_LENGTH or any(ord(c) < 32 for c in query):
            raise ProtocolError(f"query 必须为长度 <= {MAX_CONTACT_QUERY_LENGTH} 的合法字符串", code=ERR_INVALID_PARAMS)
        if query.strip():
            params["query"] = query.strip()
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_PERSONAL_DATA_LIMIT):
            raise ProtocolError(f"limit 必须为 1..{MAX_PERSONAL_DATA_LIMIT} 之间的整数", code=ERR_INVALID_PARAMS)
        params["limit"] = limit
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or not (0 <= offset <= MAX_PERSONAL_DATA_OFFSET):
            raise ProtocolError(f"offset 必须为 0..{MAX_PERSONAL_DATA_OFFSET} 之间的整数", code=ERR_INVALID_PARAMS)
        params["offset"] = offset
    return params


def build_data_calendar_params(
    *,
    start_ms: int | None = None,
    end_ms: int | None = None,
    limit: int | None = None,
    offset: int | None = None,
) -> dict[str, Any]:
    """Build params dict for data.calendar."""
    params: dict[str, Any] = {}
    if start_ms is not None:
        if isinstance(start_ms, bool) or not isinstance(start_ms, int) or start_ms < 0:
            raise ProtocolError("start_ms 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["start_ms"] = start_ms
    if end_ms is not None:
        if isinstance(end_ms, bool) or not isinstance(end_ms, int) or end_ms < 0:
            raise ProtocolError("end_ms 必须为非负整数", code=ERR_INVALID_PARAMS)
        params["end_ms"] = end_ms
    if start_ms is not None and end_ms is not None:
        if end_ms < start_ms or (end_ms - start_ms) > MAX_CALENDAR_SPAN_MS:
            raise ProtocolError("end_ms 必须 >= start_ms 且跨度 <= 365 天", code=ERR_INVALID_PARAMS)
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_PERSONAL_DATA_LIMIT):
            raise ProtocolError(f"limit 必须为 1..{MAX_PERSONAL_DATA_LIMIT} 之间的整数", code=ERR_INVALID_PARAMS)
        params["limit"] = limit
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or not (0 <= offset <= MAX_PERSONAL_DATA_OFFSET):
            raise ProtocolError(f"offset 必须为 0..{MAX_PERSONAL_DATA_OFFSET} 之间的整数", code=ERR_INVALID_PARAMS)
        params["offset"] = offset
    return params


def build_telephony_call_params(phone_number: str) -> dict[str, Any]:
    """Build params dict for telephony.call (blocks emergency numbers locally too)."""
    cleaned = _validate_phone_number_and_block_emergency(phone_number)
    return {"phone_number": cleaned}


def build_telephony_sms_send_params(phone_number: str, message: str) -> dict[str, Any]:
    """Build params dict for telephony.sms_send (blocks emergency numbers & caps length)."""
    cleaned = _validate_phone_number_and_block_emergency(phone_number)
    if not isinstance(message, str) or not message.strip() or len(message) > MAX_SMS_SEND_LENGTH:
        raise ProtocolError(
            f"message 必须为非空字符串且长度不超过 {MAX_SMS_SEND_LENGTH} 字符",
            code=ERR_INVALID_PARAMS,
        )
    if any(ord(ch) < 32 and ch not in "\n\r\t" for ch in message):
        raise ProtocolError("message 包含非法控制字符", code=ERR_INVALID_PARAMS)
    return {"phone_number": cleaned, "message": message}


def build_device_camera_capture_params(
    *,
    facing: str | None = None,
    max_width: int | None = None,
    quality: int | None = None,
) -> dict[str, Any]:
    """Build params dict for device.camera_capture."""
    params: dict[str, Any] = {}
    if facing is not None:
        if not isinstance(facing, str) or facing.strip().lower() not in ALLOWED_CAMERA_FACINGS:
            raise ProtocolError("facing 仅支持 back / front", code=ERR_INVALID_PARAMS)
        params["facing"] = facing.strip().lower()
    if max_width is not None:
        if isinstance(max_width, bool) or not isinstance(max_width, int) or not (1 <= max_width <= MAX_CAPTURE_DIMENSION):
            raise ProtocolError(f"max_width 必须为 1..{MAX_CAPTURE_DIMENSION} 之间的整数", code=ERR_INVALID_PARAMS)
        params["max_width"] = max_width
    if quality is not None:
        if isinstance(quality, bool) or not isinstance(quality, int) or not (1 <= quality <= 100):
            raise ProtocolError("quality 必须为 1..100 之间的整数", code=ERR_INVALID_PARAMS)
        params["quality"] = quality
    return params


def build_device_mic_record_params(
    duration_sec: int,
    *,
    format: str | None = None,
) -> dict[str, Any]:
    """Build params dict for device.mic_record (hard cap 1..60s)."""
    if isinstance(duration_sec, bool) or not isinstance(duration_sec, int) or not (
        MIN_MIC_RECORD_SEC <= duration_sec <= MAX_MIC_RECORD_SEC
    ):
        raise ProtocolError(
            f"duration_sec 必须为 {MIN_MIC_RECORD_SEC}..{MAX_MIC_RECORD_SEC} 之间的整数",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"duration_sec": duration_sec}
    if format is not None:
        if not isinstance(format, str) or format.strip().lower() not in ALLOWED_MIC_FORMATS:
            raise ProtocolError("format 仅支持 m4a / 3gp", code=ERR_INVALID_PARAMS)
        params["format"] = format.strip().lower()
    return params


def build_clipboard_set_params(
    text: str,
    *,
    label: str | None = None,
    sensitive: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for clipboard.set (hard cap 4096 chars)."""
    if not isinstance(text, str):
        raise ProtocolError("text 必须为字符串", code=ERR_INVALID_PARAMS)
    if len(text) > MAX_CLIPBOARD_SET_LENGTH or "\x00" in text:
        raise ProtocolError(
            f"text 长度不可超过 {MAX_CLIPBOARD_SET_LENGTH} 字符且不可含 NUL 字节",
            code=ERR_INVALID_PARAMS,
        )
    params: dict[str, Any] = {"text": text}
    if label is not None:
        if not isinstance(label, str) or not label.strip() or len(label.strip()) > MAX_CLIPBOARD_LABEL_LENGTH or any(ord(c) < 32 for c in label):
            raise ProtocolError(f"label 必须为 1..{MAX_CLIPBOARD_LABEL_LENGTH} 字符的非控制字符串", code=ERR_INVALID_PARAMS)
        params["label"] = label.strip()
    if sensitive is not None:
        if not isinstance(sensitive, bool):
            raise ProtocolError("sensitive 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["sensitive"] = sensitive
    return params


def build_device_wipe_params(
    *,
    reason: str | None = None,
    wipe_external_storage: bool | None = None,
) -> dict[str, Any]:
    """Build params dict for device.wipe (double-OFF + local UI arm + passphrase required on-device)."""
    params: dict[str, Any] = {}
    if reason is not None:
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > MAX_WIPE_REASON_LENGTH or any(ord(c) < 32 for c in reason):
            raise ProtocolError(f"reason 必须为 1..{MAX_WIPE_REASON_LENGTH} 字符的非控制字符串", code=ERR_INVALID_PARAMS)
        params["reason"] = reason.strip()
    if wipe_external_storage is not None:
        if not isinstance(wipe_external_storage, bool):
            raise ProtocolError("wipe_external_storage 必须为布尔值", code=ERR_INVALID_PARAMS)
        params["wipe_external_storage"] = wipe_external_storage
    return params


def parse_ui_tree_data(data: dict[str, Any]) -> UiTreeSnapshotSummary:
    """Parse ui.tree / display.tree response data payload into UiTreeSnapshotSummary."""
    nodes_raw = data.get("nodes")
    nodes_tuple = (
        tuple(item for item in nodes_raw if isinstance(item, dict))
        if isinstance(nodes_raw, list)
        else ()
    )
    diff_raw = data.get("diff")
    ocr_blocks_raw = data.get("ocr_blocks")
    ocr_blocks_tuple = (
        tuple(item for item in ocr_blocks_raw if isinstance(item, dict))
        if isinstance(ocr_blocks_raw, list)
        else ()
    )
    return UiTreeSnapshotSummary(
        fingerprint=str(data.get("fingerprint") or ""),
        unchanged=bool(data.get("unchanged", False)),
        diff_mode=str(data.get("diff_mode") or "full"),
        previous_fingerprint=(
            str(data["previous_fingerprint"])
            if isinstance(data.get("previous_fingerprint"), str)
            else None
        ),
        package_name=(
            str(data["package_name"])
            if isinstance(data.get("package_name"), str)
            else None
        ),
        activity_class=(
            str(data["activity_class"])
            if isinstance(data.get("activity_class"), str)
            else None
        ),
        source=(
            str(data["source"])
            if isinstance(data.get("source"), str) and data["source"].strip()
            else None
        ),
        node_count=int(data.get("node_count") or 0),
        ref_count=int(data.get("ref_count") or 0),
        snapshot_ts_ms=int(data.get("snapshot_ts_ms") or 0),
        nodes=nodes_tuple,
        diff=diff_raw if isinstance(diff_raw, dict) else None,
        ocr_triggered=bool(data.get("ocr_triggered", False)),
        ocr_trigger_reason=(
            str(data["ocr_trigger_reason"])
            if isinstance(data.get("ocr_trigger_reason"), str)
            else None
        ),
        ocr_engine=(
            str(data["ocr_engine"])
            if isinstance(data.get("ocr_engine"), str)
            else None
        ),
        ocr_block_count=int(data.get("ocr_block_count") or len(ocr_blocks_tuple)),
        ocr_blocks=ocr_blocks_tuple,
        ocr_error=(
            str(data["ocr_error"])
            if isinstance(data.get("ocr_error"), str)
            else None
        ),
        degraded=bool(data.get("degraded", False)),
        partial=bool(data.get("partial", False)),
        degrade_reason=(
            str(data["degrade_reason"])
            if isinstance(data.get("degrade_reason"), str) and data["degrade_reason"].strip()
            else None
        ),
        timing_ms=data["timing_ms"] if isinstance(data.get("timing_ms"), dict) else None,
    )


class BrainClient:
    """Phase 1 Brain client implementing E2EE, mutual ECDSA auth, and urllib TLS transport."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        seq_store: MonotonicSeqStore | None = None,
        replay_guard: ReplayGuard | None = None,
        warn_key_permissions: bool = True,
        debug_plaintext_tree: bool | None = None,
    ) -> None:
        self.config = config
        self._seq_store = seq_store or MonotonicSeqStore(config.seq_state_path)
        self._replay_guard = replay_guard or ReplayGuard()
        self._warn_key_permissions = warn_key_permissions
        self._debug_plaintext_tree = (
            bool(config.debug_plaintext_tree)
            if debug_plaintext_tree is None
            else bool(debug_plaintext_tree)
        )

        self._brain_sign_key: ec.EllipticCurvePrivateKey | None = None
        self._brain_ecdh_key: ec.EllipticCurvePrivateKey | None = None
        self._phone_sign_pub: ec.EllipticCurvePublicKey | None = None
        self._phone_ecdh_pub: ec.EllipticCurvePublicKey | None = None
        self._pending: dict[str, PendingTask] = {}

    def _ensure_keys_loaded(self) -> None:
        if self._brain_sign_key is None:
            self._brain_sign_key = load_private_key(
                self.config.brain_sign_key_path,
                warn_permissions=self._warn_key_permissions,
            )
        if self._brain_ecdh_key is None:
            ecdh_path = self.config.effective_brain_ecdh_key_path
            if Path(ecdh_path).resolve() == Path(self.config.brain_sign_key_path).resolve():
                self._brain_ecdh_key = self._brain_sign_key
            else:
                self._brain_ecdh_key = load_private_key(
                    ecdh_path,
                    warn_permissions=self._warn_key_permissions,
                )
        if self._phone_sign_pub is None:
            self._phone_sign_pub = load_public_key(
                self.config.phone_sign_pubkey,
                source="phone_sign_pubkey",
            )
        if self._phone_ecdh_pub is None:
            self._phone_ecdh_pub = load_public_key(
                self.config.effective_phone_ecdh_pubkey,
                source="phone_ecdh_pubkey",
            )

    def build_ssl_context(self) -> ssl.SSLContext:
        """Build a strict TLS SSLContext (verification always enabled, optional custom CA & mTLS)."""
        cafile = self.config.tls_ca_file
        if cafile and not Path(cafile).is_file():
            raise ConfigError(f"自定义 CA 证书文件不存在: {cafile}")
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        if self.config.tls_client_cert_file:
            cert_path = Path(self.config.tls_client_cert_file)
            if not cert_path.is_file():
                raise ConfigError(f"客户端证书文件不存在: {cert_path}")
            key_path = self.config.tls_client_key_file
            if key_path and not Path(key_path).is_file():
                raise ConfigError(f"客户端私钥文件不存在: {key_path}")
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=key_path)
        return ctx

    def _sanitize_error_text(self, text: str) -> str:
        """Ensure brain_token can never appear in any raised error string."""
        if self.config.brain_token and self.config.brain_token in text:
            return text.replace(self.config.brain_token, "***REDACTED***")
        return text

    def _http_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        auth: bool = False,
        timeout: float = 15.0,
        max_response_bytes: int = MAX_ENVELOPE_BYTES,
    ) -> tuple[int, bytes]:
        base_url = self.config.validate_relay_url()
        url = f"{base_url}{path}"
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        if auth:
            headers["Authorization"] = f"Bearer {self.config.brain_token}"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        ssl_ctx = self.build_ssl_context() if url.startswith("https://") else None

        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                status = int(resp.status)
                raw = resp.read(max_response_bytes + 1)
                if len(raw) > max_response_bytes:
                    raise ProtocolError("中继响应超过上限", code=ERR_INVALID_PARAMS)
                return status, raw
        except urllib.error.HTTPError as exc:
            raw_err = b""
            try:
                raw_err = exc.read(MAX_ENVELOPE_BYTES)
            except Exception:
                pass
            parsed_err: dict[str, Any] | None = None
            err_code = ERR_RELAY_TIMEOUT if exc.code == 404 else ERR_INVALID_PARAMS
            err_msg = f"中继返回 HTTP {exc.code}"
            if raw_err:
                try:
                    decoded = json.loads(raw_err.decode("utf-8"))
                    if isinstance(decoded, dict):
                        parsed_err = decoded
                        if isinstance(decoded.get("code"), str):
                            err_code = decoded["code"]
                        if isinstance(decoded.get("message"), str):
                            err_msg = f"中继返回 HTTP {exc.code}: {decoded['message']}"
                        elif isinstance(decoded.get("error"), str):
                            err_msg = f"中继返回 HTTP {exc.code}: {decoded['error']}"
                except Exception:
                    pass
            raise RelayHTTPError(
                self._sanitize_error_text(err_msg),
                status_code=int(exc.code),
                code=err_code,
                response_body=parsed_err,
            ) from exc
        except urllib.error.URLError as exc:
            raise RelayHTTPError(
                self._sanitize_error_text(f"连接中继失败: {exc.reason}"),
                code=ERR_RELAY_TIMEOUT,
            ) from exc
        except TimeoutError as exc:
            raise RelayHTTPError(
                "请求中继超时",
                code=ERR_RELAY_TIMEOUT,
            ) from exc

    def health(self, *, timeout: float = 10.0) -> dict[str, Any]:
        """Call GET /healthz without leaking authentication tokens."""
        status, raw = self._http_request("GET", "/healthz", auth=False, timeout=timeout)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise RelayHTTPError(f"/healthz 返回非法 JSON: {exc}", status_code=status) from exc
        if not isinstance(parsed, dict):
            raise RelayHTTPError("/healthz 返回非 JSON 对象", status_code=status)
        return parsed

    def create_task_envelope(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        ttl_seconds: int | None = None,
        task_id: str | None = None,
        now: int | None = None,
        allow_program: bool = False,
        allow_handoff: bool = False,
        allow_operations: bool = False,
        allow_virtual_display: bool = False,
        allow_high_risk: bool = False,
        debug_plaintext_tree: bool | None = None,
    ) -> tuple[dict[str, Any], ActionPolicyDecision]:
        """Evaluate client whitelist and construct an encrypted & signed task.request envelope."""
        # Reject forbidden actions locally BEFORE allocating seq or encrypting.
        decision = evaluate_action(
            action,
            allow_program=allow_program,
            allow_handoff=allow_handoff,
            allow_operations=allow_operations,
            allow_virtual_display=allow_virtual_display,
            allow_high_risk=allow_high_risk,
        )

        if params is None:
            payload_params: dict[str, Any] = {}
        elif isinstance(params, dict):
            payload_params = dict(params)
        else:
            raise ProtocolError("params 必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)

        use_plaintext = (
            self._debug_plaintext_tree
            if debug_plaintext_tree is None
            else bool(debug_plaintext_tree)
        )
        if decision.action in TREE_ACTIONS and "accept_encoding" not in payload_params and not use_plaintext:
            payload_params["accept_encoding"] = "gzip"

        self._ensure_keys_loaded()
        assert self._brain_sign_key is not None
        assert self._phone_ecdh_pub is not None

        resolved_task_id = task_id or str(uuid.uuid4())
        seq = self._seq_store.next_seq()
        ttl = self.config.default_ttl_seconds if ttl_seconds is None else ttl_seconds

        inner_payload = {
            "action": decision.action,
            "params": payload_params,
            "requires_approval": decision.requires_approval,
        }
        envelope = build_envelope(
            msg_type=MSG_TYPE_REQUEST,
            task_id=resolved_task_id,
            seq=seq,
            sender_id=self.config.sender_id,
            recipient_id=self.config.device_id,
            inner_payload=inner_payload,
            sender_sign_key=self._brain_sign_key,
            recipient_ecdh_pubkey=self._phone_ecdh_pub,
            issued_at=now,
            ttl_seconds=ttl,
        )
        return envelope, decision

    def _maybe_decompress_response(
        self,
        inner: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        data = inner.get("data")
        if not isinstance(data, dict):
            return inner, None
        encoding = data.get("encoding")
        if encoding != "gzip":
            return inner, None

        restored_data, stats = decompress_gzip_tree_data(data)
        logger.info(
            "Decompressed tree response: encoding=%s compressed_bytes=%d decompressed_bytes=%d raw_bytes=%s node_count=%s truncated=%s",
            stats["encoding"],
            stats["compressed_bytes"],
            stats["decompressed_bytes"],
            stats["raw_bytes"],
            stats["node_count"],
            stats["truncated"],
        )
        restored_inner = dict(inner)
        restored_inner["data"] = restored_data
        return restored_inner, stats

    def verify_and_decrypt_response(
        self,
        response_envelope: dict[str, Any] | bytes | str,
        *,
        expected_task_id: str,
        expected_seq: int,
        now: int | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Verify phone ECDSA signature, check expiry/replay, decrypt, and decompress if gzipped."""
        self._ensure_keys_loaded()
        assert self._phone_sign_pub is not None
        assert self._brain_ecdh_key is not None

        meta, inner = open_envelope(
            response_envelope,
            expected_msg_type=MSG_TYPE_RESPONSE,
            expected_sender_id=self.config.device_id,
            expected_recipient_id=self.config.sender_id,
            sender_sign_pubkey=self._phone_sign_pub,
            recipient_ecdh_key=self._brain_ecdh_key,
            expected_task_id=expected_task_id,
            expected_seq=expected_seq,
            replay_guard=self._replay_guard,
            now=now,
        )
        inner, comp_stats = self._maybe_decompress_response(inner)
        if comp_stats is not None:
            meta = dict(meta)
            meta["compression"] = comp_stats
        return meta, inner

    def submit(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
        allow_program: bool = False,
        allow_handoff: bool = False,
        allow_operations: bool = False,
        allow_virtual_display: bool = False,
        allow_high_risk: bool = False,
        debug_plaintext_tree: bool | None = None,
    ) -> TaskResult:
        """Submit a task to POST /v1/tasks?wait_ms=... and verify/decrypt any response."""
        # Check client policy first so forbidden actions fail immediately even offline.
        decision = evaluate_action(
            action,
            allow_program=allow_program,
            allow_handoff=allow_handoff,
            allow_operations=allow_operations,
            allow_virtual_display=allow_virtual_display,
            allow_high_risk=allow_high_risk,
        )
        self.config.validate_for_submit()

        resolved_wait = self.config.default_wait_ms if wait_ms is None else wait_ms
        if isinstance(resolved_wait, bool) or not isinstance(resolved_wait, int) or not (0 <= resolved_wait <= MAX_WAIT_MS):
            raise ProtocolError(
                f"wait_ms 必须在 0..{MAX_WAIT_MS} 范围内",
                code=ERR_INVALID_PARAMS,
            )

        envelope, decision = self.create_task_envelope(
            decision.action,
            params,
            ttl_seconds=ttl_seconds,
            allow_program=allow_program,
            allow_handoff=allow_handoff,
            allow_operations=allow_operations,
            allow_virtual_display=allow_virtual_display,
            allow_high_risk=allow_high_risk,
            debug_plaintext_tree=debug_plaintext_tree,
        )
        task_id = envelope["task_id"]
        seq = envelope["seq"]
        self._pending[task_id] = PendingTask(
            task_id=task_id,
            seq=seq,
            action=decision.action,
            requires_approval=decision.requires_approval,
        )

        body = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        query = urllib.parse.urlencode({"wait_ms": resolved_wait})
        http_timeout = max(10.0, resolved_wait / 1000.0 + 10.0)
        status, raw = self._http_request(
            "POST",
            f"/v1/tasks?{query}",
            body=body,
            auth=True,
            timeout=http_timeout,
        )

        if status == 200:
            meta, inner = self.verify_and_decrypt_response(
                raw,
                expected_task_id=task_id,
                expected_seq=seq,
            )
            self._pending.pop(task_id, None)
            return TaskResult(
                status="completed",
                task_id=task_id,
                seq=seq,
                action=decision.action,
                requires_approval=decision.requires_approval,
                response=inner,
                response_envelope_meta={
                    "sender_id": meta["sender_id"],
                    "recipient_id": meta["recipient_id"],
                    "issued_at": meta["issued_at"],
                    "expires_at": meta["expires_at"],
                    **({"compression": meta["compression"]} if "compression" in meta else {}),
                },
            )

        if status == 202:
            relay_body = json.loads(raw.decode("utf-8"))
            return TaskResult(
                status="pending",
                task_id=task_id,
                seq=seq,
                action=decision.action,
                requires_approval=decision.requires_approval,
                relay_status=relay_body if isinstance(relay_body, dict) else {"raw": relay_body},
            )

        raise RelayHTTPError(f"中继返回未预期状态码 HTTP {status}", status_code=status)

    def fetch_ui_tree(
        self,
        *,
        max_nodes: int | None = None,
        since_fingerprint: str | None = None,
        diff: bool | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
        debug_plaintext_tree: bool | None = None,
    ) -> TaskResult:
        """Submit ui.tree with optional incremental diff / fingerprint parameters."""
        params = build_ui_tree_params(
            max_nodes=max_nodes,
            since_fingerprint=since_fingerprint,
            diff=diff,
        )
        return self.submit(
            "ui.tree",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            debug_plaintext_tree=debug_plaintext_tree,
        )

    def program_save(
        self,
        program: dict[str, Any],
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Save a Guarded Program on the phone executor."""
        return self.submit(
            "program.save",
            build_program_save_params(program),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )

    def program_list(
        self,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """List saved Guarded Programs (metadata only; no sensitive parameter values)."""
        return self.submit(
            "program.list",
            {},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )

    def program_run(
        self,
        *,
        name: str | None = None,
        program: dict[str, Any] | None = None,
        args: dict[str, Any] | None = None,
        save_on_success: bool = False,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Run a saved or inline Guarded Program on the phone executor."""
        return self.submit(
            "program.run",
            build_program_run_params(
                name=name,
                program=program,
                args=args,
                save_on_success=save_on_success,
            ),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )

    def program_delete(
        self,
        name: str,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Delete a saved Guarded Program on the phone executor."""
        return self.submit(
            "program.delete",
            build_program_delete_params(name),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )

    def program_trigger(
        self,
        op: str,
        *,
        trigger_id: str | None = None,
        program_name: str | None = None,
        trigger_type: str | None = None,
        config: dict[str, Any] | None = None,
        enabled: bool | None = None,
        args: dict[str, Any] | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Bind, list, delete, enable, or disable Guarded Program triggers (schedule/notification/app_open)."""
        return self.submit(
            "program.trigger",
            build_program_trigger_params(
                op,
                trigger_id=trigger_id,
                program_name=program_name,
                trigger_type=trigger_type,
                config=config,
                enabled=enabled,
                args=args,
            ),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )

    def handoff_resume(
        self,
        *,
        handoff_id: str | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Resume an active password/OTP handoff session on the phone executor."""
        return self.submit(
            "handoff.resume",
            build_handoff_resume_params(handoff_id),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_handoff=True,
        )

    def shell_exec(
        self,
        command: str,
        *,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Execute a bounded non-interactive shell command via Shizuku (local switch + per-call confirm)."""
        return self.submit(
            "shell.exec",
            build_shell_exec_params(command, timeout_ms=timeout_ms, max_output_bytes=max_output_bytes),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def data_sms_list(
        self,
        *,
        box: str | None = None,
        since_ms: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Read paginated redacted SMS list (local switch + permission + per-call confirm)."""
        return self.submit(
            "data.sms_list",
            build_data_sms_list_params(box=box, since_ms=since_ms, limit=limit, offset=offset),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def data_contacts(
        self,
        *,
        query: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Read paginated masked contacts list (local switch + permission + per-call confirm)."""
        return self.submit(
            "data.contacts",
            build_data_contacts_params(query=query, limit=limit, offset=offset),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def data_calendar(
        self,
        *,
        start_ms: int | None = None,
        end_ms: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Read paginated redacted calendar events (local switch + permission + per-call confirm)."""
        return self.submit(
            "data.calendar",
            build_data_calendar_params(start_ms=start_ms, end_ms=end_ms, limit=limit, offset=offset),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def telephony_call(
        self,
        phone_number: str,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Place a phone call (emergency numbers hard-blocked; local switch + permission + per-call confirm)."""
        return self.submit(
            "telephony.call",
            build_telephony_call_params(phone_number),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def telephony_sms_send(
        self,
        phone_number: str,
        message: str,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Send an SMS (emergency numbers hard-blocked; local switch + permission + per-call confirm)."""
        return self.submit(
            "telephony.sms_send",
            build_telephony_sms_send_params(phone_number, message),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def device_camera_capture(
        self,
        *,
        facing: str | None = None,
        max_width: int | None = None,
        quality: int | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Capture a photo within E2EE envelope budget (refused if screen off/locked; local switch + confirm)."""
        return self.submit(
            "device.camera_capture",
            build_device_camera_capture_params(facing=facing, max_width=max_width, quality=quality),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def device_mic_record(
        self,
        duration_sec: int,
        *,
        format: str | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Record bounded audio (<=60s) into whitelisted dir for file.read retrieval (local switch + confirm)."""
        return self.submit(
            "device.mic_record",
            build_device_mic_record_params(duration_sec, format=format),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def clipboard_get(
        self,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Read clipboard when foreground (explicitly returns ERR_CLIPBOARD_BACKGROUND_RESTRICTED in background)."""
        return self.submit(
            "clipboard.get",
            {},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def clipboard_set(
        self,
        text: str,
        *,
        label: str | None = None,
        sensitive: bool | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Write bounded text (<=4096 chars) to system clipboard (local switch + per-call confirm)."""
        return self.submit(
            "clipboard.set",
            build_clipboard_set_params(text, label=label, sensitive=sensitive),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def device_lock(
        self,
        *,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Lock device screen (local switch + per-call confirm)."""
        return self.submit(
            "device.lock",
            {},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def device_wipe(
        self,
        *,
        reason: str | None = None,
        wipe_external_storage: bool | None = None,
        wait_ms: int | None = None,
        ttl_seconds: int | None = None,
    ) -> TaskResult:
        """Request device wipe (double default-OFF: requires local switch + time-limited local UI pre-arm + passphrase confirmation)."""
        return self.submit(
            "device.wipe",
            build_device_wipe_params(reason=reason, wipe_external_storage=wipe_external_storage),
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_high_risk=True,
        )

    def poll_response(
        self,
        task_id: str,
        *,
        expected_seq: int | None = None,
        timeout: float = 15.0,
    ) -> TaskResult:
        """Poll GET /v1/tasks/{task_id}/response and verify/decrypt if ready."""
        self.config.validate_for_submit()

        pending = self._pending.get(task_id)
        seq_to_expect = expected_seq if expected_seq is not None else (pending.seq if pending else None)
        if seq_to_expect is None:
            raise ProtocolError(
                "轮询响应必须提供 expected_seq 或使用同实例 submit 返回的挂起任务",
                code=ERR_REPLAY_DETECTED,
            )

        safe_task_id = urllib.parse.quote(task_id, safe="")
        status, raw = self._http_request(
            "GET",
            f"/v1/tasks/{safe_task_id}/response",
            auth=True,
            timeout=timeout,
        )

        if status == 200:
            meta, inner = self.verify_and_decrypt_response(
                raw,
                expected_task_id=task_id,
                expected_seq=seq_to_expect,
            )
            self._pending.pop(task_id, None)
            return TaskResult(
                status="completed",
                task_id=task_id,
                seq=seq_to_expect,
                action=pending.action if pending else None,
                requires_approval=pending.requires_approval if pending else None,
                response=inner,
                response_envelope_meta={
                    "sender_id": meta["sender_id"],
                    "recipient_id": meta["recipient_id"],
                    "issued_at": meta["issued_at"],
                    "expires_at": meta["expires_at"],
                    **({"compression": meta["compression"]} if "compression" in meta else {}),
                },
            )

        if status == 202:
            relay_body = json.loads(raw.decode("utf-8"))
            return TaskResult(
                status="pending",
                task_id=task_id,
                seq=seq_to_expect,
                action=pending.action if pending else None,
                requires_approval=pending.requires_approval if pending else None,
                relay_status=relay_body if isinstance(relay_body, dict) else {"raw": relay_body},
            )

        raise RelayHTTPError(f"中继返回未预期状态码 HTTP {status}", status_code=status)

    def verify_and_decrypt_event(
        self,
        event_envelope: dict[str, Any] | bytes | str,
        *,
        expected_msg_types: tuple[str, ...] | frozenset[str] = ALLOWED_EVENT_MSG_TYPES,
        now: int | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Verify phone ECDSA signature, check expiry/replay, and decrypt an event envelope."""
        self._ensure_keys_loaded()
        assert self._phone_sign_pub is not None
        assert self._brain_ecdh_key is not None

        return open_envelope(
            event_envelope,
            expected_msg_type=expected_msg_types,
            expected_sender_id=self.config.device_id,
            expected_recipient_id=self.config.sender_id,
            sender_sign_pubkey=self._phone_sign_pub,
            recipient_ecdh_key=self._brain_ecdh_key,
            replay_guard=self._replay_guard,
            now=now,
        )

    def poll_events(
        self,
        *,
        wait_ms: int = 0,
        event_types: tuple[str, ...] | list[str] | frozenset[str] | None = None,
        timeout: float | None = None,
    ) -> list[DeviceEvent]:
        """Long-poll GET /v1/events?wait_ms=... and verify/decrypt queued device event envelopes."""
        self.config.validate_for_submit()
        if isinstance(wait_ms, bool) or not isinstance(wait_ms, int) or not (0 <= wait_ms <= MAX_WAIT_MS):
            raise ProtocolError(
                f"wait_ms 必须在 0..{MAX_WAIT_MS} 范围内",
                code=ERR_INVALID_PARAMS,
            )

        allowed_types: tuple[str, ...] = ALLOWED_EVENT_MSG_TYPES
        filter_types: frozenset[str] | None = None
        if event_types is not None:
            cleaned = tuple(t.strip() for t in event_types if isinstance(t, str) and t.strip())
            invalid = [t for t in cleaned if t not in ALLOWED_EVENT_MSG_TYPES]
            if invalid:
                raise ProtocolError(f"不支持的事件类型: {invalid!r}", code=ERR_INVALID_PARAMS)
            if cleaned:
                filter_types = frozenset(cleaned)

        query = urllib.parse.urlencode({"wait_ms": wait_ms})
        http_timeout = timeout if timeout is not None else max(10.0, wait_ms / 1000.0 + 10.0)
        status, raw = self._http_request(
            "GET",
            f"/v1/events?{query}",
            auth=True,
            timeout=http_timeout,
            max_response_bytes=MAX_EVENTS_BATCH_BYTES,
        )
        if status != 200:
            raise RelayHTTPError(f"中继返回未预期状态码 HTTP {status}", status_code=status)

        try:
            envelopes = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ProtocolError(f"/v1/events 返回非法 JSON: {exc}", code=ERR_INVALID_PARAMS) from exc
        if not isinstance(envelopes, list):
            raise ProtocolError("/v1/events 必须返回 JSON 数组", code=ERR_INVALID_PARAMS)

        events: list[DeviceEvent] = []
        for item in envelopes:
            meta, inner = self.verify_and_decrypt_event(item, expected_msg_types=allowed_types)
            if filter_types is not None and meta["msg_type"] not in filter_types:
                continue
            events.append(
                DeviceEvent(
                    msg_type=meta["msg_type"],
                    task_id=meta["task_id"],
                    seq=meta["seq"],
                    payload=inner,
                    envelope_meta={
                        "sender_id": meta["sender_id"],
                        "recipient_id": meta["recipient_id"],
                        "issued_at": meta["issued_at"],
                        "expires_at": meta["expires_at"],
                    },
                )
            )
        return events
