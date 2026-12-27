"""MCP tool definitions, strict parameter validation, and action mapping onto BrainClient."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Callable

from .bridge import (
    ALLOWED_APP_CHANNELS,
    ALLOWED_APPOPS_MODES,
    ALLOWED_CAMERA_FACINGS,
    ALLOWED_DEVICE_WAKE_METHODS,
    ALLOWED_DND_MODES,
    ALLOWED_DUMPSYS_SERVICES,
    ALLOWED_EVENT_MSG_TYPES,
    ALLOWED_GLOBAL_ACTIONS,
    ALLOWED_LOCATION_PROVIDERS,
    ALLOWED_MEDIA_COMMANDS,
    ALLOWED_MIC_FORMATS,
    ALLOWED_NOTIFICATION_ACTIONS,
    ALLOWED_PERMISSION_STATES,
    ALLOWED_PM_LIST_TARGETS,
    ALLOWED_PM_PACKAGE_FILTERS,
    ALLOWED_PROCESS_SORT_BY,
    ALLOWED_PROGRAM_TRIGGER_OPS,
    ALLOWED_PROGRAM_TRIGGER_TYPES,
    ALLOWED_READONLY_SHELL_TEMPLATES,
    ALLOWED_SCHEDULE_MODES,
    ALLOWED_SETTING_KEYS,
    ALLOWED_SETTINGS_NAMESPACES,
    ALLOWED_SMS_BOXES,
    ALLOWED_TRIGGER_MATCH_MODES,
    ALLOWED_VOLUME_STREAMS,
    BrainClient,
    ERR_INVALID_PARAMS,
    MAX_CLIPBOARD_LABEL_LENGTH,
    MAX_CLIPBOARD_SET_LENGTH,
    MAX_CONTACT_QUERY_LENGTH,
    MAX_FILE_CHUNK_BYTES,
    MAX_FILE_LIST_ENTRIES,
    MAX_FILE_WRITE_BYTES,
    MAX_MIC_RECORD_SEC,
    MAX_NOTIFICATION_LIST_LIMIT,
    MAX_NOTIFICATION_REPLY_LENGTH,
    MAX_PERSONAL_DATA_LIMIT,
    MAX_PERSONAL_DATA_OFFSET,
    MAX_PROCESS_LIST_LIMIT,
    MAX_SHELL_EXEC_COMMAND_LENGTH,
    MAX_SHELL_EXEC_TIMEOUT_MS,
    MAX_SHELL_OUTPUT_BYTES,
    MAX_SHELL_TIMEOUT_MS,
    MAX_SMS_SEND_LENGTH,
    MAX_TTL_SECONDS,
    MAX_TTS_RATE_OR_PITCH,
    MAX_TTS_TEXT_LENGTH,
    MAX_VIBRATE_DURATION_MS,
    MAX_WAIT_MS,
    MAX_WIFI_SCAN_LIMIT,
    MAX_WIPE_REASON_LENGTH,
    MIN_MIC_RECORD_SEC,
    MIN_SHELL_EXEC_TIMEOUT_MS,
    MIN_SHELL_OUTPUT_BYTES,
    MIN_SHELL_TIMEOUT_MS,
    MIN_TTS_RATE_OR_PITCH,
    ProtocolError,
    build_app_clear_cache_params,
    build_app_force_stop_params,
    build_app_install_params,
    build_app_launch_params,
    build_app_permission_set_params,
    build_app_uninstall_params,
    build_appops_set_params,
    build_apps_usage_params,
    build_clipboard_set_params,
    build_data_calendar_params,
    build_data_contacts_params,
    build_data_sms_list_params,
    build_device_camera_capture_params,
    build_device_location_params,
    build_device_mic_record_params,
    build_device_processes_params,
    build_device_torch_params,
    build_device_tts_params,
    build_device_vibrate_params,
    build_device_wake_params,
    build_device_wifi_params,
    build_device_wipe_params,
    build_file_delete_params,
    build_file_list_params,
    build_file_read_params,
    build_file_write_params,
    build_handoff_resume_params,
    build_media_control_params,
    build_notifications_act_params,
    build_notifications_list_params,
    build_program_delete_params,
    build_program_run_params,
    build_program_save_params,
    build_program_trigger_params,
    build_settings_get_params,
    build_settings_set_params,
    build_shell_exec_params,
    build_shell_readonly_params,
    build_tap_by_ref_params,
    build_tap_text_ocr_params,
    build_tap_with_source_params,
    build_telephony_call_params,
    build_telephony_sms_send_params,
    build_ui_capture_params,
    build_ui_global_action_params,
    build_ui_tree_params,
)

MAX_GESTURE_DURATION_MS = 60_000
MAX_DISPLAY_DIMENSION = 8192
MAX_DISPLAY_DPI = 2400
MAX_DISPLAY_NAME_LENGTH = 64
ALLOWED_DISPLAY_LAUNCH_FOCUS_MODES: tuple[str, ...] = (
    "default",
    "launch_behind",
    "restore_main_focus",
    "launch_behind_restore",
)
DEFAULT_DISPLAY_LAUNCH_FOCUS_MODE = "launch_behind_restore"
MAX_UI_NODES = 500
MIN_APPOPS_HOURS = 1
MAX_APPOPS_HOURS = 720
MIN_BATTERY_TOP_N = 1
MAX_BATTERY_TOP_N = 100

SECURITY_RESTRICTIONS_NOTE = (
    "Phone-side security guards always apply and cannot be bypassed by MCP: "
    "banking/payment/wallet/auth/system-settings packages and sensitive activities are hard-blocked "
    "(ERR_BLACKLISTED_PACKAGE / ERR_SENSITIVE_ACTIVITY_FUSED); password/OTP/PIN/payment targets are "
    "hard-blocked or trigger local user handoff (ERR_SENSITIVE_NODE_BLOCKED); sensitive action keywords "
    "require on-device confirmation; and the phone kill-switch (paused) blocks all actions (ERR_EXECUTOR_PAUSED)."
)

READONLY_SECURITY_NOTE = (
    "Phone-side privacy/security guards still apply: blacklisted packages and sensitive activities "
    "are fused/redacted on-device, and the phone kill-switch (paused) blocks all requests."
)

_TRANSPORT_SCHEMA_PROPS: dict[str, Any] = {
    "wait_ms": {
        "type": "integer",
        "minimum": 0,
        "maximum": MAX_WAIT_MS,
        "description": f"Optional long-poll wait timeout in milliseconds (0..{MAX_WAIT_MS}).",
    },
    "ttl_seconds": {
        "type": "integer",
        "minimum": 0,
        "maximum": MAX_TTL_SECONDS,
        "description": f"Optional E2EE envelope TTL in seconds (0..{MAX_TTL_SECONDS}).",
    },
}


def _schema(
    properties: dict[str, Any],
    *,
    required: list[str] | None = None,
    include_transport: bool = True,
) -> dict[str, Any]:
    props = dict(properties)
    if include_transport:
        props.update(_TRANSPORT_SCHEMA_PROPS)
    out: dict[str, Any] = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if required:
        out["required"] = required
    return out


def _err(message: str) -> ProtocolError:
    return ProtocolError(message, code=ERR_INVALID_PARAMS)


def _check_allowed_keys(args: dict[str, Any], allowed: set[str], tool_name: str) -> None:
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise _err(f"{tool_name}: unexpected parameter(s): {', '.join(extra)}")


def _parse_optional_int(
    args: dict[str, Any],
    key: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise _err(f"Parameter '{key}' must be an integer")
    if minimum is not None and val < minimum:
        raise _err(f"Parameter '{key}' must be >= {minimum}")
    if maximum is not None and val > maximum:
        raise _err(f"Parameter '{key}' must be <= {maximum}")
    return val


def _parse_required_int(
    args: dict[str, Any],
    key: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    val = _parse_optional_int(args, key, minimum=minimum, maximum=maximum)
    if val is None:
        raise _err(f"Parameter '{key}' is required and must be an integer")
    return val


def _parse_optional_bool(args: dict[str, Any], key: str) -> bool | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, bool):
        raise _err(f"Parameter '{key}' must be a boolean")
    return val


def _parse_optional_str(
    args: dict[str, Any],
    key: str,
    *,
    non_empty: bool = True,
    max_length: int | None = None,
    no_whitespace: bool = False,
) -> str | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, str):
        raise _err(f"Parameter '{key}' must be a string")
    cleaned = val.strip() if non_empty else val
    if non_empty and not cleaned:
        raise _err(f"Parameter '{key}' must be a non-empty string")
    if max_length is not None and len(cleaned) > max_length:
        raise _err(f"Parameter '{key}' length must be <= {max_length}")
    if no_whitespace and any(ch.isspace() for ch in cleaned):
        raise _err(f"Parameter '{key}' must not contain whitespace")
    return cleaned


def _parse_required_str(
    args: dict[str, Any],
    key: str,
    *,
    non_empty: bool = True,
    max_length: int | None = None,
    no_whitespace: bool = False,
) -> str:
    val = _parse_optional_str(
        args,
        key,
        non_empty=non_empty,
        max_length=max_length,
        no_whitespace=no_whitespace,
    )
    if val is None:
        raise _err(f"Parameter '{key}' is required and must be a string")
    return val


def _parse_optional_nonneg_number(args: dict[str, Any], key: str) -> float | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise _err(f"Parameter '{key}' must be a finite non-negative number")
    fval = float(val)
    if not math.isfinite(fval) or fval < 0.0:
        raise _err(f"Parameter '{key}' must be a finite non-negative number")
    return fval


def _parse_required_nonneg_number(args: dict[str, Any], key: str) -> float:
    val = _parse_optional_nonneg_number(args, key)
    if val is None:
        raise _err(f"Parameter '{key}' is required and must be a finite non-negative number")
    return val


def _extract_transport(args: dict[str, Any]) -> tuple[int | None, int | None]:
    wait_ms = _parse_optional_int(args, "wait_ms", minimum=0, maximum=MAX_WAIT_MS)
    ttl_seconds = _parse_optional_int(args, "ttl_seconds", minimum=0, maximum=MAX_TTL_SECONDS)
    return wait_ms, ttl_seconds


def _build_tap_target_params(
    args: dict[str, Any],
    *,
    tool_name: str,
    display_id: int | None = None,
    allow_ocr_source: bool = True,
    allow_duration: bool = False,
) -> dict[str, Any]:
    x = _parse_optional_nonneg_number(args, "x")
    y = _parse_optional_nonneg_number(args, "y")
    if (x is None) != (y is None):
        raise _err(f"{tool_name}: 'x' and 'y' must be provided together")

    ref = _parse_optional_str(args, "ref")
    fingerprint = _parse_optional_str(args, "fingerprint")
    expected_fingerprint = _parse_optional_str(args, "expected_fingerprint")
    text = _parse_optional_str(args, "text")
    view_id = _parse_optional_str(args, "view_id")
    source = _parse_optional_str(args, "source") if allow_ocr_source else None
    duration_ms = (
        _parse_optional_int(args, "duration_ms", minimum=1, maximum=MAX_GESTURE_DURATION_MS)
        if allow_duration
        else None
    )

    if source is not None:
        lowered = source.lower()
        if lowered not in ("ocr", "a11y"):
            raise _err(f"{tool_name}: 'source' must be 'ocr' or 'a11y'")
        if lowered == "ocr":
            if text is None:
                raise _err(f"{tool_name}: 'text' is required when source='ocr'")
            params = build_tap_with_source_params(text, source="ocr", display_id=display_id)
            if duration_ms is not None:
                params["duration_ms"] = duration_ms
            return params
        source = lowered

    if x is not None and y is not None:
        params: dict[str, Any] = {"x": x, "y": y}
        if display_id is not None:
            params["display_id"] = display_id
        if duration_ms is not None:
            params["duration_ms"] = duration_ms
        return params

    if ref is not None:
        params = build_tap_by_ref_params(
            ref,
            fingerprint=fingerprint or expected_fingerprint,
            display_id=display_id,
        )
        if duration_ms is not None:
            params["duration_ms"] = duration_ms
        return params

    if view_id is not None:
        params = {"view_id": view_id}
        if display_id is not None:
            params["display_id"] = display_id
        if duration_ms is not None:
            params["duration_ms"] = duration_ms
        return params

    if text is not None:
        if source is not None:
            params = build_tap_with_source_params(text, source=source, display_id=display_id)
        else:
            params = {"text": text}
            if display_id is not None:
                params["display_id"] = display_id
        if duration_ms is not None:
            params["duration_ms"] = duration_ms
        return params

    raise _err(
        f"{tool_name}: must provide one target mode: (x, y), ref, text, or view_id"
    )


def _format_task_result(result: Any, *, extract_image: bool = False) -> dict[str, Any]:
    payload = result.to_dict() if hasattr(result, "to_dict") else dict(result)
    response = payload.get("response")
    is_error = False
    if isinstance(response, dict) and response.get("ok") is False:
        is_error = True

    content: list[dict[str, Any]] = []
    if extract_image and isinstance(response, dict) and response.get("ok") is True:
        data = response.get("data")
        if isinstance(data, dict) and isinstance(data.get("image_base64"), str) and data["image_base64"]:
            image_b64 = data["image_base64"]
            mime_type = str(data.get("mime_type") or "image/jpeg")
            meta_payload = json.loads(json.dumps(payload))
            meta_payload["response"]["data"]["image_base64"] = "<omitted: see image content block>"
            content.append(
                {
                    "type": "text",
                    "text": json.dumps(meta_payload, ensure_ascii=False, indent=2),
                }
            )
            content.append(
                {
                    "type": "image",
                    "data": image_b64,
                    "mimeType": mime_type,
                }
            )
            return {"content": content, "isError": is_error}

    content.append(
        {
            "type": "text",
            "text": json.dumps(payload, ensure_ascii=False, indent=2),
        }
    )
    return {"content": content, "isError": is_error}


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and execution handler for a single MCP tool."""

    name: str
    wire_action: str
    category: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[BrainClient, dict[str, Any]], dict[str, Any]]

    def to_mcp_tool(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


# --- Handlers ---


def _handle_simple_submit(
    action: str,
    *,
    allow_operations: bool = False,
    allow_virtual_display: bool = False,
    allow_program: bool = False,
) -> Callable[[BrainClient, dict[str, Any]], dict[str, Any]]:
    def _run(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
        _check_allowed_keys(args, {"wait_ms", "ttl_seconds"}, action)
        wait_ms, ttl_seconds = _extract_transport(args)
        result = client.submit(
            action,
            {},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=allow_operations,
            allow_virtual_display=allow_virtual_display,
            allow_program=allow_program,
        )
        return _format_task_result(result)

    return _run


def _handle_apps_list(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"include_system", "package_name", "package", "wait_ms", "ttl_seconds"},
        "apps_list",
    )
    include_system = _parse_optional_bool(args, "include_system")
    package_name = _parse_optional_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    package_alias = _parse_optional_str(
        args, "package", max_length=256, no_whitespace=True
    )
    if package_name is not None and package_alias is not None and package_name != package_alias:
        raise ToolInputError("apps_list 参数 package_name 与 package 不一致")
    resolved_pkg = package_name or package_alias
    wait_ms, ttl_seconds = _extract_transport(args)
    params: dict[str, Any] = {}
    if include_system is not None:
        params["include_system"] = include_system
    if resolved_pkg is not None:
        params["package_name"] = resolved_pkg
    return _format_task_result(
        client.submit("apps.list", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_ui_tree(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"max_nodes", "since_fingerprint", "diff", "force_ocr", "debug_plaintext", "wait_ms", "ttl_seconds"},
        "ui_tree",
    )
    max_nodes = _parse_optional_int(args, "max_nodes", minimum=1, maximum=MAX_UI_NODES)
    since_fp = _parse_optional_str(args, "since_fingerprint")
    diff = _parse_optional_bool(args, "diff")
    force_ocr = _parse_optional_bool(args, "force_ocr")
    debug_plaintext = _parse_optional_bool(args, "debug_plaintext")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_ui_tree_params(
        max_nodes=max_nodes,
        since_fingerprint=since_fp,
        diff=diff,
        force_ocr=force_ocr,
        debug_plaintext=debug_plaintext,
    )
    return _format_task_result(
        client.submit("ui.tree", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_appops_query(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "hours", "wait_ms", "ttl_seconds"}, "appops_query")
    package_name = _parse_optional_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    hours = _parse_optional_int(
        args, "hours", minimum=MIN_APPOPS_HOURS, maximum=MAX_APPOPS_HOURS
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params: dict[str, Any] = {}
    if package_name is not None:
        params["package_name"] = package_name
    if hours is not None:
        params["hours"] = hours
    return _format_task_result(
        client.submit("appops.query", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_battery_stats(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "top_n", "wait_ms", "ttl_seconds"}, "battery_stats")
    package_name = _parse_optional_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    top_n = _parse_optional_int(
        args, "top_n", minimum=MIN_BATTERY_TOP_N, maximum=MAX_BATTERY_TOP_N
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params: dict[str, Any] = {}
    if package_name is not None:
        params["package_name"] = package_name
    if top_n is not None:
        params["top_n"] = top_n
    return _format_task_result(
        client.submit("battery.stats", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_ui_tap(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "x",
            "y",
            "ref",
            "fingerprint",
            "expected_fingerprint",
            "text",
            "view_id",
            "source",
            "wait_ms",
            "ttl_seconds",
        },
        "ui_tap",
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params = _build_tap_target_params(args, tool_name="ui_tap", allow_ocr_source=True)
    return _format_task_result(
        client.submit(
            "ui.tap",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_ui_tap_text_ocr(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"text", "wait_ms", "ttl_seconds"}, "ui_tap_text_ocr")
    text = _parse_required_str(args, "text")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_tap_text_ocr_params(text)
    return _format_task_result(
        client.submit(
            "ui.tap_text_ocr",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_ui_long_press(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "x",
            "y",
            "ref",
            "fingerprint",
            "expected_fingerprint",
            "text",
            "view_id",
            "duration_ms",
            "wait_ms",
            "ttl_seconds",
        },
        "ui_long_press",
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params = _build_tap_target_params(
        args,
        tool_name="ui_long_press",
        allow_ocr_source=False,
        allow_duration=True,
    )
    return _format_task_result(
        client.submit(
            "ui.long_press",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_ui_swipe(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"x1", "y1", "x2", "y2", "duration_ms", "wait_ms", "ttl_seconds"},
        "ui_swipe",
    )
    params: dict[str, Any] = {
        "x1": _parse_required_nonneg_number(args, "x1"),
        "y1": _parse_required_nonneg_number(args, "y1"),
        "x2": _parse_required_nonneg_number(args, "x2"),
        "y2": _parse_required_nonneg_number(args, "y2"),
    }
    duration_ms = _parse_optional_int(
        args, "duration_ms", minimum=1, maximum=MAX_GESTURE_DURATION_MS
    )
    if duration_ms is not None:
        params["duration_ms"] = duration_ms
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "ui.swipe",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_ui_input(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"text", "wait_ms", "ttl_seconds"}, "ui_input")
    text = _parse_required_str(args, "text", non_empty=False)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "ui.input",
            {"text": text},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_package_action(
    action: str,
    tool_name: str,
) -> Callable[[BrainClient, dict[str, Any]], dict[str, Any]]:
    def _run(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
        _check_allowed_keys(args, {"package_name", "wait_ms", "ttl_seconds"}, tool_name)
        package_name = _parse_required_str(
            args, "package_name", max_length=256, no_whitespace=True
        )
        wait_ms, ttl_seconds = _extract_transport(args)
        return _format_task_result(
            client.submit(
                action,
                {"package_name": package_name},
                wait_ms=wait_ms,
                ttl_seconds=ttl_seconds,
                allow_operations=True,
            )
        )

    return _run


def _handle_app_force_stop(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "wait_ms", "ttl_seconds"}, "app_force_stop")
    package_name = _parse_required_str(args, "package_name", max_length=256, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_force_stop_params(package_name)
    return _format_task_result(
        client.submit(
            "app.force_stop",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_install(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"apk_path", "expected_package_name", "expected_sha256", "channel", "wait_ms", "ttl_seconds"},
        "app_install",
    )
    apk_path = _parse_required_str(args, "apk_path", max_length=1024)
    expected_pkg = _parse_optional_str(args, "expected_package_name", max_length=256, no_whitespace=True)
    expected_sha256 = _parse_optional_str(args, "expected_sha256", max_length=64, no_whitespace=True)
    channel = _parse_optional_str(args, "channel", max_length=16, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_install_params(
        apk_path,
        expected_package_name=expected_pkg,
        expected_sha256=expected_sha256,
        channel=channel,
    )
    return _format_task_result(
        client.submit(
            "app.install",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_uninstall(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "channel", "wait_ms", "ttl_seconds"}, "app_uninstall")
    package_name = _parse_required_str(args, "package_name", max_length=256, no_whitespace=True)
    channel = _parse_optional_str(args, "channel", max_length=16, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_uninstall_params(package_name, channel=channel)
    return _format_task_result(
        client.submit(
            "app.uninstall",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_clear_cache(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "wait_ms", "ttl_seconds"}, "app_clear_cache")
    package_name = _parse_required_str(args, "package_name", max_length=256, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_clear_cache_params(package_name)
    return _format_task_result(
        client.submit(
            "app.clear_cache",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_file_list(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"path", "limit", "include_hidden", "wait_ms", "ttl_seconds"}, "file_list")
    path = _parse_required_str(args, "path", max_length=1024)
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_FILE_LIST_ENTRIES)
    include_hidden = _parse_optional_bool(args, "include_hidden")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_file_list_params(path, limit=limit, include_hidden=include_hidden)
    return _format_task_result(
        client.submit(
            "file.list",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_file_read(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"path", "offset", "length", "wait_ms", "ttl_seconds"}, "file_read")
    path = _parse_required_str(args, "path", max_length=1024)
    offset = _parse_optional_int(args, "offset", minimum=0)
    length = _parse_optional_int(args, "length", minimum=1, maximum=MAX_FILE_CHUNK_BYTES)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_file_read_params(path, offset=offset, length=length)
    return _format_task_result(
        client.submit(
            "file.read",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_file_write(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "path",
            "data_base64",
            "offset",
            "upload_id",
            "total_size",
            "sha256",
            "chunk_sha256",
            "final",
            "overwrite",
            "wait_ms",
            "ttl_seconds",
        },
        "file_write",
    )
    path = _parse_required_str(args, "path", max_length=1024)
    data_base64 = _parse_required_str(args, "data_base64", non_empty=False)
    offset = _parse_optional_int(args, "offset", minimum=0)
    upload_id = _parse_optional_str(args, "upload_id", max_length=64, no_whitespace=True)
    total_size = _parse_optional_int(args, "total_size", minimum=0, maximum=MAX_FILE_WRITE_BYTES)
    sha256 = _parse_optional_str(args, "sha256", max_length=64, no_whitespace=True)
    chunk_sha256 = _parse_optional_str(args, "chunk_sha256", max_length=64, no_whitespace=True)
    final = _parse_optional_bool(args, "final")
    overwrite = _parse_optional_bool(args, "overwrite")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_file_write_params(
        path,
        data_base64,
        offset=offset,
        upload_id=upload_id,
        total_size=total_size,
        sha256=sha256,
        chunk_sha256=chunk_sha256,
        final=final,
        overwrite=overwrite,
    )
    return _format_task_result(
        client.submit(
            "file.write",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_file_delete(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"path", "wait_ms", "ttl_seconds"}, "file_delete")
    path = _parse_required_str(args, "path", max_length=1024)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_file_delete_params(path)
    return _format_task_result(
        client.submit(
            "file.delete",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_launch(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"package_name", "uri", "activity_name", "extras", "wait_ms", "ttl_seconds"},
        "app_launch",
    )
    package_name = _parse_optional_str(args, "package_name", max_length=256, no_whitespace=True)
    uri = _parse_optional_str(args, "uri", max_length=2048)
    activity_name = _parse_optional_str(args, "activity_name", max_length=256, no_whitespace=True)
    extras = args.get("extras")
    if extras is not None and not isinstance(extras, dict):
        raise _err("Parameter 'extras' must be a string key-value object")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_launch_params(
        package_name=package_name,
        uri=uri,
        activity_name=activity_name,
        extras=extras,
    )
    return _format_task_result(
        client.submit(
            "app.launch",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_notifications_list(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"package_name", "limit", "include_ongoing", "wait_ms", "ttl_seconds"},
        "notifications_list",
    )
    package_name = _parse_optional_str(args, "package_name", max_length=256, no_whitespace=True)
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_NOTIFICATION_LIST_LIMIT)
    include_ongoing = _parse_optional_bool(args, "include_ongoing")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_notifications_list_params(
        package_name=package_name,
        limit=limit,
        include_ongoing=include_ongoing,
    )
    return _format_task_result(
        client.submit("notifications.list", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_notifications_act(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"key", "action", "action_index", "action_title", "reply_text", "wait_ms", "ttl_seconds"},
        "notifications_act",
    )
    key = _parse_required_str(args, "key", max_length=512)
    action = _parse_required_str(args, "action", max_length=32, no_whitespace=True)
    action_index = _parse_optional_int(args, "action_index", minimum=0)
    action_title = _parse_optional_str(args, "action_title", max_length=128)
    reply_text = _parse_optional_str(args, "reply_text", max_length=MAX_NOTIFICATION_REPLY_LENGTH)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_notifications_act_params(
        key,
        action,
        action_index=action_index,
        action_title=action_title,
        reply_text=reply_text,
    )
    return _format_task_result(
        client.submit(
            "notifications.act",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_settings_get(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"key", "keys", "stream", "wait_ms", "ttl_seconds"}, "settings_get")
    key = _parse_optional_str(args, "key", max_length=64, no_whitespace=True)
    keys = args.get("keys")
    if keys is not None and not isinstance(keys, list):
        raise _err("Parameter 'keys' must be an array of strings")
    stream = _parse_optional_str(args, "stream", max_length=32, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_settings_get_params(key=key, keys=keys, stream=stream)
    return _format_task_result(
        client.submit("settings.get", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_settings_set(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"key", "value", "stream", "disable_auto", "wait_ms", "ttl_seconds"},
        "settings_set",
    )
    key = _parse_required_str(args, "key", max_length=64, no_whitespace=True)
    if "value" not in args or args["value"] is None:
        raise _err("Parameter 'value' is required")
    value = args["value"]
    stream = _parse_optional_str(args, "stream", max_length=32, no_whitespace=True)
    disable_auto = _parse_optional_bool(args, "disable_auto")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_settings_set_params(key, value, stream=stream, disable_auto=disable_auto)
    return _format_task_result(
        client.submit(
            "settings.set",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_appops_set(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "op", "mode", "wait_ms", "ttl_seconds"}, "appops_set")
    package_name = _parse_required_str(args, "package_name", max_length=256, no_whitespace=True)
    op = _parse_required_str(args, "op", max_length=96, no_whitespace=True)
    mode = _parse_required_str(args, "mode", max_length=32, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_appops_set_params(package_name, op, mode)
    return _format_task_result(
        client.submit(
            "appops.set",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_app_permission_set(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"package_name", "permission", "state", "wait_ms", "ttl_seconds"},
        "app_permission_set",
    )
    package_name = _parse_required_str(args, "package_name", max_length=256, no_whitespace=True)
    permission = _parse_required_str(args, "permission", max_length=128, no_whitespace=True)
    state = _parse_required_str(args, "state", max_length=16, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_app_permission_set_params(package_name, permission, state)
    return _format_task_result(
        client.submit(
            "app.permission_set",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_apps_usage(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"hours", "top_n", "package_name", "wait_ms", "ttl_seconds"}, "apps_usage")
    hours = _parse_optional_int(args, "hours", minimum=1, maximum=720)
    top_n = _parse_optional_int(args, "top_n", minimum=1, maximum=100)
    package_name = _parse_optional_str(args, "package_name", max_length=256, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_apps_usage_params(hours=hours, top_n=top_n, package_name=package_name)
    return _format_task_result(
        client.submit("apps.usage", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_device_processes(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"package_name", "limit", "sort_by", "wait_ms", "ttl_seconds"}, "device_processes")
    package_name = _parse_optional_str(args, "package_name", max_length=128, no_whitespace=True)
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_PROCESS_LIST_LIMIT)
    sort_by = _parse_optional_str(args, "sort_by", max_length=16, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_processes_params(package_name=package_name, limit=limit, sort_by=sort_by)
    return _format_task_result(
        client.submit("device.processes", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_device_wifi(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"include_scan", "limit", "wait_ms", "ttl_seconds"}, "device_wifi")
    include_scan = _parse_optional_bool(args, "include_scan")
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_WIFI_SCAN_LIMIT)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_wifi_params(include_scan=include_scan, limit=limit)
    return _format_task_result(
        client.submit("device.wifi", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_device_location(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"provider", "wait_ms", "ttl_seconds"}, "device_location")
    provider = _parse_optional_str(args, "provider", max_length=16, no_whitespace=True)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_location_params(provider=provider)
    return _format_task_result(
        client.submit("device.location", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_shell_readonly(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "template",
            "service",
            "sub_arg",
            "namespace",
            "key",
            "target",
            "filter",
            "query",
            "host",
            "count",
            "timeout_sec",
            "timeout_ms",
            "max_output_bytes",
            "wait_ms",
            "ttl_seconds",
        },
        "shell_readonly",
    )
    template = _parse_required_str(args, "template", max_length=32, no_whitespace=True)
    service = _parse_optional_str(args, "service", max_length=64, no_whitespace=True)
    sub_arg = _parse_optional_str(args, "sub_arg", max_length=256, no_whitespace=True)
    namespace = _parse_optional_str(args, "namespace", max_length=16, no_whitespace=True)
    key = _parse_optional_str(args, "key", max_length=128, no_whitespace=True)
    target = _parse_optional_str(args, "target", max_length=32, no_whitespace=True)
    flt = _parse_optional_str(args, "filter", max_length=32, no_whitespace=True)
    query = _parse_optional_str(args, "query", max_length=64, no_whitespace=True)
    host = _parse_optional_str(args, "host", max_length=253, no_whitespace=True)
    count = _parse_optional_int(args, "count", minimum=1, maximum=5)
    timeout_sec = _parse_optional_int(args, "timeout_sec", minimum=1, maximum=5)
    timeout_ms = _parse_optional_int(args, "timeout_ms", minimum=MIN_SHELL_TIMEOUT_MS, maximum=MAX_SHELL_TIMEOUT_MS)
    max_output_bytes = _parse_optional_int(
        args, "max_output_bytes", minimum=MIN_SHELL_OUTPUT_BYTES, maximum=MAX_SHELL_OUTPUT_BYTES
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_shell_readonly_params(
        template,
        service=service,
        sub_arg=sub_arg,
        namespace=namespace,
        key=key,
        target=target,
        filter=flt,
        query=query,
        host=host,
        count=count,
        timeout_sec=timeout_sec,
        timeout_ms=timeout_ms,
        max_output_bytes=max_output_bytes,
    )
    return _format_task_result(
        client.submit("shell.readonly", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds)
    )


def _handle_display_create(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"name", "width", "height", "density_dpi", "own_focus", "wait_ms", "ttl_seconds"},
        "display_create",
    )
    params: dict[str, Any] = {}
    name = _parse_optional_str(args, "name", max_length=MAX_DISPLAY_NAME_LENGTH)
    if name is not None:
        params["name"] = name
    width = _parse_optional_int(args, "width", minimum=1, maximum=MAX_DISPLAY_DIMENSION)
    if width is not None:
        params["width"] = width
    height = _parse_optional_int(args, "height", minimum=1, maximum=MAX_DISPLAY_DIMENSION)
    if height is not None:
        params["height"] = height
    density_dpi = _parse_optional_int(
        args, "density_dpi", minimum=1, maximum=MAX_DISPLAY_DPI
    )
    if density_dpi is not None:
        params["density_dpi"] = density_dpi
    own_focus = _parse_optional_bool(args, "own_focus")
    if own_focus is not None:
        params["own_focus"] = own_focus
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.create",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_id_only(action: str, tool_name: str) -> Callable[[BrainClient, dict[str, Any]], dict[str, Any]]:
    def _run(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
        _check_allowed_keys(args, {"display_id", "wait_ms", "ttl_seconds"}, tool_name)
        display_id = _parse_required_int(args, "display_id", minimum=1)
        wait_ms, ttl_seconds = _extract_transport(args)
        return _format_task_result(
            client.submit(
                action,
                {"display_id": display_id},
                wait_ms=wait_ms,
                ttl_seconds=ttl_seconds,
                allow_virtual_display=True,
            )
        )

    return _run


def _handle_display_destroy(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"display_id", "migrate_tasks", "wait_ms", "ttl_seconds"},
        "display_destroy",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    migrate_tasks = _parse_optional_bool(args, "migrate_tasks")
    params: dict[str, Any] = {"display_id": display_id}
    if migrate_tasks is not None:
        params["migrate_tasks"] = migrate_tasks
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.destroy",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_launch(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "display_id",
            "package_name",
            "activity_name",
            "keep_task_on_destroy",
            "focus_mode",
            "wait_ms",
            "ttl_seconds",
        },
        "display_launch",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    package_name = _parse_required_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    activity_name = _parse_optional_str(args, "activity_name", max_length=256)
    keep_task_on_destroy = _parse_optional_bool(args, "keep_task_on_destroy")
    raw_focus_mode = _parse_optional_str(args, "focus_mode", max_length=64, no_whitespace=True)
    focus_mode: str | None = None
    if raw_focus_mode is not None:
        normalized_mode = raw_focus_mode.lower()
        if normalized_mode not in ALLOWED_DISPLAY_LAUNCH_FOCUS_MODES:
            raise _err(
                f"Parameter 'focus_mode' must be one of {list(ALLOWED_DISPLAY_LAUNCH_FOCUS_MODES)}"
            )
        focus_mode = normalized_mode
    params: dict[str, Any] = {
        "display_id": display_id,
        "package_name": package_name,
    }
    if activity_name is not None:
        params["activity_name"] = activity_name
    if keep_task_on_destroy is not None:
        params["keep_task_on_destroy"] = keep_task_on_destroy
    if focus_mode is not None:
        params["focus_mode"] = focus_mode
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.launch",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_switch(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"display_id", "task_id", "package_name", "wait_ms", "ttl_seconds"},
        "display_switch",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    task_id = _parse_optional_int(args, "task_id", minimum=1)
    package_name = _parse_optional_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    if task_id is None and package_name is None:
        raise _err("display_switch: must provide 'task_id' or 'package_name'")
    params: dict[str, Any] = {"display_id": display_id}
    if task_id is not None:
        params["task_id"] = task_id
    if package_name is not None:
        params["package_name"] = package_name
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.switch",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_ui_capture(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"max_width", "quality", "wait_ms", "ttl_seconds"},
        "ui_capture",
    )
    max_width = _parse_optional_int(
        args, "max_width", minimum=1, maximum=MAX_DISPLAY_DIMENSION
    )
    quality = _parse_optional_int(args, "quality", minimum=1, maximum=100)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_ui_capture_params(max_width=max_width, quality=quality)
    return _format_task_result(
        client.submit("ui.capture", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds),
        extract_image=True,
    )


def _handle_ui_global_action(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"action", "wait_ms", "ttl_seconds"}, "ui_global_action")
    action = _parse_required_str(args, "action")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_ui_global_action_params(action)
    return _format_task_result(
        client.submit(
            "ui.global_action",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_media_control(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"command", "package_name", "wait_ms", "ttl_seconds"},
        "media_control",
    )
    command = _parse_required_str(args, "command")
    package_name = _parse_optional_str(
        args, "package_name", max_length=256, no_whitespace=True
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_media_control_params(command, package_name=package_name)
    return _format_task_result(
        client.submit(
            "media.control",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_device_torch(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"enabled", "wait_ms", "ttl_seconds"}, "device_torch")
    if "enabled" not in args or not isinstance(args["enabled"], bool):
        raise _err("Parameter 'enabled' is required and must be a boolean")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_torch_params(args["enabled"])
    return _format_task_result(
        client.submit(
            "device.torch",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_device_vibrate(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"duration_ms", "amplitude", "wait_ms", "ttl_seconds"},
        "device_vibrate",
    )
    duration_ms = _parse_optional_int(
        args, "duration_ms", minimum=1, maximum=MAX_VIBRATE_DURATION_MS
    )
    amplitude = _parse_optional_int(args, "amplitude", minimum=1, maximum=255)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_vibrate_params(duration_ms=duration_ms, amplitude=amplitude)
    return _format_task_result(
        client.submit(
            "device.vibrate",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_device_tts(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"text", "language", "speech_rate", "pitch", "wait_ms", "ttl_seconds"},
        "device_tts",
    )
    text = _parse_required_str(args, "text", max_length=MAX_TTS_TEXT_LENGTH)
    language = _parse_optional_str(args, "language", max_length=32, no_whitespace=True)
    speech_rate = _parse_optional_nonneg_number(args, "speech_rate")
    pitch = _parse_optional_nonneg_number(args, "pitch")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_tts_params(
        text,
        language=language,
        speech_rate=speech_rate,
        pitch=pitch,
    )
    return _format_task_result(
        client.submit(
            "device.tts",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_device_wake(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"reason", "method", "force", "wait_ms", "ttl_seconds"},
        "device_wake",
    )
    reason = _parse_optional_str(args, "reason")
    method = _parse_optional_str(args, "method")
    force = _parse_optional_bool(args, "force")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_device_wake_params(reason=reason, method=method, force=force)
    return _format_task_result(
        client.submit(
            "device.wake",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_operations=True,
        )
    )


def _handle_display_tree(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "display_id",
            "max_nodes",
            "since_fingerprint",
            "diff",
            "force_ocr",
            "debug_plaintext",
            "wait_ms",
            "ttl_seconds",
        },
        "display_tree",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    max_nodes = _parse_optional_int(args, "max_nodes", minimum=1, maximum=MAX_UI_NODES)
    since_fp = _parse_optional_str(args, "since_fingerprint")
    diff = _parse_optional_bool(args, "diff")
    force_ocr = _parse_optional_bool(args, "force_ocr")
    debug_plaintext = _parse_optional_bool(args, "debug_plaintext")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_ui_tree_params(
        display_id=display_id,
        max_nodes=max_nodes,
        since_fingerprint=since_fp,
        diff=diff,
        force_ocr=force_ocr,
        debug_plaintext=debug_plaintext,
    )
    return _format_task_result(
        client.submit(
            "display.tree",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_tap(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "display_id",
            "x",
            "y",
            "ref",
            "fingerprint",
            "expected_fingerprint",
            "text",
            "view_id",
            "source",
            "wait_ms",
            "ttl_seconds",
        },
        "display_tap",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    wait_ms, ttl_seconds = _extract_transport(args)
    params = _build_tap_target_params(
        args,
        tool_name="display_tap",
        display_id=display_id,
        allow_ocr_source=True,
    )
    return _format_task_result(
        client.submit(
            "display.tap",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_tap_text_ocr(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args, {"display_id", "text", "wait_ms", "ttl_seconds"}, "display_tap_text_ocr"
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    text = _parse_required_str(args, "text")
    wait_ms, ttl_seconds = _extract_transport(args)
    params = build_tap_text_ocr_params(text, display_id=display_id)
    return _format_task_result(
        client.submit(
            "display.tap_text_ocr",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_long_press(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"display_id", "x", "y", "duration_ms", "wait_ms", "ttl_seconds"},
        "display_long_press",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    x = _parse_required_nonneg_number(args, "x")
    y = _parse_required_nonneg_number(args, "y")
    duration_ms = _parse_optional_int(
        args, "duration_ms", minimum=1, maximum=MAX_GESTURE_DURATION_MS
    )
    params: dict[str, Any] = {"display_id": display_id, "x": x, "y": y}
    if duration_ms is not None:
        params["duration_ms"] = duration_ms
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.long_press",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_swipe(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"display_id", "x1", "y1", "x2", "y2", "duration_ms", "wait_ms", "ttl_seconds"},
        "display_swipe",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    params: dict[str, Any] = {
        "display_id": display_id,
        "x1": _parse_required_nonneg_number(args, "x1"),
        "y1": _parse_required_nonneg_number(args, "y1"),
        "x2": _parse_required_nonneg_number(args, "x2"),
        "y2": _parse_required_nonneg_number(args, "y2"),
    }
    duration_ms = _parse_optional_int(
        args, "duration_ms", minimum=1, maximum=MAX_GESTURE_DURATION_MS
    )
    if duration_ms is not None:
        params["duration_ms"] = duration_ms
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.swipe",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_input(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args, {"display_id", "text", "wait_ms", "ttl_seconds"}, "display_input"
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    text = _parse_required_str(args, "text", non_empty=False)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.input",
            {"display_id": display_id, "text": text},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_key(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args, {"display_id", "key_code", "wait_ms", "ttl_seconds"}, "display_key"
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    key_code = _parse_required_int(args, "key_code", minimum=1)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.key",
            {"display_id": display_id, "key_code": key_code},
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        )
    )


def _handle_display_screenshot(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"display_id", "max_width", "quality", "wait_ms", "ttl_seconds"},
        "display_screenshot",
    )
    display_id = _parse_required_int(args, "display_id", minimum=1)
    params: dict[str, Any] = {"display_id": display_id}
    max_width = _parse_optional_int(
        args, "max_width", minimum=1, maximum=MAX_DISPLAY_DIMENSION
    )
    if max_width is not None:
        params["max_width"] = max_width
    quality = _parse_optional_int(args, "quality", minimum=1, maximum=100)
    if quality is not None:
        params["quality"] = quality
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "display.capture",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_virtual_display=True,
        ),
        extract_image=True,
    )


def _handle_program_save(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"program", "wait_ms", "ttl_seconds"}, "program_save")
    program = args.get("program")
    params = build_program_save_params(program)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "program.save",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )
    )


def _handle_program_run(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {"name", "program", "args", "save_on_success", "wait_ms", "ttl_seconds"},
        "program_run",
    )
    name = _parse_optional_str(args, "name")
    program = args.get("program")
    prog_args = args.get("args")
    save_on_success = _parse_optional_bool(args, "save_on_success") or False
    params = build_program_run_params(
        name=name,
        program=program,
        args=prog_args,
        save_on_success=save_on_success,
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "program.run",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )
    )


def _handle_program_delete(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"name", "wait_ms", "ttl_seconds"}, "program_delete")
    name = _parse_required_str(args, "name")
    params = build_program_delete_params(name)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "program.delete",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )
    )


def _handle_program_trigger(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(
        args,
        {
            "op",
            "trigger_id",
            "program_name",
            "type",
            "config",
            "enabled",
            "args",
            "wait_ms",
            "ttl_seconds",
        },
        "program_trigger",
    )
    op = _parse_required_str(args, "op")
    trigger_id = _parse_optional_str(args, "trigger_id")
    program_name = _parse_optional_str(args, "program_name")
    trigger_type = _parse_optional_str(args, "type")
    config = args.get("config")
    if config is not None and not isinstance(config, dict):
        raise _err("Parameter 'config' must be an object")
    enabled = _parse_optional_bool(args, "enabled")
    trig_args = args.get("args")
    if trig_args is not None and not isinstance(trig_args, dict):
        raise _err("Parameter 'args' must be an object")
    params = build_program_trigger_params(
        op,
        trigger_id=trigger_id,
        program_name=program_name,
        trigger_type=trigger_type,
        config=config,
        enabled=enabled,
        args=trig_args,
    )
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "program.trigger",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_program=True,
        )
    )


def _handle_events_poll(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"wait_ms", "event_types"}, "events_poll")
    wait_ms = _parse_optional_int(args, "wait_ms", minimum=0, maximum=MAX_WAIT_MS)
    resolved_wait = 0 if wait_ms is None else wait_ms

    event_types: list[str] | None = None
    if "event_types" in args and args["event_types"] is not None:
        raw_types = args["event_types"]
        if not isinstance(raw_types, list) or not all(isinstance(t, str) for t in raw_types):
            raise _err("Parameter 'event_types' must be an array of strings")
        cleaned = [t.strip() for t in raw_types if t.strip()]
        invalid = [t for t in cleaned if t not in ALLOWED_EVENT_MSG_TYPES]
        if invalid:
            raise _err(
                f"Unsupported event_types: {invalid}. Allowed: {sorted(ALLOWED_EVENT_MSG_TYPES)}"
            )
        event_types = cleaned

    events = client.poll_events(wait_ms=resolved_wait, event_types=event_types)
    payload = {
        "count": len(events),
        "events": [ev.to_dict() for ev in events],
    }
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ],
        "isError": False,
    }


def _handle_handoff_resume(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"handoff_id", "wait_ms", "ttl_seconds"}, "handoff_resume")
    handoff_id = _parse_optional_str(args, "handoff_id")
    params = build_handoff_resume_params(handoff_id)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(
        client.submit(
            "handoff.resume",
            params,
            wait_ms=wait_ms,
            ttl_seconds=ttl_seconds,
            allow_handoff=True,
        )
    )


def _handle_shell_exec(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"command", "timeout_ms", "max_output_bytes", "wait_ms", "ttl_seconds"}, "shell_exec")
    command = _parse_required_str(args, "command")
    timeout_ms = _parse_optional_int(args, "timeout_ms", minimum=MIN_SHELL_EXEC_TIMEOUT_MS, maximum=MAX_SHELL_EXEC_TIMEOUT_MS)
    max_output_bytes = _parse_optional_int(args, "max_output_bytes", minimum=MIN_SHELL_OUTPUT_BYTES, maximum=MAX_SHELL_OUTPUT_BYTES)
    params = build_shell_exec_params(command, timeout_ms=timeout_ms, max_output_bytes=max_output_bytes)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("shell.exec", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_data_sms_list(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"box", "since_ms", "limit", "offset", "wait_ms", "ttl_seconds"}, "data_sms_list")
    box = _parse_optional_str(args, "box")
    since_ms = _parse_optional_int(args, "since_ms", minimum=0)
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_PERSONAL_DATA_LIMIT)
    offset = _parse_optional_int(args, "offset", minimum=0, maximum=MAX_PERSONAL_DATA_OFFSET)
    params = build_data_sms_list_params(box=box, since_ms=since_ms, limit=limit, offset=offset)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("data.sms_list", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_data_contacts(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"query", "limit", "offset", "wait_ms", "ttl_seconds"}, "data_contacts")
    query = _parse_optional_str(args, "query")
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_PERSONAL_DATA_LIMIT)
    offset = _parse_optional_int(args, "offset", minimum=0, maximum=MAX_PERSONAL_DATA_OFFSET)
    params = build_data_contacts_params(query=query, limit=limit, offset=offset)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("data.contacts", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_data_calendar(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"start_ms", "end_ms", "limit", "offset", "wait_ms", "ttl_seconds"}, "data_calendar")
    start_ms = _parse_optional_int(args, "start_ms", minimum=0)
    end_ms = _parse_optional_int(args, "end_ms", minimum=0)
    limit = _parse_optional_int(args, "limit", minimum=1, maximum=MAX_PERSONAL_DATA_LIMIT)
    offset = _parse_optional_int(args, "offset", minimum=0, maximum=MAX_PERSONAL_DATA_OFFSET)
    params = build_data_calendar_params(start_ms=start_ms, end_ms=end_ms, limit=limit, offset=offset)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("data.calendar", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_telephony_call(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"phone_number", "wait_ms", "ttl_seconds"}, "telephony_call")
    phone_number = _parse_required_str(args, "phone_number")
    params = build_telephony_call_params(phone_number)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("telephony.call", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_telephony_sms_send(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"phone_number", "message", "wait_ms", "ttl_seconds"}, "telephony_sms_send")
    phone_number = _parse_required_str(args, "phone_number")
    message = _parse_required_str(args, "message")
    params = build_telephony_sms_send_params(phone_number, message)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("telephony.sms_send", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_device_camera_capture(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"facing", "max_width", "quality", "wait_ms", "ttl_seconds"}, "device_camera_capture")
    facing = _parse_optional_str(args, "facing")
    max_width = _parse_optional_int(args, "max_width", minimum=1, maximum=MAX_DISPLAY_DIMENSION)
    quality = _parse_optional_int(args, "quality", minimum=1, maximum=100)
    params = build_device_camera_capture_params(facing=facing, max_width=max_width, quality=quality)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("device.camera_capture", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_device_mic_record(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"duration_sec", "format", "wait_ms", "ttl_seconds"}, "device_mic_record")
    duration_sec = _parse_optional_int(args, "duration_sec", minimum=MIN_MIC_RECORD_SEC, maximum=MAX_MIC_RECORD_SEC)
    if duration_sec is None:
        raise _err(f"Parameter 'duration_sec' is required ({MIN_MIC_RECORD_SEC}..{MAX_MIC_RECORD_SEC})")
    fmt = _parse_optional_str(args, "format")
    params = build_device_mic_record_params(duration_sec, format=fmt)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("device.mic_record", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_clipboard_get(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"wait_ms", "ttl_seconds"}, "clipboard_get")
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("clipboard.get", {}, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_clipboard_set(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"text", "label", "sensitive", "wait_ms", "ttl_seconds"}, "clipboard_set")
    if "text" not in args or not isinstance(args["text"], str):
        raise _err("Parameter 'text' must be a string")
    label = _parse_optional_str(args, "label")
    sensitive = _parse_optional_bool(args, "sensitive")
    params = build_clipboard_set_params(args["text"], label=label, sensitive=sensitive)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("clipboard.set", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_device_lock(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"wait_ms", "ttl_seconds"}, "device_lock")
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("device.lock", {}, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


def _handle_device_wipe(client: BrainClient, args: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(args, {"reason", "wipe_external_storage", "wait_ms", "ttl_seconds"}, "device_wipe")
    reason = _parse_optional_str(args, "reason")
    wipe_ext = _parse_optional_bool(args, "wipe_external_storage")
    params = build_device_wipe_params(reason=reason, wipe_external_storage=wipe_ext)
    wait_ms, ttl_seconds = _extract_transport(args)
    return _format_task_result(client.submit("device.wipe", params, wait_ms=wait_ms, ttl_seconds=ttl_seconds, allow_high_risk=True))


# --- Tool Catalog ---

_TAP_TARGET_PROPS: dict[str, Any] = {
    "x": {"type": "number", "minimum": 0, "description": "Screen X coordinate (requires y)."},
    "y": {"type": "number", "minimum": 0, "description": "Screen Y coordinate (requires x)."},
    "ref": {"type": "string", "description": "Stable element ref from a previous ui_tree / display_tree snapshot."},
    "fingerprint": {"type": "string", "description": "Optional snapshot fingerprint to guard against stale ref taps."},
    "expected_fingerprint": {"type": "string", "description": "Alias for fingerprint."},
    "text": {"type": "string", "description": "Target element text or content description."},
    "view_id": {"type": "string", "description": "Target Android view resource ID."},
}

TOOL_DEFINITIONS: tuple[ToolSpec, ...] = (
    # --- Read-only & diagnostics (5) ---
    ToolSpec(
        name="device_status",
        wire_action="device.status",
        category="readonly",
        description=(
            "Query Android device telemetry: battery, charging, network, VPN, screen interactive state, "
            "accessibility service, notification listener, Shizuku status, and pause state. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("device.status"),
    ),
    ToolSpec(
        name="app_foreground",
        wire_action="app.foreground",
        category="readonly",
        description=(
            "Query the current foreground package and activity class on the main display. "
            "Returns blocked/fused markers if the foreground window is a blacklisted app or sensitive activity. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("app.foreground"),
    ),
    ToolSpec(
        name="apps_list",
        wire_action="apps.list",
        category="readonly",
        description=(
            "List launcher-visible installed Android apps along with local security blacklist flags. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "include_system": {
                    "type": "boolean",
                    "description": "Whether to include system apps (default false).",
                },
                "package_name": {
                    "type": "string",
                    "description": "Optional exact package name for fast single-package lookup (skips full launcher enumeration).",
                },
                "package": {
                    "type": "string",
                    "description": "Alias of package_name for fast single-package lookup.",
                },
            }
        ),
        handler=_handle_apps_list,
    ),
    ToolSpec(
        name="ui_tree",
        wire_action="ui.tree",
        category="readonly",
        description=(
            "Capture the redacted accessibility UI tree of the active main-display window, with optional "
            "incremental diff (since_fingerprint + diff) and on-device OCR fallback (force_ocr). "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_UI_NODES},
                "since_fingerprint": {"type": "string", "description": "Previous snapshot fingerprint for incremental diff."},
                "diff": {"type": "boolean", "description": "Return delta diff when since_fingerprint is provided."},
                "force_ocr": {"type": "boolean", "description": "Force on-device OCR augmentation on the captured window."},
                "debug_plaintext": {
                    "type": "boolean",
                    "description": "Debug switch: request unpruned plaintext UI tree instead of gzip-compressed tree.",
                },
            }
        ),
        handler=_handle_ui_tree,
    ),
    ToolSpec(
        name="ui_capture",
        wire_action="ui.capture",
        category="readonly",
        description=(
            "Capture a JPEG screenshot of the main display via AccessibilityService.takeScreenshot "
            "(adaptively compressed to fit the E2EE envelope; returns metadata text + MCP image block). "
            "Hard-refused on blacklisted apps, sensitive activities, password pages, or FLAG_SECURE windows, "
            "matching ui.tree fusion interception rules. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "max_width": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DISPLAY_DIMENSION,
                    "description": f"Optional max output width in pixels (1..{MAX_DISPLAY_DIMENSION}, default 720).",
                },
                "quality": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Optional JPEG quality (1..100, default 70; auto-stepped down if needed to fit envelope).",
                },
            }
        ),
        handler=_handle_ui_capture,
    ),
    ToolSpec(
        name="appops_query",
        wire_action="appops.query",
        category="readonly",
        description=(
            "Query sensitive permission AppOps usage history via Shizuku UserService. "
            "Degrades to ERR_SHIZUKU_INACTIVE if Shizuku is not active on the phone. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Optional package name filter."},
                "hours": {
                    "type": "integer",
                    "minimum": MIN_APPOPS_HOURS,
                    "maximum": MAX_APPOPS_HOURS,
                    "description": f"Lookback window in hours ({MIN_APPOPS_HOURS}..{MAX_APPOPS_HOURS}, default 24).",
                },
            }
        ),
        handler=_handle_appops_query,
    ),
    ToolSpec(
        name="battery_stats",
        wire_action="battery.stats",
        category="readonly",
        description=(
            "Query structured per-app battery usage (power mAh, percentage, foreground/background duration) via Shizuku. "
            "Never returns raw full batterystats dump. Degrades to ERR_SHIZUKU_INACTIVE if Shizuku is not active. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Optional package name filter."},
                "top_n": {
                    "type": "integer",
                    "minimum": MIN_BATTERY_TOP_N,
                    "maximum": MAX_BATTERY_TOP_N,
                    "description": f"Maximum number of apps to return ({MIN_BATTERY_TOP_N}..{MAX_BATTERY_TOP_N}, default 20).",
                },
            }
        ),
        handler=_handle_battery_stats,
    ),
    # --- Main-screen UI & app operations (8) ---
    ToolSpec(
        name="ui_tap",
        wire_action="ui.tap",
        category="operation",
        description=(
            "Tap an element on the main display by coordinates (x, y), stable ref, text (a11y or source='ocr'), or view_id. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                **_TAP_TARGET_PROPS,
                "source": {
                    "type": "string",
                    "enum": ["a11y", "ocr"],
                    "description": "Lookup source when tapping by text ('a11y' or 'ocr').",
                },
            }
        ),
        handler=_handle_ui_tap,
    ),
    ToolSpec(
        name="ui_tap_text_ocr",
        wire_action="ui.tap_text_ocr",
        category="operation",
        description=(
            "Locate and tap visible text on the main display using on-device OCR. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"text": {"type": "string", "description": "Visible text to locate via on-device OCR."}},
            required=["text"],
        ),
        handler=_handle_ui_tap_text_ocr,
    ),
    ToolSpec(
        name="ui_long_press",
        wire_action="ui.long_press",
        category="operation",
        description=(
            "Long-press an element on the main display by coordinates (x, y), ref, text, or view_id. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                **_TAP_TARGET_PROPS,
                "duration_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_GESTURE_DURATION_MS,
                    "description": f"Press duration in ms (1..{MAX_GESTURE_DURATION_MS}).",
                },
            }
        ),
        handler=_handle_ui_long_press,
    ),
    ToolSpec(
        name="ui_swipe",
        wire_action="ui.swipe",
        category="operation",
        description=(
            "Perform a swipe gesture on the main display from (x1, y1) to (x2, y2). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "x1": {"type": "number", "minimum": 0},
                "y1": {"type": "number", "minimum": 0},
                "x2": {"type": "number", "minimum": 0},
                "y2": {"type": "number", "minimum": 0},
                "duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_GESTURE_DURATION_MS},
            },
            required=["x1", "y1", "x2", "y2"],
        ),
        handler=_handle_ui_swipe,
    ),
    ToolSpec(
        name="ui_input",
        wire_action="ui.input",
        category="operation",
        description=(
            "Set text on the currently focused editable field on the main display. "
            "Never fills password/OTP fields (hard-blocked or handed off to the user on-device). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"text": {"type": "string", "description": "Text to input into the focused editable field."}},
            required=["text"],
        ),
        handler=_handle_ui_input,
    ),
    ToolSpec(
        name="ui_back",
        wire_action="ui.back",
        category="operation",
        description=(
            "Trigger global Back navigation on the main display. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("ui.back", allow_operations=True),
    ),
    ToolSpec(
        name="ui_home",
        wire_action="ui.home",
        category="operation",
        description=(
            "Trigger global Home navigation on the main display. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("ui.home", allow_operations=True),
    ),
    ToolSpec(
        name="ui_global_action",
        wire_action="ui.global_action",
        category="operation",
        description=(
            "Trigger an Android accessibility global action on the main display "
            "(notifications, quick_settings, recents, split_screen, lock_screen, power_dialog). "
            "Returns ERR_UNSUPPORTED_ON_DEVICE when unsupported on the device/OS version. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "action": {
                    "type": "string",
                    "enum": sorted(ALLOWED_GLOBAL_ACTIONS),
                    "description": "Target accessibility global action name.",
                },
            },
            required=["action"],
        ),
        handler=_handle_ui_global_action,
    ),
    ToolSpec(
        name="media_control",
        wire_action="media.control",
        category="operation",
        description=(
            "Control active Android media playback via MediaSessionManager (play_pause, next, previous, stop). "
            "Returns ERR_NO_ACTIVE_MEDIA_SESSION when no active session exists (never fakes success) and "
            "ERR_NOTIFICATION_LISTENER_INACTIVE if notification access is not granted. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "command": {
                    "type": "string",
                    "enum": sorted(ALLOWED_MEDIA_COMMANDS),
                    "description": "Media transport command: play_pause, next, previous, or stop.",
                },
                "package_name": {
                    "type": "string",
                    "description": "Optional media app package name filter when multiple sessions are active.",
                },
            },
            required=["command"],
        ),
        handler=_handle_media_control,
    ),
    ToolSpec(
        name="device_torch",
        wire_action="device.torch",
        category="operation",
        description=(
            "Turn the Android device flashlight (torch) on or off via CameraManager. "
            "Returns ERR_UNSUPPORTED_ON_DEVICE if no flash hardware is present. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "enabled": {
                    "type": "boolean",
                    "description": "True to turn torch on, false to turn torch off.",
                },
            },
            required=["enabled"],
        ),
        handler=_handle_device_torch,
    ),
    ToolSpec(
        name="device_vibrate",
        wire_action="device.vibrate",
        category="operation",
        description=(
            "Trigger a bounded one-shot vibration on the Android device (duration_ms capped at "
            f"{MAX_VIBRATE_DURATION_MS}ms). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "duration_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_VIBRATE_DURATION_MS,
                    "description": f"Optional vibration duration in ms (1..{MAX_VIBRATE_DURATION_MS}, default 200).",
                },
                "amplitude": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 255,
                    "description": "Optional vibration amplitude (1..255; ignored if device lacks amplitude control).",
                },
            }
        ),
        handler=_handle_device_vibrate,
    ),
    ToolSpec(
        name="device_tts",
        wire_action="device.tts",
        category="operation",
        description=(
            "Speak text locally on the phone using Android TextToSpeech with lazy initialization and immediate "
            "engine shutdown after playback (zero standby overhead). Spoken text is never written to audit logs. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "text": {
                    "type": "string",
                    "maxLength": MAX_TTS_TEXT_LENGTH,
                    "description": f"Text to speak locally (1..{MAX_TTS_TEXT_LENGTH} chars).",
                },
                "language": {
                    "type": "string",
                    "description": "Optional BCP-47 language tag (e.g. zh-CN, en-US).",
                },
                "speech_rate": {
                    "type": "number",
                    "minimum": MIN_TTS_RATE_OR_PITCH,
                    "maximum": MAX_TTS_RATE_OR_PITCH,
                    "description": f"Optional speech rate ({MIN_TTS_RATE_OR_PITCH}..{MAX_TTS_RATE_OR_PITCH}, default 1.0).",
                },
                "pitch": {
                    "type": "number",
                    "minimum": MIN_TTS_RATE_OR_PITCH,
                    "maximum": MAX_TTS_RATE_OR_PITCH,
                    "description": f"Optional voice pitch ({MIN_TTS_RATE_OR_PITCH}..{MAX_TTS_RATE_OR_PITCH}, default 1.0).",
                },
            },
            required=["text"],
        ),
        handler=_handle_device_tts,
    ),
    ToolSpec(
        name="app_launch",
        wire_action="app.launch",
        category="operation",
        description=(
            "Launch an installed Android app by package_name, an explicit Activity (package_name + activity_name), "
            "or an ACTION_VIEW deep link (uri, optional package_name/activity_name/extras). "
            "Blacklisted financial/auth/settings apps, sensitive activities, dangerous URI schemes, and "
            "password/OTP/credential extra key names are hard-rejected on-device. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Optional Android package name (required unless uri is provided)."},
                "uri": {"type": "string", "description": "Optional ACTION_VIEW deep-link URI (https:// or allowed custom app scheme)."},
                "activity_name": {"type": "string", "description": "Optional explicit Activity class name (requires package_name)."},
                "extras": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Optional string key-value Intent extras (max 20 entries; password/OTP/token keys forbidden).",
                },
            }
        ),
        handler=_handle_app_launch,
    ),
    ToolSpec(
        name="device_wake",
        wire_action="device.wake",
        category="operation",
        description=(
            "Wake the physical Android screen via Shizuku (IPowerManager.wakeUp with KEYCODE_WAKEUP fallback) "
            "for screen-off recovery (e.g. MIUI/HyperOS sleep). Waking the screen itself is not blocked when a "
            "blacklisted app is in the foreground while asleep, but the phone kill-switch (paused) still blocks it "
            "(ERR_EXECUTOR_PAUSED) and all subsequent reads/operations remain strictly gated by phone-side security "
            "blacklists and sensitive-activity guards."
        ),
        input_schema=_schema(
            {
                "reason": {
                    "type": "string",
                    "description": "Optional wake reason tag (max 64 chars, default 'muse_device_wake').",
                },
                "method": {
                    "type": "string",
                    "enum": sorted(ALLOWED_DEVICE_WAKE_METHODS),
                    "description": "Optional wake strategy: 'auto' (default), 'power_manager', or 'keycode_wakeup'.",
                },
                "force": {
                    "type": "boolean",
                    "description": "Force wake invocation even if device already reports interactive (default false).",
                },
            }
        ),
        handler=_handle_device_wake,
    ),
    ToolSpec(
        name="app_freeze",
        wire_action="app.freeze",
        category="operation",
        description=(
            "Suspend/freeze an Android app via Dhizuku DevicePolicyManager (setPackagesSuspended). "
            "Returns ERR_DHIZUKU_INACTIVE if Dhizuku is unavailable; refuses self, critical system apps, and payment/bank/wallet/password/OTP apps. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name to freeze."}},
            required=["package_name"],
        ),
        handler=_handle_app_package_action("app.freeze", "app_freeze"),
    ),
    ToolSpec(
        name="app_unfreeze",
        wire_action="app.unfreeze",
        category="operation",
        description=(
            "Unsuspend/unfreeze an Android app via Dhizuku DevicePolicyManager (setPackagesSuspended). "
            "Returns ERR_DHIZUKU_INACTIVE if Dhizuku is unavailable. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name to unfreeze."}},
            required=["package_name"],
        ),
        handler=_handle_app_package_action("app.unfreeze", "app_unfreeze"),
    ),
    ToolSpec(
        name="app_hide",
        wire_action="app.hide",
        category="operation",
        description=(
            "Hide an Android app via Dhizuku DevicePolicyManager (setApplicationHidden). "
            "Returns ERR_DHIZUKU_INACTIVE if Dhizuku is unavailable; refuses self, critical system apps, and payment/bank/wallet/password/OTP apps. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name to hide."}},
            required=["package_name"],
        ),
        handler=_handle_app_package_action("app.hide", "app_hide"),
    ),
    ToolSpec(
        name="app_unhide",
        wire_action="app.unhide",
        category="operation",
        description=(
            "Unhide a previously hidden Android app via Dhizuku DevicePolicyManager (setApplicationHidden). "
            "Returns ERR_DHIZUKU_INACTIVE if Dhizuku is unavailable. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name to unhide."}},
            required=["package_name"],
        ),
        handler=_handle_app_package_action("app.unhide", "app_unhide"),
    ),
    ToolSpec(
        name="app_force_stop",
        wire_action="app.force_stop",
        category="operation",
        description=(
            "Force-stop an Android app via Shizuku shell `am force-stop` and verify process termination on-device. "
            "Returns ERR_SHIZUKU_INACTIVE if Shizuku is unavailable; refuses self, critical system apps, and payment/bank/wallet/password/OTP apps. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name to force-stop."}},
            required=["package_name"],
        ),
        handler=_handle_app_force_stop,
    ),
    ToolSpec(
        name="app_install",
        wire_action="app.install",
        category="operation",
        description=(
            "Silently install an APK already stored in a whitelisted phone directory (/sdcard/Download, /sdcard/Documents, /sdcard/DCIM, /sdcard/Pictures, or WishGhost external dir) "
            "via Dhizuku/Shizuku with post-install package & signer verification. Requires local manual switch enabled AND on-device confirmation; "
            "remote APK bytes/URL sideloading, self-package install (must use update.install), and blacklisted/system apps are hard-blocked. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "apk_path": {"type": "string", "description": "Absolute path to an existing .apk inside a whitelisted phone directory."},
                "expected_package_name": {"type": "string", "description": "Optional expected APK package name to verify before installation."},
                "expected_sha256": {"type": "string", "description": "Optional 64-hex SHA-256 checksum of the local APK file."},
                "channel": {"type": "string", "enum": sorted(ALLOWED_APP_CHANNELS), "description": "Optional install channel: auto (default), dhizuku, or shizuku."},
            },
            required=["apk_path"],
        ),
        handler=_handle_app_install,
    ),
    ToolSpec(
        name="app_uninstall",
        wire_action="app.uninstall",
        category="operation",
        description=(
            "Uninstall a non-system user app via Dhizuku/Shizuku with post-uninstall verification. "
            "Requires local manual switch enabled AND on-device confirmation; self, protected, system, and blacklisted apps are hard-blocked (ERR_UNINSTALL_PROTECTED_BLOCKED). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Android package name to uninstall."},
                "channel": {"type": "string", "enum": sorted(ALLOWED_APP_CHANNELS), "description": "Optional uninstall channel: auto (default), dhizuku, or shizuku."},
            },
            required=["package_name"],
        ),
        handler=_handle_app_uninstall,
    ),
    ToolSpec(
        name="app_clear_cache",
        wire_action="app.clear_cache",
        category="operation",
        description=(
            "Clear an Android app's cache ONLY (never app data) via Shizuku. "
            "Requires local manual switch enabled AND on-device confirmation; refuses self, critical system, and blacklisted apps. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name whose cache will be cleared."}},
            required=["package_name"],
        ),
        handler=_handle_app_clear_cache,
    ),
    # --- Whitelisted File Export / Import (4) ---
    ToolSpec(
        name="file_list",
        wire_action="file.list",
        category="file",
        description=(
            "List entries in a whitelisted phone directory (/sdcard/Download, /sdcard/Documents, /sdcard/DCIM, /sdcard/Pictures, or WishGhost external dir). "
            "Paths outside whitelist, '..' traversal, and symlink escapes are hard-blocked (ERR_PATH_NOT_ALLOWED); audit logs record path/count only. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "path": {"type": "string", "description": "Whitelisted absolute directory path."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_FILE_LIST_ENTRIES, "description": f"Max entries to return (1..{MAX_FILE_LIST_ENTRIES}, default 200)."},
                "include_hidden": {"type": "boolean", "description": "Optional: include dotfiles (internal staging files are always excluded)."},
            },
            required=["path"],
        ),
        handler=_handle_file_list,
    ),
    ToolSpec(
        name="file_read",
        wire_action="file.read",
        category="file",
        description=(
            f"Read a chunk of a whitelisted phone file (max {MAX_FILE_CHUNK_BYTES} bytes/chunk aligned with 256 KiB E2EE envelope budget), "
            "returning Base64 data, total_size, chunk_sha256, and full-file sha256 for brain-side reassembly & verification. "
            "Paths outside whitelist, '..' traversal, and symlinks are hard-blocked; audit logs never store file contents. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "path": {"type": "string", "description": "Whitelisted absolute file path."},
                "offset": {"type": "integer", "minimum": 0, "description": "Byte offset to start reading from (default 0)."},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_FILE_CHUNK_BYTES, "description": f"Chunk length in bytes (1..{MAX_FILE_CHUNK_BYTES})."},
            },
            required=["path"],
        ),
        handler=_handle_file_read,
    ),
    ToolSpec(
        name="file_write",
        wire_action="file.write",
        category="file",
        description=(
            f"Write a chunk (max {MAX_FILE_CHUNK_BYTES} bytes) to a whitelisted phone file (max {MAX_FILE_WRITE_BYTES} bytes total) via staging temp file, "
            "mandatory full-file SHA-256 verification on final=true, and atomic rename. System/app-private/outside-whitelist/symlink targets are hard-blocked; audit logs never store file contents. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "path": {"type": "string", "description": "Whitelisted absolute target file path."},
                "data_base64": {"type": "string", "description": "RFC 4648 Base64 chunk payload (empty string allowed for 0-byte file)."},
                "offset": {"type": "integer", "minimum": 0, "description": "Sequential byte offset (default 0)."},
                "upload_id": {"type": "string", "description": "Upload session ID (8..64 chars [A-Za-z0-9._-]); required for multi-chunk writes."},
                "total_size": {"type": "integer", "minimum": 0, "maximum": MAX_FILE_WRITE_BYTES, "description": f"Expected total file size in bytes (0..{MAX_FILE_WRITE_BYTES})."},
                "sha256": {"type": "string", "description": "64-hex full-file SHA-256 checksum (required when final=true)."},
                "chunk_sha256": {"type": "string", "description": "Optional 64-hex SHA-256 checksum of this chunk."},
                "final": {"type": "boolean", "description": "Whether this is the final chunk to verify and atomically commit (default true)."},
                "overwrite": {"type": "boolean", "description": "Whether to overwrite an existing whitelisted regular file (default true)."},
            },
            required=["path", "data_base64"],
        ),
        handler=_handle_file_write,
    ),
    ToolSpec(
        name="file_delete",
        wire_action="file.delete",
        category="file",
        description=(
            "Delete a single regular file inside a whitelisted phone directory after mandatory on-device user confirmation. "
            "Directories, whitelist roots, symlinks, and outside-whitelist paths are hard-blocked; audit logs record path/size/sha256 only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"path": {"type": "string", "description": "Whitelisted absolute regular file path to delete."}},
            required=["path"],
        ),
        handler=_handle_file_delete,
    ),
    # --- Virtual display operations (13) ---
    ToolSpec(
        name="display_create",
        wire_action="display.create",
        category="virtual_display",
        description=(
            "Create an isolated virtual display via Shizuku for background app automation. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "name": {"type": "string", "maxLength": MAX_DISPLAY_NAME_LENGTH},
                "width": {"type": "integer", "minimum": 1, "maximum": MAX_DISPLAY_DIMENSION},
                "height": {"type": "integer", "minimum": 1, "maximum": MAX_DISPLAY_DIMENSION},
                "density_dpi": {"type": "integer", "minimum": 1, "maximum": MAX_DISPLAY_DPI},
                "own_focus": {
                    "type": "boolean",
                    "description": (
                        "Whether to set VIRTUAL_DISPLAY_FLAG_OWN_FOCUS (default true; set false for A/B focus testing)."
                    ),
                },
            }
        ),
        handler=_handle_display_create,
    ),
    ToolSpec(
        name="display_destroy",
        wire_action="display.destroy",
        category="virtual_display",
        description=(
            "Destroy a previously created virtual display (display_id > 0; main display 0 is forbidden). "
            "By default only tasks marked keep_task_on_destroy=true are migrated to display 0; "
            "temporary tasks are destroyed on removal unless migrate_tasks is explicitly set. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1, "description": "Virtual display ID (> 0)."},
                "migrate_tasks": {
                    "type": "boolean",
                    "description": (
                        "Optional task migration override: omit to follow per-task keep_task_on_destroy markers "
                        "(temporary tasks destroyed); true migrates all tasks; false drops all tasks."
                    ),
                },
            },
            required=["display_id"],
        ),
        handler=_handle_display_destroy,
    ),
    ToolSpec(
        name="display_launch",
        wire_action="display.launch",
        category="virtual_display",
        description=(
            "Launch an Android app on a specific virtual display (display_id > 0). "
            "Set keep_task_on_destroy=true for long-running tasks (e.g., Gemini Deep Research) that should migrate back to main display on destroy; "
            "defaults to false (temporary task destroyed with the virtual display). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "package_name": {"type": "string"},
                "activity_name": {"type": "string", "description": "Optional explicit activity class name."},
                "keep_task_on_destroy": {
                    "type": "boolean",
                    "description": (
                        "Whether to keep and migrate this task to display 0 when display_destroy runs "
                        "(default false; set true for long-running sessions like Gemini Deep Research)."
                    ),
                },
                "focus_mode": {
                    "type": "string",
                    "enum": list(ALLOWED_DISPLAY_LAUNCH_FOCUS_MODES),
                    "default": DEFAULT_DISPLAY_LAUNCH_FOCUS_MODE,
                    "description": (
                        "Focus preservation strategy on launch/reuse: 'default', 'launch_behind', "
                        "'restore_main_focus', or 'launch_behind_restore' (default 'launch_behind_restore')."
                    ),
                },
            },
            required=["display_id", "package_name"],
        ),
        handler=_handle_display_launch,
    ),
    ToolSpec(
        name="display_tasks",
        wire_action="display.tasks",
        category="virtual_display",
        description=(
            "List tasks running on a virtual display (display_id > 0; sensitive tasks are redacted on-device). "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {"display_id": {"type": "integer", "minimum": 1}},
            required=["display_id"],
        ),
        handler=_handle_display_id_only("display.tasks", "display_tasks"),
    ),
    ToolSpec(
        name="display_switch",
        wire_action="display.switch",
        category="virtual_display",
        description=(
            "Bring a task or package to the foreground on a virtual display (display_id > 0). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "task_id": {"type": "integer", "minimum": 1},
                "package_name": {"type": "string"},
            },
            required=["display_id"],
        ),
        handler=_handle_display_switch,
    ),
    ToolSpec(
        name="display_tree",
        wire_action="display.tree",
        category="virtual_display",
        description=(
            "Capture the redacted accessibility UI tree of a virtual display (display_id > 0), "
            "with automatic Shizuku UiAutomation fallback (annotated with source='uiautomation_fallback') when no "
            "accessibility window is exposed, plus optional incremental diff and OCR fallback. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_UI_NODES},
                "since_fingerprint": {"type": "string"},
                "diff": {"type": "boolean"},
                "force_ocr": {"type": "boolean"},
                "debug_plaintext": {
                    "type": "boolean",
                    "description": "Debug switch: request unpruned plaintext UI tree instead of gzip-compressed tree.",
                },
            },
            required=["display_id"],
        ),
        handler=_handle_display_tree,
    ),
    ToolSpec(
        name="display_tap",
        wire_action="display.tap",
        category="virtual_display",
        description=(
            "Tap an element on a virtual display (display_id > 0) by (x, y), ref, text (a11y or source='ocr'), or view_id. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                **_TAP_TARGET_PROPS,
                "source": {"type": "string", "enum": ["a11y", "ocr"]},
            },
            required=["display_id"],
        ),
        handler=_handle_display_tap,
    ),
    ToolSpec(
        name="display_tap_text_ocr",
        wire_action="display.tap_text_ocr",
        category="virtual_display",
        description=(
            "Locate and tap visible text on a virtual display (display_id > 0) using on-device OCR. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "text": {"type": "string"},
            },
            required=["display_id", "text"],
        ),
        handler=_handle_display_tap_text_ocr,
    ),
    ToolSpec(
        name="display_long_press",
        wire_action="display.long_press",
        category="virtual_display",
        description=(
            "Long-press coordinates (x, y) on a virtual display (display_id > 0). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "x": {"type": "number", "minimum": 0},
                "y": {"type": "number", "minimum": 0},
                "duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_GESTURE_DURATION_MS},
            },
            required=["display_id", "x", "y"],
        ),
        handler=_handle_display_long_press,
    ),
    ToolSpec(
        name="display_swipe",
        wire_action="display.swipe",
        category="virtual_display",
        description=(
            "Perform a swipe gesture on a virtual display (display_id > 0) from (x1, y1) to (x2, y2). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "x1": {"type": "number", "minimum": 0},
                "y1": {"type": "number", "minimum": 0},
                "x2": {"type": "number", "minimum": 0},
                "y2": {"type": "number", "minimum": 0},
                "duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_GESTURE_DURATION_MS},
            },
            required=["display_id", "x1", "y1", "x2", "y2"],
        ),
        handler=_handle_display_swipe,
    ),
    ToolSpec(
        name="display_input",
        wire_action="display.input",
        category="virtual_display",
        description=(
            "Set text on the focused editable field of a virtual display (display_id > 0). "
            "Password/OTP fields are never auto-filled (hard-blocked or handed off to main display). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "text": {"type": "string"},
            },
            required=["display_id", "text"],
        ),
        handler=_handle_display_input,
    ),
    ToolSpec(
        name="display_key",
        wire_action="display.key",
        category="virtual_display",
        description=(
            "Inject an Android KeyEvent key_code (e.g. 4=BACK, 66=ENTER) into a virtual display (display_id > 0). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "key_code": {"type": "integer", "minimum": 1},
            },
            required=["display_id", "key_code"],
        ),
        handler=_handle_display_key,
    ),
    ToolSpec(
        name="display_screenshot",
        wire_action="display.capture",
        category="virtual_display",
        description=(
            "Capture a JPEG screenshot of a virtual display (display_id > 0; maps to wire action display.capture). "
            "Blacklisted/sensitive windows are refused on-device. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "display_id": {"type": "integer", "minimum": 1},
                "max_width": {"type": "integer", "minimum": 1, "maximum": MAX_DISPLAY_DIMENSION},
                "quality": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            required=["display_id"],
        ),
        handler=_handle_display_screenshot,
    ),
    # --- Guarded Programs (5) ---
    ToolSpec(
        name="program_save",
        wire_action="program.save",
        category="program",
        description=(
            "Save a Guarded Program definition on the phone executor for repeatable multi-step automation. "
            "Supports optional control-flow steps (wait_for, if, loop with hard iteration caps, set_var), "
            "runtime variables, per-step on_fail (stop|skip), and hard total-step/duration caps. "
            "Every step inside a program is still subject to phone-side safety guards. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "program": {
                    "type": "object",
                    "description": (
                        "Guarded Program JSON object (name, steps, optional params/variables/max_total_steps/"
                        "max_duration_ms/control-flow steps)."
                    ),
                },
            },
            required=["program"],
        ),
        handler=_handle_program_save,
    ),
    ToolSpec(
        name="program_list",
        wire_action="program.list",
        category="program",
        description=(
            "List saved Guarded Programs on the phone executor with control-flow and trigger summaries "
            "(metadata only; no sensitive parameter values or trigger arg values). "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("program.list", allow_program=True),
    ),
    ToolSpec(
        name="program_run",
        wire_action="program.run",
        category="program",
        description=(
            "Execute a saved Guarded Program by name or an inline program object with optional args. "
            "Supports wait_for/if/loop/set_var control flow, on_fail policies, and hard step/duration/loop caps. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "name": {"type": "string", "description": "Name of a saved Guarded Program."},
                "program": {"type": "object", "description": "Inline Guarded Program JSON object."},
                "args": {"type": "object", "description": "Optional runtime parameter bindings."},
                "save_on_success": {"type": "boolean", "description": "Save inline program if execution succeeds."},
            }
        ),
        handler=_handle_program_run,
    ),
    ToolSpec(
        name="program_delete",
        wire_action="program.delete",
        category="program",
        description=(
            "Delete a saved Guarded Program by name on the phone executor (also cleans up bound triggers). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"name": {"type": "string", "description": "Saved program name to delete."}},
            required=["name"],
        ),
        handler=_handle_program_delete,
    ),
    ToolSpec(
        name="program_trigger",
        wire_action="program.trigger",
        category="program",
        description=(
            "Bind, list, delete, enable, or disable local Guarded Program triggers on the phone executor "
            "(schedule via AlarmManager once/daily, notification keyword match via existing listener, or "
            "app_open evaluated only while accessibility listening is active with zero standby polling). "
            "Triggers default to disabled (enabled=false), persist locally, reject blacklisted packages, "
            "and emit encrypted trigger results via events. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "op": {
                    "type": "string",
                    "enum": sorted(ALLOWED_PROGRAM_TRIGGER_OPS),
                    "description": "Trigger operation: bind, list, delete, enable, or disable.",
                },
                "trigger_id": {
                    "type": "string",
                    "description": "Trigger ID (required for delete/enable/disable; optional custom ID for bind).",
                },
                "program_name": {
                    "type": "string",
                    "description": "Bound saved program name (required for bind; optional filter for list).",
                },
                "type": {
                    "type": "string",
                    "enum": sorted(ALLOWED_PROGRAM_TRIGGER_TYPES),
                    "description": "Trigger type (schedule | notification | app_open; required for bind).",
                },
                "config": {
                    "type": "object",
                    "description": (
                        "Trigger config: schedule({mode:once|daily, trigger_at_ms|hour/minute}), "
                        "notification({package_name, keywords, match_mode:any|all, ignore_case, ignore_ongoing}), "
                        "app_open({package_name}); optional cooldown_sec (10..86400)."
                    ),
                },
                "enabled": {
                    "type": "boolean",
                    "description": "Initial enabled state for bind (defaults to false) or filter for list.",
                },
                "args": {
                    "type": "object",
                    "description": "Optional static args passed when trigger fires (never returned by list).",
                },
            },
            required=["op"],
        ),
        handler=_handle_program_trigger,
    ),
    # --- Events & Handoff (2) ---
    ToolSpec(
        name="events_poll",
        wire_action="relay.events",
        category="events",
        description=(
            "Long-poll and verify/decrypt proactive device events from the blind relay (GET /v1/events): "
            "event.ui_changed, event.notification, and event.handoff. "
            "Sensitive notifications (OTP/banking/auth) are filtered/redacted on-device before encryption."
        ),
        input_schema=_schema(
            {
                "wait_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_WAIT_MS,
                    "description": f"Long-poll wait time in ms (0..{MAX_WAIT_MS}, default 0).",
                },
                "event_types": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": sorted(ALLOWED_EVENT_MSG_TYPES),
                    },
                    "description": "Optional filter list of event types.",
                },
            },
            include_transport=False,
        ),
        handler=_handle_events_poll,
    ),
    ToolSpec(
        name="handoff_resume",
        wire_action="handoff.resume",
        category="handoff",
        description=(
            "Resume automation after the user completes a local password/OTP handoff on the phone. "
            "MCP never sees or inputs credentials. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "handoff_id": {
                    "type": "string",
                    "description": "Optional handoff session ID returned by the handoff event/response.",
                },
            }
        ),
        handler=_handle_handoff_resume,
    ),
    # --- Notifications, System Settings, Permissions, Diagnostics & Readonly Shell (Batch 3a: 12) ---
    ToolSpec(
        name="notifications_list",
        wire_action="notifications.list",
        category="readonly",
        description=(
            "List active Android notifications via MuseNotificationListenerService. "
            "Blacklisted apps are omitted, titles/bodies follow existing redaction rules, and OTP/verification-code "
            "notifications suppress body text completely. Returns ERR_NOTIFICATION_LISTENER_INACTIVE if unauthorized. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Optional package filter (blacklisted packages rejected)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_NOTIFICATION_LIST_LIMIT, "description": "Max notifications to return (default 50)."},
                "include_ongoing": {"type": "boolean", "description": "Include ongoing notifications (default true)."},
            }
        ),
        handler=_handle_notifications_list,
    ),
    ToolSpec(
        name="notifications_act",
        wire_action="notifications.act",
        category="operation",
        description=(
            "Act on an active notification by key: dismiss, open (main contentIntent), action_button, or reply (RemoteInput). "
            "Blacklisted apps are hard-rejected; reply actions and sensitive action buttons require mandatory on-device confirmation. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "key": {"type": "string", "description": "Active notification key from notifications_list."},
                "action": {
                    "type": "string",
                    "enum": sorted(ALLOWED_NOTIFICATION_ACTIONS),
                    "description": "Action to perform: dismiss, open, action_button, or reply.",
                },
                "action_index": {"type": "integer", "minimum": 0, "description": "Optional action button index."},
                "action_title": {"type": "string", "description": "Optional action button title for action_button."},
                "reply_text": {"type": "string", "description": "Reply text (1..500 chars) required for action='reply'."},
            },
            required=["key", "action"],
        ),
        handler=_handle_notifications_act,
    ),
    ToolSpec(
        name="settings_get",
        wire_action="settings.get",
        category="readonly",
        description=(
            "Read whitelisted system setting states (brightness, brightness_mode, volume/volume_*, auto_rotate, "
            "dnd, wifi, bluetooth, location, airplane_mode). Omit key/keys to read all whitelisted items. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "key": {"type": "string", "enum": sorted(ALLOWED_SETTING_KEYS), "description": "Single whitelisted setting key."},
                "keys": {
                    "type": "array",
                    "items": {"type": "string", "enum": sorted(ALLOWED_SETTING_KEYS)},
                    "description": "List of whitelisted setting keys.",
                },
                "stream": {"type": "string", "enum": sorted(ALLOWED_VOLUME_STREAMS), "description": "Optional volume stream when key='volume'."},
            }
        ),
        handler=_handle_settings_get,
    ),
    ToolSpec(
        name="settings_set",
        wire_action="settings.set",
        category="operation",
        description=(
            "Modify a whitelisted system setting with post-write readback verification (never fakes success; "
            "returns ERR_UNSUPPORTED_ON_DEVICE or ERR_SHIZUKU_INACTIVE if unsupported). High-impact toggles "
            "(airplane_mode, wifi, bluetooth, location, dnd) require mandatory on-device confirmation. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "key": {"type": "string", "enum": sorted(ALLOWED_SETTING_KEYS), "description": "Whitelisted setting key."},
                "value": {"description": "Target value (int for brightness/volume, bool for toggles, string for dnd/brightness_mode)."},
                "stream": {"type": "string", "enum": sorted(ALLOWED_VOLUME_STREAMS), "description": "Optional volume stream when key='volume'."},
                "disable_auto": {"type": "boolean", "description": "For brightness, switch brightness_mode to manual (default true)."},
            },
            required=["key", "value"],
        ),
        handler=_handle_settings_set,
    ),
    ToolSpec(
        name="appops_set",
        wire_action="appops.set",
        category="operation",
        description=(
            "Set a single AppOps op mode for a non-protected user app via Shizuku with mandatory on-device confirmation "
            "and post-change readback verification. Self, critical system, and sensitive/financial apps are hard-refused. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Target non-protected Android package name."},
                "op": {"type": "string", "description": "AppOps op name (e.g. READ_CLIPBOARD, CAMERA, RECORD_AUDIO)."},
                "mode": {"type": "string", "enum": sorted(ALLOWED_APPOPS_MODES), "description": "Target AppOps mode."},
            },
            required=["package_name", "op", "mode"],
        ),
        handler=_handle_appops_set,
    ),
    ToolSpec(
        name="app_permission_set",
        wire_action="app.permission_set",
        category="operation",
        description=(
            "Grant or revoke a whitelisted runtime permission for a non-protected user app via Shizuku with mandatory "
            "on-device confirmation and readback verification. Self, critical system, sensitive apps, and privileged "
            "escalation permissions are hard-refused. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Target non-protected Android package name."},
                "permission": {"type": "string", "description": "Standard runtime permission (e.g. android.permission.CAMERA)."},
                "state": {"type": "string", "enum": sorted(ALLOWED_PERMISSION_STATES), "description": "'grant' or 'revoke'."},
            },
            required=["package_name", "permission", "state"],
        ),
        handler=_handle_app_permission_set,
    ),
    ToolSpec(
        name="device_storage",
        wire_action="device.storage",
        category="readonly",
        description=(
            "Read storage partition capacities (data, external, system) via StatFs. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_simple_submit("device.storage"),
    ),
    ToolSpec(
        name="apps_usage",
        wire_action="apps.usage",
        category="readonly",
        description=(
            "Read per-app foreground duration and network traffic within available UsageStats/NetworkStats/Shizuku scope. "
            "Returns ERR_PERMISSION_DENIED if unauthorized without stealth-enabling permissions. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "hours": {"type": "integer", "minimum": 1, "maximum": 720, "description": "Lookback window in hours (default 24)."},
                "top_n": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max apps to return (default 20)."},
                "package_name": {"type": "string", "description": "Optional package filter."},
            }
        ),
        handler=_handle_apps_usage,
    ),
    ToolSpec(
        name="device_processes",
        wire_action="device.processes",
        category="readonly",
        description=(
            "List running processes via Shizuku (PID, PPID, user, RSS KB, state, process name; no raw cmdline secrets). "
            "Returns ERR_SHIZUKU_INACTIVE when Shizuku is unavailable. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "package_name": {"type": "string", "description": "Optional process/package name filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PROCESS_LIST_LIMIT, "description": "Max processes (default 100)."},
                "sort_by": {"type": "string", "enum": sorted(ALLOWED_PROCESS_SORT_BY), "description": "Sort order (default 'rss')."},
            }
        ),
        handler=_handle_device_processes,
    ),
    ToolSpec(
        name="device_wifi",
        wire_action="device.wifi",
        category="readonly",
        description=(
            "Read current WiFi connection state and cached scan results with strict SSID and BSSID masking/redaction. "
            "Never enables WiFi or triggers active scans. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "include_scan": {"type": "boolean", "description": "Include redacted cached scan results (default true)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_WIFI_SCAN_LIMIT, "description": "Max scan entries (default 30)."},
            }
        ),
        handler=_handle_device_wifi,
    ),
    ToolSpec(
        name="device_location",
        wire_action="device.location",
        category="readonly",
        description=(
            "Read cached last known location ONLY when location permission is already granted and system location switch "
            "is ON. Returns ERR_PERMISSION_DENIED if not granted and NEVER stealth-requests or enables location. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "provider": {"type": "string", "enum": sorted(ALLOWED_LOCATION_PROVIDERS), "description": "Location provider (default 'auto')."},
            }
        ),
        handler=_handle_device_location,
    ),
    ToolSpec(
        name="shell_readonly",
        wire_action="shell.readonly",
        category="readonly",
        description=(
            "Execute a strictly whitelisted read-only shell template via Shizuku (dumpsys_service, settings_get, "
            "pm_list, getprop, ping). Arbitrary command strings and shell metacharacters are hard-blocked; output is "
            "size-capped, timeout-capped, and redacted; audit logs record template names only. "
            + READONLY_SECURITY_NOTE
        ),
        input_schema=_schema(
            {
                "template": {"type": "string", "enum": sorted(ALLOWED_READONLY_SHELL_TEMPLATES), "description": "Preset read-only template name."},
                "service": {"type": "string", "enum": sorted(ALLOWED_DUMPSYS_SERVICES), "description": "For dumpsys_service: whitelisted service name."},
                "sub_arg": {"type": "string", "description": "For dumpsys_service: optional allowed sub-argument or non-blacklisted package."},
                "namespace": {"type": "string", "enum": sorted(ALLOWED_SETTINGS_NAMESPACES), "description": "For settings_get: system/global/secure."},
                "key": {"type": "string", "description": "For settings_get or getprop: whitelisted key name."},
                "target": {"type": "string", "enum": sorted(ALLOWED_PM_LIST_TARGETS), "description": "For pm_list: packages/features/libraries/users/instrumentation."},
                "filter": {"type": "string", "enum": sorted(ALLOWED_PM_PACKAGE_FILTERS), "description": "For pm_list(packages): third_party/system/enabled/disabled."},
                "query": {"type": "string", "description": "For pm_list(packages): optional substring filter."},
                "host": {"type": "string", "description": "For ping: validated IPv4 or hostname."},
                "count": {"type": "integer", "minimum": 1, "maximum": 5, "description": "For ping: packet count 1..5 (default 3)."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 5, "description": "For ping: per-ping timeout seconds 1..5 (default 2)."},
                "timeout_ms": {"type": "integer", "minimum": MIN_SHELL_TIMEOUT_MS, "maximum": MAX_SHELL_TIMEOUT_MS, "description": "Execution timeout ms (1000..10000, default 5000)."},
                "max_output_bytes": {"type": "integer", "minimum": MIN_SHELL_OUTPUT_BYTES, "maximum": MAX_SHELL_OUTPUT_BYTES, "description": "Output byte cap (256..65536, default 32768)."},
            },
            required=["template"],
        ),
        handler=_handle_shell_readonly,
    ),
    # --- Batch 4 High-Risk Capabilities (12; each requires independent local manual switch ON + per-call on-device confirmation) ---
    ToolSpec(
        name="shell_exec",
        wire_action="shell.exec",
        category="high_risk",
        description=(
            "Execute a bounded non-interactive shell command via Shizuku. Requires local manual switch 'shell_exec' ON "
            "(default OFF) AND per-call on-device confirmation. Blocks background/daemon commands (&, nohup, setsid, screen, tmux) "
            "and interactive tools (sh, bash, su, vi, top, tail -f, bare logcat), caps length/timeout/output, redacts output, "
            "and logs command SHA-256 hash & length only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "command": {"type": "string", "minLength": 1, "maxLength": MAX_SHELL_EXEC_COMMAND_LENGTH, "description": "Non-interactive bounded shell command."},
                "timeout_ms": {"type": "integer", "minimum": MIN_SHELL_EXEC_TIMEOUT_MS, "maximum": MAX_SHELL_EXEC_TIMEOUT_MS, "description": "Timeout in ms (1000..30000, default 10000)."},
                "max_output_bytes": {"type": "integer", "minimum": MIN_SHELL_OUTPUT_BYTES, "maximum": MAX_SHELL_OUTPUT_BYTES, "description": "Max output bytes (256..65536, default 16384)."},
            },
            required=["command"],
        ),
        handler=_handle_shell_exec,
    ),
    ToolSpec(
        name="data_sms_list",
        wire_action="data.sms_list",
        category="high_risk",
        description=(
            "Read paginated SMS messages via ContentProvider (requires READ_SMS already granted, local switch 'personal_data' ON, "
            "and per-call on-device confirmation). Never stealth-grants permissions; OTP bodies are suppressed, numbers masked, "
            "and audit logs record counts only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "box": {"type": "string", "enum": sorted(ALLOWED_SMS_BOXES), "description": "Mailbox filter: all (default), inbox, or sent."},
                "since_ms": {"type": "integer", "minimum": 0, "description": "Optional lower timestamp bound in epoch ms."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PERSONAL_DATA_LIMIT, "description": f"Page size (1..{MAX_PERSONAL_DATA_LIMIT}, default 20)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_PERSONAL_DATA_OFFSET, "description": "Pagination offset (default 0)."},
            }
        ),
        handler=_handle_data_sms_list,
    ),
    ToolSpec(
        name="data_contacts",
        wire_action="data.contacts",
        category="high_risk",
        description=(
            "Read paginated contacts via ContentProvider (requires READ_CONTACTS already granted, local switch 'personal_data' ON, "
            "and per-call on-device confirmation). Phone numbers and emails are masked; audit logs record counts only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "query": {"type": "string", "maxLength": MAX_CONTACT_QUERY_LENGTH, "description": "Optional display name filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PERSONAL_DATA_LIMIT, "description": f"Page size (1..{MAX_PERSONAL_DATA_LIMIT}, default 20)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_PERSONAL_DATA_OFFSET, "description": "Pagination offset (default 0)."},
            }
        ),
        handler=_handle_data_contacts,
    ),
    ToolSpec(
        name="data_calendar",
        wire_action="data.calendar",
        category="high_risk",
        description=(
            "Read paginated calendar events via ContentProvider (requires READ_CALENDAR already granted, local switch 'personal_data' ON, "
            "and per-call on-device confirmation). Text fields are redacted/truncated; audit logs record counts only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "start_ms": {"type": "integer", "minimum": 0, "description": "Optional window start epoch ms."},
                "end_ms": {"type": "integer", "minimum": 0, "description": "Optional window end epoch ms (span <= 365 days)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PERSONAL_DATA_LIMIT, "description": f"Page size (1..{MAX_PERSONAL_DATA_LIMIT}, default 20)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_PERSONAL_DATA_OFFSET, "description": "Pagination offset (default 0)."},
            }
        ),
        handler=_handle_data_calendar,
    ),
    ToolSpec(
        name="telephony_call",
        wire_action="telephony.call",
        category="high_risk",
        description=(
            "Place an outbound phone call (requires CALL_PHONE already granted, local switch 'telephony' ON, and per-call on-device confirmation). "
            "Emergency numbers (110/119/120/122/911/112/999/000 etc.) are permanently hard-blocked (ERR_EMERGENCY_CALL_BLOCKED); "
            "audit logs record masked numbers only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"phone_number": {"type": "string", "description": "Target phone number (3..20 digits, optional + prefix; emergency numbers & USSD blocked)."}},
            required=["phone_number"],
        ),
        handler=_handle_telephony_call,
    ),
    ToolSpec(
        name="telephony_sms_send",
        wire_action="telephony.sms_send",
        category="high_risk",
        description=(
            "Send an SMS (requires SEND_SMS already granted, local switch 'telephony' ON, and per-call on-device confirmation). "
            "Emergency numbers are hard-blocked; audit logs record masked number and message length/hash only (never body text). "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "phone_number": {"type": "string", "description": "Recipient phone number (emergency numbers & USSD blocked)."},
                "message": {"type": "string", "minLength": 1, "maxLength": MAX_SMS_SEND_LENGTH, "description": f"SMS body text (1..{MAX_SMS_SEND_LENGTH} chars)."},
            },
            required=["phone_number", "message"],
        ),
        handler=_handle_telephony_sms_send,
    ),
    ToolSpec(
        name="device_camera_capture",
        wire_action="device.camera_capture",
        category="high_risk",
        description=(
            "Capture a single camera JPEG photo within E2EE envelope budget (same budget as ui_capture; never written to disk). "
            "Requires CAMERA granted, local switch 'sensor_capture' ON, screen awake & unlocked (ERR_SCREEN_LOCKED_OR_OFF otherwise), "
            "and per-call on-device confirmation. System camera indicator is never bypassed. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "facing": {"type": "string", "enum": sorted(ALLOWED_CAMERA_FACINGS), "description": "Camera lens: back (default) or front."},
                "max_width": {"type": "integer", "minimum": 1, "maximum": MAX_DISPLAY_DIMENSION, "description": "Max JPEG width (default 1080)."},
                "quality": {"type": "integer", "minimum": 1, "maximum": 100, "description": "JPEG quality 1..100 (default 75)."},
            }
        ),
        handler=_handle_device_camera_capture,
    ),
    ToolSpec(
        name="device_mic_record",
        wire_action="device.mic_record",
        category="high_risk",
        description=(
            f"Record bounded microphone audio ({MIN_MIC_RECORD_SEC}..{MAX_MIC_RECORD_SEC}s hard cap) into WishGhost's whitelisted "
            "external directory for chunked retrieval via file_read. Requires RECORD_AUDIO granted, local switch 'sensor_capture' ON, "
            "and per-call on-device confirmation. System microphone indicator is never bypassed. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "duration_sec": {"type": "integer", "minimum": MIN_MIC_RECORD_SEC, "maximum": MAX_MIC_RECORD_SEC, "description": f"Recording duration in seconds ({MIN_MIC_RECORD_SEC}..{MAX_MIC_RECORD_SEC})."},
                "format": {"type": "string", "enum": sorted(ALLOWED_MIC_FORMATS), "description": "Audio format: m4a (default) or 3gp."},
            },
            required=["duration_sec"],
        ),
        handler=_handle_device_mic_record,
    ),
    ToolSpec(
        name="clipboard_get",
        wire_action="clipboard.get",
        category="high_risk",
        description=(
            "Read primary clipboard text when WishGhost is in the foreground (explicitly returns ERR_CLIPBOARD_BACKGROUND_RESTRICTED "
            "in background without bypassing Android 10+ restrictions). Requires local switch 'clipboard' ON and per-call on-device confirmation; "
            "OTP/secrets are redacted and never logged in audit. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_clipboard_get,
    ),
    ToolSpec(
        name="clipboard_set",
        wire_action="clipboard.set",
        category="high_risk",
        description=(
            f"Write bounded text (<= {MAX_CLIPBOARD_SET_LENGTH} chars) to system clipboard. Requires local switch 'clipboard' ON "
            "and per-call on-device confirmation; audit logs record length & hash only. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "text": {"type": "string", "maxLength": MAX_CLIPBOARD_SET_LENGTH, "description": f"Text to place in clipboard (<= {MAX_CLIPBOARD_SET_LENGTH} chars)."},
                "label": {"type": "string", "minLength": 1, "maxLength": MAX_CLIPBOARD_LABEL_LENGTH, "description": "Optional clip label."},
                "sensitive": {"type": "boolean", "description": "Optional Android 13+ EXTRA_IS_SENSITIVE flag."},
            },
            required=["text"],
        ),
        handler=_handle_clipboard_set,
    ),
    ToolSpec(
        name="device_lock",
        wire_action="device.lock",
        category="high_risk",
        description=(
            "Lock device screen via Dhizuku / Accessibility / Shizuku. Requires local switch 'device_admin' ON (default OFF) "
            "and per-call on-device confirmation. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema({}),
        handler=_handle_device_lock,
    ),
    ToolSpec(
        name="device_wipe",
        wire_action="device.wipe",
        category="high_risk",
        description=(
            "Request factory data wipe via Dhizuku DevicePolicyManager. Double default-OFF: requires (1) local switch 'device_admin' ON, "
            "(2) time-limited manual pre-arming in phone MainActivity UI (ERR_WIPE_NOT_ARMED otherwise — remote party can NEVER trigger wipe unilaterally), "
            "AND (3) on-device secondary passphrase confirmation prompt. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "reason": {"type": "string", "minLength": 1, "maxLength": MAX_WIPE_REASON_LENGTH, "description": "Optional wipe reason shown on local confirm prompt."},
                "wipe_external_storage": {"type": "boolean", "description": "Optional flag to also wipe external storage (default false)."},
            }
        ),
        handler=_handle_device_wipe,
    ),
)


class ToolRegistry:
    """Registry mapping MCP tool names to validated BrainClient calls."""

    def __init__(self, tools: tuple[ToolSpec, ...] = TOOL_DEFINITIONS) -> None:
        self._specs: dict[str, ToolSpec] = {}
        for spec in tools:
            if spec.name in self._specs:
                raise ValueError(f"Duplicate tool name: {spec.name}")
            self._specs[spec.name] = spec

    @property
    def names(self) -> list[str]:
        return list(self._specs.keys())

    def list_tools(self) -> list[dict[str, Any]]:
        return [spec.to_mcp_tool() for spec in self._specs.values()]

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def call(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        client: BrainClient,
    ) -> dict[str, Any]:
        spec = self._specs.get(name)
        if spec is None:
            raise _err(f"Unknown tool: {name}")
        if arguments is None:
            parsed_args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            parsed_args = arguments
        else:
            raise _err("Tool arguments must be a JSON object")
        return spec.handler(client, parsed_args)
