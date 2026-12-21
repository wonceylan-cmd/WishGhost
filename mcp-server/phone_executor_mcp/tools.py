"""MCP tool definitions, strict parameter validation, and action mapping onto BrainClient."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Callable

from .bridge import (
    ALLOWED_DEVICE_WAKE_METHODS,
    ALLOWED_EVENT_MSG_TYPES,
    BrainClient,
    ERR_INVALID_PARAMS,
    MAX_TTL_SECONDS,
    MAX_WAIT_MS,
    ProtocolError,
    build_device_wake_params,
    build_handoff_resume_params,
    build_program_delete_params,
    build_program_run_params,
    build_program_save_params,
    build_tap_by_ref_params,
    build_tap_text_ocr_params,
    build_tap_with_source_params,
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
    _check_allowed_keys(args, {"include_system", "wait_ms", "ttl_seconds"}, "apps_list")
    include_system = _parse_optional_bool(args, "include_system")
    wait_ms, ttl_seconds = _extract_transport(args)
    params: dict[str, Any] = {}
    if include_system is not None:
        params["include_system"] = include_system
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
        name="app_launch",
        wire_action="app.launch",
        category="operation",
        description=(
            "Launch an installed Android app by package_name on the main display. "
            "Blacklisted financial/auth/settings apps and sensitive activities are rejected on-device. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"package_name": {"type": "string", "description": "Android package name (e.g. com.example.app)."}},
            required=["package_name"],
        ),
        handler=_handle_app_package_action("app.launch", "app_launch"),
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
    # --- Guarded Programs (4) ---
    ToolSpec(
        name="program_save",
        wire_action="program.save",
        category="program",
        description=(
            "Save a Guarded Program definition on the phone executor for repeatable multi-step automation. "
            "Every step inside a program is still subject to phone-side safety guards. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {
                "program": {
                    "type": "object",
                    "description": "Guarded Program JSON object (name, steps, optional params/guards).",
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
            "List saved Guarded Programs on the phone executor (metadata only; no sensitive parameter values). "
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
            "Delete a saved Guarded Program by name on the phone executor. "
            + SECURITY_RESTRICTIONS_NOTE
        ),
        input_schema=_schema(
            {"name": {"type": "string", "description": "Saved program name to delete."}},
            required=["name"],
        ),
        handler=_handle_program_delete,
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
