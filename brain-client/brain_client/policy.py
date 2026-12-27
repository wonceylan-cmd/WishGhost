"""Phase 1 client-side action whitelist and local requires_approval policy."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ActionNotAllowedError, ERR_INVALID_PARAMS, ProtocolError

# Standard Phase 1 read-only actions (requires_approval = False)
PHASE1_READONLY_ACTIONS: frozenset[str] = frozenset(
    {
        "ui.tree",
        "ui.capture",
        "apps.list",
        "device.status",
        "app.foreground",
        "battery.stats",
        "privacy.audit_report",
        "notifications.list",
        "settings.get",
        "device.storage",
        "apps.usage",
        "device.processes",
        "device.wifi",
        "device.location",
        "shell.readonly",
    }
)

# Phase 1 reserved Shizuku/AppOps query action (expected to return ERR_SHIZUKU_INACTIVE)
PHASE1_RESERVED_SHIZUKU_ACTIONS: frozenset[str] = frozenset(
    {
        "appops.query",
    }
)

PHASE1_ALLOWED_ACTIONS: frozenset[str] = (
    PHASE1_READONLY_ACTIONS | PHASE1_RESERVED_SHIZUKU_ACTIONS
)

# Guarded Programs actions (v0.4.6+; triggers added in Batch 3b)
PROGRAM_ACTIONS: frozenset[str] = frozenset(
    {
        "program.save",
        "program.list",
        "program.run",
        "program.delete",
        "program.trigger",
    }
)

# Password / OTP Handoff actions (v0.4.7+)
HANDOFF_ACTIONS: frozenset[str] = frozenset(
    {
        "handoff.resume",
    }
)

# Phase 2 controlled UI/app operation actions (opt-in; phone-side safety guards still enforce)
PHASE2_OPERATION_ACTIONS: frozenset[str] = frozenset(
    {
        "ui.tap",
        "ui.tap_text_ocr",
        "ui.long_press",
        "ui.swipe",
        "ui.input",
        "ui.back",
        "ui.home",
        "ui.global_action",
        "app.launch",
        "device.wake",
        "media.control",
        "device.torch",
        "device.vibrate",
        "device.tts",
        "app.freeze",
        "app.unfreeze",
        "app.hide",
        "app.unhide",
        "app.force_stop",
        "app.install",
        "app.uninstall",
        "app.clear_cache",
        "file.list",
        "file.read",
        "file.write",
        "file.delete",
        "notifications.act",
        "settings.set",
        "appops.set",
        "app.permission_set",
    }
)

# Phase 3 virtual display actions (opt-in; phone-side Shizuku & safety guards still enforce)
VIRTUAL_DISPLAY_ACTIONS: frozenset[str] = frozenset(
    {
        "display.create",
        "display.destroy",
        "display.launch",
        "display.tasks",
        "display.switch",
        "display.tap",
        "display.tap_text_ocr",
        "display.long_press",
        "display.swipe",
        "display.input",
        "display.key",
        "display.capture",
        "display.tree",
    }
)

# Batch 4 high-risk actions (independent local manual switch + per-call confirmation; opt-in)
HIGH_RISK_ACTIONS: frozenset[str] = frozenset(
    {
        "shell.exec",
        "data.sms_list",
        "data.contacts",
        "data.calendar",
        "telephony.call",
        "telephony.sms_send",
        "device.camera_capture",
        "device.mic_record",
        "clipboard.get",
        "clipboard.set",
        "device.lock",
        "device.wipe",
    }
)

# Known mutating/operation actions explicitly blocked in Phase 1
KNOWN_PHASE2_OPERATION_ACTIONS: frozenset[str] = frozenset(
    {
        "ui.tap",
        "ui.tap_text_ocr",
        "ui.input",
        "ui.swipe",
        "ui.long_press",
        "ui.scroll",
        "ui.back",
        "ui.home",
        "ui.global_action",
        "message.send",
        "file.delete",
        "file.write",
        "app.install",
        "app.uninstall",
        "app.force_stop",
        "app.clear_cache",
        "app.launch",
        "device.wake",
        "media.control",
        "device.torch",
        "device.vibrate",
        "device.tts",
        "app.stop",
        "settings.modify",
        "settings.set",
        "notifications.act",
        "appops.set",
        "app.permission_set",
        "shell.exec",
    }
)

KNOWN_PHASE2_PREFIXES: tuple[str, ...] = (
    "message.",
    "file.",
    "settings.",
    "shell.",
    "input.",
    "gesture.",
)


@dataclass(frozen=True)
class ActionPolicyDecision:
    """Result of local Phase 1 policy evaluation for an action."""

    action: str
    requires_approval: bool
    expected_degraded_code: str | None = None


def evaluate_phase1_action(action: str) -> ActionPolicyDecision:
    """Validate an action against the Phase 1 client-side whitelist.

    Returns the locally determined ``requires_approval`` flag. Any operation
    action or non-whitelisted action is rejected locally before encryption or
    network transmission.
    """
    if not isinstance(action, str) or not action.strip():
        raise ProtocolError("action 必须为非空字符串", code=ERR_INVALID_PARAMS)
    cleaned = action.strip()
    if cleaned != action:
        raise ProtocolError("action 不允许包含首尾空白字符", code=ERR_INVALID_PARAMS)

    if cleaned in PHASE1_READONLY_ACTIONS:
        return ActionPolicyDecision(action=cleaned, requires_approval=False)

    if cleaned in PHASE1_RESERVED_SHIZUKU_ACTIONS:
        # Per protocol.md §5.1 & §8, Shizuku/AppOps reserved queries require
        # approval and degrade to ERR_SHIZUKU_INACTIVE in Phase 1.
        return ActionPolicyDecision(
            action=cleaned,
            requires_approval=True,
            expected_degraded_code="ERR_SHIZUKU_INACTIVE",
        )

    if cleaned in KNOWN_PHASE2_OPERATION_ACTIONS or cleaned.startswith(
        KNOWN_PHASE2_PREFIXES
    ):
        raise ActionNotAllowedError(
            cleaned,
            f"操作类动作 '{cleaned}' 在第一阶段被客户端直接拒绝发送，该类能力仅在第二阶段才开放。",
        )

    raise ActionNotAllowedError(
        cleaned,
        f"动作 '{cleaned}' 不在第一阶段只读白名单 ({', '.join(sorted(PHASE1_ALLOWED_ACTIONS))}) 中，"
        "客户端已直接拒绝发送；操作类/扩展动作仅在第二阶段才开放。",
    )


def evaluate_action(
    action: str,
    *,
    allow_program: bool = False,
    allow_handoff: bool = False,
    allow_operations: bool = False,
    allow_virtual_display: bool = False,
    allow_high_risk: bool = False,
) -> ActionPolicyDecision:
    """Evaluate action policy; optionally allows Guarded Programs, Handoff, Phase 2 operations, Virtual Display, and Batch 4 high-risk actions."""
    if allow_program and isinstance(action, str) and action in PROGRAM_ACTIONS:
        return ActionPolicyDecision(action=action, requires_approval=False)
    if allow_handoff and isinstance(action, str) and action in HANDOFF_ACTIONS:
        return ActionPolicyDecision(action=action, requires_approval=False)
    if allow_operations and isinstance(action, str) and action in PHASE2_OPERATION_ACTIONS:
        return ActionPolicyDecision(action=action, requires_approval=False)
    if allow_virtual_display and isinstance(action, str) and action in VIRTUAL_DISPLAY_ACTIONS:
        return ActionPolicyDecision(action=action, requires_approval=False)
    if allow_high_risk and isinstance(action, str) and action in HIGH_RISK_ACTIONS:
        return ActionPolicyDecision(action=action, requires_approval=True)
    return evaluate_phase1_action(action)
