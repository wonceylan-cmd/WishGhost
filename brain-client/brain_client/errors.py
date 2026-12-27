"""Error types and protocol.md Section 8 standard error codes."""

from __future__ import annotations

# Protocol.md Section 8 standard error codes
ERR_BAD_SIGNATURE = "ERR_BAD_SIGNATURE"
ERR_DECRYPT_FAILED = "ERR_DECRYPT_FAILED"
ERR_ENVELOPE_EXPIRED = "ERR_ENVELOPE_EXPIRED"
ERR_INVALID_TIMESTAMP = "ERR_INVALID_TIMESTAMP"
ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
ERR_NOT_IMPLEMENTED_PHASE1 = "ERR_NOT_IMPLEMENTED_PHASE1"
ERR_BLACKLISTED_PACKAGE = "ERR_BLACKLISTED_PACKAGE"
ERR_SENSITIVE_ACTIVITY_FUSED = "ERR_SENSITIVE_ACTIVITY_FUSED"
ERR_ACCESSIBILITY_INACTIVE = "ERR_ACCESSIBILITY_INACTIVE"
ERR_SHIZUKU_INACTIVE = "ERR_SHIZUKU_INACTIVE"
ERR_EXECUTOR_PAUSED = "ERR_EXECUTOR_PAUSED"
ERR_INVALID_PARAMS = "ERR_INVALID_PARAMS"
ERR_SCREEN_CHANGED = "ERR_SCREEN_CHANGED"
ERR_REF_EXPIRED = "ERR_REF_EXPIRED"
ERR_PROGRAM_NOT_FOUND = "ERR_PROGRAM_NOT_FOUND"
ERR_EXPECT_FAILED = "ERR_EXPECT_FAILED"
ERR_MISSING_PARAM = "ERR_MISSING_PARAM"
ERR_WAIT_TIMEOUT = "ERR_WAIT_TIMEOUT"
ERR_PROGRAM_LIMIT_EXCEEDED = "ERR_PROGRAM_LIMIT_EXCEEDED"
ERR_TRIGGER_NOT_FOUND = "ERR_TRIGGER_NOT_FOUND"
ERR_TRIGGER_LIMIT_EXCEEDED = "ERR_TRIGGER_LIMIT_EXCEEDED"
ERR_HANDOFF_TIMEOUT = "ERR_HANDOFF_TIMEOUT"
ERR_OCR_AMBIGUOUS_MATCH = "ERR_OCR_AMBIGUOUS_MATCH"
ERR_OCR_UNAVAILABLE = "ERR_OCR_UNAVAILABLE"
ERR_SECURE_WINDOW_SUSPECTED = "ERR_SECURE_WINDOW_SUSPECTED"
ERR_UNSUPPORTED_ON_DEVICE = "ERR_UNSUPPORTED_ON_DEVICE"
ERR_NO_ACTIVE_MEDIA_SESSION = "ERR_NO_ACTIVE_MEDIA_SESSION"
ERR_NOTIFICATION_LISTENER_INACTIVE = "ERR_NOTIFICATION_LISTENER_INACTIVE"
ERR_UNINSTALL_PROTECTED_BLOCKED = "ERR_UNINSTALL_PROTECTED_BLOCKED"
ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED = "ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED"
ERR_EMERGENCY_CALL_BLOCKED = "ERR_EMERGENCY_CALL_BLOCKED"
ERR_PATH_NOT_ALLOWED = "ERR_PATH_NOT_ALLOWED"
ERR_FILE_NOT_FOUND = "ERR_FILE_NOT_FOUND"
ERR_FILE_TOO_LARGE = "ERR_FILE_TOO_LARGE"
ERR_HASH_MISMATCH = "ERR_HASH_MISMATCH"
ERR_APP_MANAGEMENT_DISABLED = "ERR_APP_MANAGEMENT_DISABLED"
ERR_PERMISSION_DENIED = "ERR_PERMISSION_DENIED"
ERR_NOTIFICATION_NOT_FOUND = "ERR_NOTIFICATION_NOT_FOUND"
ERR_TEMPLATE_NOT_ALLOWED = "ERR_TEMPLATE_NOT_ALLOWED"
ERR_HIGH_RISK_SWITCH_DISABLED = "ERR_HIGH_RISK_SWITCH_DISABLED"
ERR_COMMAND_NOT_ALLOWED = "ERR_COMMAND_NOT_ALLOWED"
ERR_SCREEN_LOCKED_OR_OFF = "ERR_SCREEN_LOCKED_OR_OFF"
ERR_CLIPBOARD_BACKGROUND_RESTRICTED = "ERR_CLIPBOARD_BACKGROUND_RESTRICTED"
ERR_WIPE_NOT_ARMED = "ERR_WIPE_NOT_ARMED"
ERR_RELAY_TIMEOUT = "ERR_RELAY_TIMEOUT"


class BrainClientError(Exception):
    """Base error for brain-client."""

    def __init__(self, message: str, *, code: str = ERR_INVALID_PARAMS) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"


class ConfigError(BrainClientError):
    """Configuration or environment validation error."""


class KeyManagementError(BrainClientError):
    """Key generation, loading, or format validation error."""


class ProtocolError(BrainClientError):
    """Envelope structure, timestamp, signature, replay, or decryption failure."""


class ActionNotAllowedError(BrainClientError):
    """Action rejected by Phase 1 client-side whitelist policy."""

    def __init__(self, action: str, message: str | None = None) -> None:
        detail = message or (
            f"动作 '{action}' 属于操作类或非第一阶段白名单动作，客户端已直接拒绝发送；"
            "操作类动作仅在第二阶段才开放。"
        )
        super().__init__(detail, code=ERR_NOT_IMPLEMENTED_PHASE1)
        self.action = action


class RelayHTTPError(BrainClientError):
    """HTTP or transport failure when talking to the blind relay."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str = ERR_RELAY_TIMEOUT,
        response_body: dict | None = None,
    ) -> None:
        super().__init__(message, code=code)
        self.status_code = status_code
        self.response_body = response_body
