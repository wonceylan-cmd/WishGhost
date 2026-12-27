"""Bridge module that imports sibling brain-client without duplicating protocol/crypto code."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping


def ensure_brain_client_importable() -> None:
    """Ensure ``brain_client`` is importable from installed packages or sibling ../brain-client."""
    try:
        import brain_client  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    # mcp-server/phone_executor_mcp/bridge.py -> phone-executor/brain-client
    repo_root = Path(__file__).resolve().parents[2]
    sibling_brain_client = repo_root / "brain-client"
    if (sibling_brain_client / "brain_client").is_dir():
        path_str = str(sibling_brain_client)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)


ensure_brain_client_importable()

from brain_client.client import (  # noqa: E402
    ALLOWED_APP_CHANNELS,
    ALLOWED_APPOPS_MODES,
    ALLOWED_CAMERA_FACINGS,
    ALLOWED_DEVICE_WAKE_METHODS,
    ALLOWED_DND_MODES,
    ALLOWED_DUMPSYS_SERVICES,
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
    MAX_TTS_RATE_OR_PITCH,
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
from brain_client.config import ClientConfig  # noqa: E402
from brain_client.crypto import ALLOWED_EVENT_MSG_TYPES, MAX_TTL_SECONDS  # noqa: E402
from brain_client.errors import (  # noqa: E402
    BrainClientError,
    ConfigError,
    ERR_INVALID_PARAMS,
    ProtocolError,
)


def resolve_config_path(
    config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str | Path | None:
    """Resolve config file path from explicit arg, PHONE_EXECUTOR_CONFIG, or BRAIN_CLIENT_CONFIG."""
    if config_path:
        return config_path
    environ = os.environ if env is None else env
    return environ.get("PHONE_EXECUTOR_CONFIG") or environ.get("BRAIN_CLIENT_CONFIG") or None


def load_brain_client(
    config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    warn_key_permissions: bool = True,
) -> BrainClient:
    """Load ClientConfig from env/path and construct a BrainClient reusing brain-client directly."""
    resolved = resolve_config_path(config_path, env=env)
    cfg = ClientConfig.load(resolved, env=env)
    return BrainClient(cfg, warn_key_permissions=warn_key_permissions)


def redact_secrets(text: str, *, client: BrainClient | None = None) -> str:
    """Ensure relay bearer tokens are never leaked in error text."""
    out = text
    if client is not None and getattr(client, "config", None) is not None:
        token = getattr(client.config, "brain_token", "")
        if token and token in out:
            out = out.replace(token, "***REDACTED***")
    env_token = os.environ.get("BRAIN_TOKEN", "")
    if env_token and env_token in out:
        out = out.replace(env_token, "***REDACTED***")
    return out


__all__ = [
    "ALLOWED_APP_CHANNELS",
    "ALLOWED_APPOPS_MODES",
    "ALLOWED_CAMERA_FACINGS",
    "ALLOWED_DEVICE_WAKE_METHODS",
    "ALLOWED_DND_MODES",
    "ALLOWED_DUMPSYS_SERVICES",
    "ALLOWED_EVENT_MSG_TYPES",
    "ALLOWED_GLOBAL_ACTIONS",
    "ALLOWED_LOCATION_PROVIDERS",
    "ALLOWED_MEDIA_COMMANDS",
    "ALLOWED_MIC_FORMATS",
    "ALLOWED_NOTIFICATION_ACTIONS",
    "ALLOWED_PERMISSION_STATES",
    "ALLOWED_PM_LIST_TARGETS",
    "ALLOWED_PM_PACKAGE_FILTERS",
    "ALLOWED_PROCESS_SORT_BY",
    "ALLOWED_PROGRAM_TRIGGER_OPS",
    "ALLOWED_PROGRAM_TRIGGER_TYPES",
    "ALLOWED_READONLY_SHELL_TEMPLATES",
    "ALLOWED_SCHEDULE_MODES",
    "ALLOWED_SETTING_KEYS",
    "ALLOWED_SETTINGS_NAMESPACES",
    "ALLOWED_SMS_BOXES",
    "ALLOWED_TRIGGER_MATCH_MODES",
    "ALLOWED_VOLUME_STREAMS",
    "BrainClient",
    "BrainClientError",
    "ClientConfig",
    "ConfigError",
    "ERR_INVALID_PARAMS",
    "MAX_CLIPBOARD_LABEL_LENGTH",
    "MAX_CLIPBOARD_SET_LENGTH",
    "MAX_CONTACT_QUERY_LENGTH",
    "MAX_FILE_CHUNK_BYTES",
    "MAX_FILE_LIST_ENTRIES",
    "MAX_FILE_WRITE_BYTES",
    "MAX_MIC_RECORD_SEC",
    "MAX_NOTIFICATION_LIST_LIMIT",
    "MAX_NOTIFICATION_REPLY_LENGTH",
    "MAX_PERSONAL_DATA_LIMIT",
    "MAX_PERSONAL_DATA_OFFSET",
    "MAX_PROCESS_LIST_LIMIT",
    "MAX_SHELL_EXEC_COMMAND_LENGTH",
    "MAX_SHELL_EXEC_TIMEOUT_MS",
    "MAX_SHELL_OUTPUT_BYTES",
    "MAX_SHELL_TIMEOUT_MS",
    "MAX_SMS_SEND_LENGTH",
    "MAX_TTL_SECONDS",
    "MAX_TTS_RATE_OR_PITCH",
    "MAX_TTS_TEXT_LENGTH",
    "MAX_VIBRATE_DURATION_MS",
    "MAX_WAIT_MS",
    "MAX_WIFI_SCAN_LIMIT",
    "MAX_WIPE_REASON_LENGTH",
    "MIN_MIC_RECORD_SEC",
    "MIN_SHELL_EXEC_TIMEOUT_MS",
    "MIN_SHELL_OUTPUT_BYTES",
    "MIN_SHELL_TIMEOUT_MS",
    "MIN_TTS_RATE_OR_PITCH",
    "ProtocolError",
    "build_app_clear_cache_params",
    "build_app_force_stop_params",
    "build_app_install_params",
    "build_app_launch_params",
    "build_app_permission_set_params",
    "build_app_uninstall_params",
    "build_appops_set_params",
    "build_apps_usage_params",
    "build_clipboard_set_params",
    "build_data_calendar_params",
    "build_data_contacts_params",
    "build_data_sms_list_params",
    "build_device_camera_capture_params",
    "build_device_location_params",
    "build_device_mic_record_params",
    "build_device_processes_params",
    "build_device_torch_params",
    "build_device_tts_params",
    "build_device_vibrate_params",
    "build_device_wake_params",
    "build_device_wifi_params",
    "build_device_wipe_params",
    "build_file_delete_params",
    "build_file_list_params",
    "build_file_read_params",
    "build_file_write_params",
    "build_handoff_resume_params",
    "build_media_control_params",
    "build_notifications_act_params",
    "build_notifications_list_params",
    "build_program_delete_params",
    "build_program_run_params",
    "build_program_save_params",
    "build_program_trigger_params",
    "build_settings_get_params",
    "build_settings_set_params",
    "build_shell_exec_params",
    "build_shell_readonly_params",
    "build_tap_by_ref_params",
    "build_tap_text_ocr_params",
    "build_tap_with_source_params",
    "build_telephony_call_params",
    "build_telephony_sms_send_params",
    "build_ui_capture_params",
    "build_ui_global_action_params",
    "build_ui_tree_params",
    "ensure_brain_client_importable",
    "load_brain_client",
    "redact_secrets",
    "resolve_config_path",
]
