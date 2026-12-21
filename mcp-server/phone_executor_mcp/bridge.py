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
    ALLOWED_DEVICE_WAKE_METHODS,
    BrainClient,
    MAX_WAIT_MS,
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
    "ALLOWED_DEVICE_WAKE_METHODS",
    "ALLOWED_EVENT_MSG_TYPES",
    "BrainClient",
    "BrainClientError",
    "ClientConfig",
    "ConfigError",
    "ERR_INVALID_PARAMS",
    "MAX_TTL_SECONDS",
    "MAX_WAIT_MS",
    "ProtocolError",
    "build_device_wake_params",
    "build_handoff_resume_params",
    "build_program_delete_params",
    "build_program_run_params",
    "build_program_save_params",
    "build_tap_by_ref_params",
    "build_tap_text_ocr_params",
    "build_tap_with_source_params",
    "build_ui_tree_params",
    "ensure_brain_client_importable",
    "load_brain_client",
    "redact_secrets",
    "resolve_config_path",
]
