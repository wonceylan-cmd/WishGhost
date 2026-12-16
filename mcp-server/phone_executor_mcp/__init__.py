"""MCP stdio adapter layer for phone-executor (reuses brain-client E2EE protocol)."""

from .bridge import load_brain_client
from .server import McpStdioServer
from .tools import TOOL_DEFINITIONS, ToolRegistry, ToolSpec

__all__ = [
    "McpStdioServer",
    "TOOL_DEFINITIONS",
    "ToolRegistry",
    "ToolSpec",
    "load_brain_client",
]
