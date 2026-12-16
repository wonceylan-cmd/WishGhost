"""Standards-compliant MCP stdio JSON-RPC 2.0 server wrapping phone-executor BrainClient."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, TextIO

from .bridge import BrainClient, BrainClientError, load_brain_client, redact_secrets
from .tools import ToolRegistry

SERVER_NAME = "phone-executor-mcp"
SERVER_VERSION = "0.1.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603


class McpStdioServer:
    """Newline-delimited JSON-RPC 2.0 MCP server over stdio."""

    def __init__(
        self,
        *,
        client: BrainClient | None = None,
        client_factory: Callable[[], BrainClient] | None = None,
        config_path: str | None = None,
        registry: ToolRegistry | None = None,
    ) -> None:
        self._client = client
        self._client_factory = client_factory or (lambda: load_brain_client(config_path))
        self.registry = registry or ToolRegistry()

    def _get_client(self) -> BrainClient:
        if self._client is None:
            self._client = self._client_factory()
        return self._client

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single parsed JSON-RPC message; returns response dict or None for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error_response(None, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request")

        req_id = message.get("id")
        is_notification = "id" not in message
        method = message.get("method")
        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return self._error_response(req_id, JSONRPC_INVALID_REQUEST, "Missing or invalid method")

        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            if is_notification:
                return None
            return self._error_response(req_id, JSONRPC_INVALID_PARAMS, "params must be a JSON object")
        params_dict: dict[str, Any] = params or {}

        # Notifications do not expect responses.
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None

        if method == "initialize":
            client_version = params_dict.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return self._result_response(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            )

        if method == "ping":
            return self._result_response(req_id, {})

        if method == "tools/list":
            return self._result_response(req_id, {"tools": self.registry.list_tools()})

        if method == "tools/call":
            return self._handle_tools_call(req_id, params_dict)

        if is_notification:
            return None
        return self._error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}")

    def _handle_tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return self._error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call requires non-empty string 'name'")
        arguments = params.get("arguments")
        if arguments is not None and not isinstance(arguments, dict):
            return self._error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call 'arguments' must be an object")

        if self.registry.get(tool_name) is None:
            return self._error_response(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool: {tool_name}")

        try:
            client = self._get_client()
            result = self.registry.call(tool_name, arguments, client)
            return self._result_response(req_id, result)
        except BrainClientError as exc:
            safe_msg = redact_secrets(str(exc), client=self._client)
            return self._result_response(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "ok": False,
                                    "code": exc.code,
                                    "message": safe_msg,
                                },
                                ensure_ascii=False,
                                indent=2,
                            ),
                        }
                    ],
                    "isError": True,
                },
            )
        except Exception as exc:
            safe_msg = redact_secrets(f"Internal server error: {exc}", client=self._client)
            return self._result_response(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "ok": False,
                                    "code": "ERR_INTERNAL",
                                    "message": safe_msg,
                                },
                                ensure_ascii=False,
                                indent=2,
                            ),
                        }
                    ],
                    "isError": True,
                },
            )

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
    ) -> int:
        """Run the newline-delimited JSON-RPC loop until EOF on stdin."""
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        err_stream = sys.stderr if stderr is None else stderr

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except Exception as exc:
                err_resp = self._error_response(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}")
                self._write_response(out_stream, err_resp)
                continue

            try:
                response = self.handle_message(parsed)
            except Exception as exc:
                safe_msg = redact_secrets(str(exc), client=self._client)
                print(f"[{SERVER_NAME}] unhandled error: {safe_msg}", file=err_stream, flush=True)
                response = self._error_response(
                    parsed.get("id") if isinstance(parsed, dict) else None,
                    JSONRPC_INTERNAL_ERROR,
                    safe_msg,
                )

            if response is not None:
                self._write_response(out_stream, response)
        return 0

    @staticmethod
    def _write_response(out_stream: TextIO, response: dict[str, Any]) -> None:
        out_stream.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
        out_stream.flush()

    @staticmethod
    def _result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }
