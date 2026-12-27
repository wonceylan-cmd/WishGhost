"""Unit tests for phone-executor MCP stdio adapter (mock BrainClient, no real device)."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from phone_executor_mcp.bridge import (
    BrainClient,
    ClientConfig,
    ConfigError,
    ERR_INVALID_PARAMS,
    ProtocolError,
    load_brain_client,
)
from phone_executor_mcp.server import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    McpStdioServer,
    SERVER_NAME,
)
from phone_executor_mcp.tools import TOOL_DEFINITIONS, ToolRegistry

from brain_client.client import DeviceEvent, TaskResult
from brain_client.crypto import generate_brain_keyset
from brain_client.errors import ActionNotAllowedError, RelayHTTPError
from brain_client.policy import evaluate_phase1_action


class FakeBrainClient:
    """In-memory mock of BrainClient recording submit() and poll_events() calls."""

    def __init__(self, *, token: str = "super-secret-mock-token-9876543210") -> None:
        self.config = ClientConfig(
            relay_url="https://relay.example.com:8443",
            brain_token=token,
            sender_id="brain-test",
            device_id="device-test",
        )
        self.submit_calls: list[dict[str, Any]] = []
        self.poll_events_calls: list[dict[str, Any]] = []
        self.next_response: dict[str, Any] = {
            "ok": True,
            "code": "OK",
            "message": "success",
            "data": {"mock": True},
        }
        self.next_status: str = "completed"
        self.next_events: list[DeviceEvent] = []
        self.raise_on_submit: Exception | None = None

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
    ) -> TaskResult:
        self.submit_calls.append(
            {
                "action": action,
                "params": params,
                "wait_ms": wait_ms,
                "ttl_seconds": ttl_seconds,
                "allow_program": allow_program,
                "allow_handoff": allow_handoff,
                "allow_operations": allow_operations,
                "allow_virtual_display": allow_virtual_display,
                "allow_high_risk": allow_high_risk,
            }
        )
        if self.raise_on_submit is not None:
            raise self.raise_on_submit
        return TaskResult(
            status=self.next_status,
            task_id="task-mock-001",
            seq=len(self.submit_calls),
            action=action,
            requires_approval=False,
            response=self.next_response if self.next_status == "completed" else None,
            relay_status={"queued": True} if self.next_status == "pending" else None,
        )

    def poll_events(
        self,
        *,
        wait_ms: int = 0,
        event_types: list[str] | None = None,
        timeout: float | None = None,
    ) -> list[DeviceEvent]:
        self.poll_events_calls.append(
            {"wait_ms": wait_ms, "event_types": event_types, "timeout": timeout}
        )
        return list(self.next_events)


class ToolRegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = ToolRegistry()

    def test_all_requested_tools_registered_with_underscore_names(self) -> None:
        requested = {
            "device_status",
            "app_foreground",
            "apps_list",
            "ui_tree",
            "ui_capture",
            "ui_tap",
            "ui_long_press",
            "ui_swipe",
            "ui_input",
            "ui_back",
            "ui_home",
            "ui_global_action",
            "media_control",
            "device_torch",
            "device_vibrate",
            "device_tts",
            "app_launch",
            "app_freeze",
            "app_unfreeze",
            "app_hide",
            "app_unhide",
            "app_force_stop",
            "app_install",
            "app_uninstall",
            "app_clear_cache",
            "file_list",
            "file_read",
            "file_write",
            "file_delete",
            "display_create",
            "display_destroy",
            "display_tree",
            "display_tap",
            "display_screenshot",
            "program_save",
            "program_list",
            "program_run",
            "program_delete",
            "program_trigger",
            "events_poll",
            "appops_query",
        }
        registered = set(self.registry.names)
        self.assertTrue(requested.issubset(registered))
        self.assertEqual(len(self.registry.names), len(TOOL_DEFINITIONS))
        self.assertEqual(len(self.registry.names), 77)

        for name in self.registry.names:
            self.assertRegex(name, r"^[a-z0-9_]+$")

    def test_admin_maintenance_actions_not_exposed(self) -> None:
        registered = set(self.registry.names)
        self.assertNotIn("update_install", registered)
        self.assertNotIn("token_rotate", registered)
        self.assertNotIn("high_risk_toggle", registered)
        self.assertNotIn("device_wipe_arm", registered)

    def test_tool_schemas_and_security_descriptions(self) -> None:
        tools = self.registry.list_tools()
        self.assertEqual(len(tools), 77)
        for tool in tools:
            self.assertIn("name", tool)
            self.assertIn("description", tool)
            self.assertIn("inputSchema", tool)
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertIs(schema.get("additionalProperties"), False)
            desc_lower = tool["description"].lower()
            self.assertTrue(
                any(
                    kw in desc_lower
                    for kw in ("blacklist", "security", "guard", "redacted", "blocked", "sensitive")
                ),
                f"Tool {tool['name']} description must mention security restrictions",
            )

        display_launch_tool = next(t for t in tools if t["name"] == "display_launch")
        focus_prop = display_launch_tool["inputSchema"]["properties"]["focus_mode"]
        self.assertEqual(focus_prop.get("default"), "launch_behind_restore")
        self.assertEqual(
            focus_prop.get("enum"),
            ["default", "launch_behind", "restore_main_focus", "launch_behind_restore"],
        )
        self.assertIn("default 'launch_behind_restore'", focus_prop["description"])


class ActionMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = ToolRegistry()
        self.client = FakeBrainClient()

    def test_readonly_tools_mapping(self) -> None:
        self.registry.call("device_status", {}, self.client)
        self.registry.call("app_foreground", {"wait_ms": 5000, "ttl_seconds": 30}, self.client)
        self.registry.call("apps_list", {"include_system": True}, self.client)
        self.registry.call(
            "ui_tree",
            {"max_nodes": 200, "since_fingerprint": "fp-1", "diff": True, "force_ocr": True},
            self.client,
        )
        self.registry.call("appops_query", {"package_name": "com.example.app", "hours": 48}, self.client)

        self.assertEqual(len(self.client.submit_calls), 5)
        self.assertEqual(self.client.submit_calls[0]["action"], "device.status")
        self.assertEqual(self.client.submit_calls[0]["params"], {})
        self.assertFalse(self.client.submit_calls[0]["allow_operations"])

        self.assertEqual(self.client.submit_calls[1]["action"], "app.foreground")
        self.assertEqual(self.client.submit_calls[1]["wait_ms"], 5000)
        self.assertEqual(self.client.submit_calls[1]["ttl_seconds"], 30)

        self.assertEqual(self.client.submit_calls[2]["action"], "apps.list")
        self.assertEqual(self.client.submit_calls[2]["params"], {"include_system": True})

        self.assertEqual(self.client.submit_calls[3]["action"], "ui.tree")
        self.assertEqual(
            self.client.submit_calls[3]["params"],
            {"max_nodes": 200, "since_fingerprint": "fp-1", "diff": True, "force_ocr": True},
        )

        self.assertEqual(self.client.submit_calls[4]["action"], "appops.query")
        self.assertEqual(
            self.client.submit_calls[4]["params"],
            {"package_name": "com.example.app", "hours": 48},
        )

    def test_main_screen_operation_tools_mapping(self) -> None:
        self.registry.call("ui_tap", {"x": 120, "y": 340}, self.client)
        self.registry.call("ui_tap", {"ref": "n_12", "fingerprint": "fp-9"}, self.client)
        self.registry.call("ui_tap", {"text": "Search", "source": "ocr"}, self.client)
        self.registry.call("ui_tap", {"view_id": "com.demo:id/btn"}, self.client)
        self.registry.call("ui_tap_text_ocr", {"text": "Confirm"}, self.client)
        self.registry.call("ui_long_press", {"x": 50, "y": 60, "duration_ms": 800}, self.client)
        self.registry.call(
            "ui_swipe", {"x1": 100, "y1": 800, "x2": 100, "y2": 200, "duration_ms": 350}, self.client
        )
        self.registry.call("ui_input", {"text": "hello world"}, self.client)
        self.registry.call("ui_back", {}, self.client)
        self.registry.call("ui_home", {}, self.client)
        self.registry.call("app_launch", {"package_name": "com.example.demo"}, self.client)
        self.registry.call("app_freeze", {"package_name": "com.example.demo"}, self.client)
        self.registry.call("app_unfreeze", {"package_name": "com.example.demo"}, self.client)
        self.registry.call("app_hide", {"package_name": "com.example.demo"}, self.client)
        self.registry.call("app_unhide", {"package_name": "com.example.demo"}, self.client)

        expected = [
            ("ui.tap", {"x": 120.0, "y": 340.0}),
            ("ui.tap", {"ref": "n_12", "fingerprint": "fp-9"}),
            ("ui.tap", {"text": "Search", "source": "ocr"}),
            ("ui.tap", {"view_id": "com.demo:id/btn"}),
            ("ui.tap_text_ocr", {"text": "Confirm"}),
            ("ui.long_press", {"x": 50.0, "y": 60.0, "duration_ms": 800}),
            ("ui.swipe", {"x1": 100.0, "y1": 800.0, "x2": 100.0, "y2": 200.0, "duration_ms": 350}),
            ("ui.input", {"text": "hello world"}),
            ("ui.back", {}),
            ("ui.home", {}),
            ("app.launch", {"package_name": "com.example.demo"}),
            ("app.freeze", {"package_name": "com.example.demo"}),
            ("app.unfreeze", {"package_name": "com.example.demo"}),
            ("app.hide", {"package_name": "com.example.demo"}),
            ("app.unhide", {"package_name": "com.example.demo"}),
        ]
        self.assertEqual(len(self.client.submit_calls), len(expected))
        for call, (exp_action, exp_params) in zip(self.client.submit_calls, expected):
            self.assertEqual(call["action"], exp_action)
            self.assertEqual(call["params"], exp_params)
            self.assertTrue(call["allow_operations"])
            self.assertFalse(call["allow_virtual_display"])

    def test_virtual_display_tools_mapping_and_screenshot_image_block(self) -> None:
        self.registry.call(
            "display_create",
            {"name": "bg-1", "width": 1080, "height": 1920, "density_dpi": 320, "own_focus": False},
            self.client,
        )
        self.registry.call("display_destroy", {"display_id": 2}, self.client)
        self.registry.call(
            "display_launch",
            {
                "display_id": 2,
                "package_name": "com.example.demo",
                "activity_name": ".MainActivity",
                "keep_task_on_destroy": True,
                "focus_mode": "restore_main_focus",
            },
            self.client,
        )
        self.registry.call(
            "display_destroy",
            {"display_id": 2, "migrate_tasks": False},
            self.client,
        )
        self.registry.call("display_tasks", {"display_id": 2}, self.client)
        self.registry.call("display_switch", {"display_id": 2, "task_id": 42}, self.client)
        self.registry.call(
            "display_tree", {"display_id": 2, "max_nodes": 100, "diff": False}, self.client
        )
        self.registry.call("display_tap", {"display_id": 2, "ref": "e_3"}, self.client)
        self.registry.call("display_tap_text_ocr", {"display_id": 2, "text": "Next"}, self.client)
        self.registry.call(
            "display_long_press", {"display_id": 2, "x": 10, "y": 20, "duration_ms": 700}, self.client
        )
        self.registry.call(
            "display_swipe",
            {"display_id": 2, "x1": 10, "y1": 20, "x2": 30, "y2": 40, "duration_ms": 250},
            self.client,
        )
        self.registry.call("display_input", {"display_id": 2, "text": "abc"}, self.client)
        self.registry.call("display_key", {"display_id": 2, "key_code": 4}, self.client)

        self.client.next_response = {
            "ok": True,
            "code": "OK",
            "message": "success",
            "data": {
                "display_id": 2,
                "mime_type": "image/jpeg",
                "encoding": "base64",
                "byte_count": 4,
                "image_base64": "AQIDBA==",
            },
        }
        shot_result = self.registry.call(
            "display_screenshot", {"display_id": 2, "max_width": 720, "quality": 85}, self.client
        )

        expected = [
            ("display.create", {"name": "bg-1", "width": 1080, "height": 1920, "density_dpi": 320, "own_focus": False}),
            ("display.destroy", {"display_id": 2}),
            (
                "display.launch",
                {
                    "display_id": 2,
                    "package_name": "com.example.demo",
                    "activity_name": ".MainActivity",
                    "keep_task_on_destroy": True,
                    "focus_mode": "restore_main_focus",
                },
            ),
            ("display.destroy", {"display_id": 2, "migrate_tasks": False}),
            ("display.tasks", {"display_id": 2}),
            ("display.switch", {"display_id": 2, "task_id": 42}),
            ("display.tree", {"display_id": 2, "max_nodes": 100, "diff": False}),
            ("display.tap", {"display_id": 2, "ref": "e_3"}),
            ("display.tap_text_ocr", {"display_id": 2, "text": "Next"}),
            ("display.long_press", {"display_id": 2, "x": 10.0, "y": 20.0, "duration_ms": 700}),
            ("display.swipe", {"display_id": 2, "x1": 10.0, "y1": 20.0, "x2": 30.0, "y2": 40.0, "duration_ms": 250}),
            ("display.input", {"display_id": 2, "text": "abc"}),
            ("display.key", {"display_id": 2, "key_code": 4}),
            ("display.capture", {"display_id": 2, "max_width": 720, "quality": 85}),
        ]
        self.assertEqual(len(self.client.submit_calls), len(expected))
        for call, (exp_action, exp_params) in zip(self.client.submit_calls, expected):
            self.assertEqual(call["action"], exp_action)
            self.assertEqual(call["params"], exp_params)
            self.assertTrue(call["allow_virtual_display"])
            self.assertFalse(call["allow_operations"])

        self.assertFalse(shot_result["isError"])
        self.assertEqual(len(shot_result["content"]), 2)
        self.assertEqual(shot_result["content"][0]["type"], "text")
        self.assertNotIn("AQIDBA==", shot_result["content"][0]["text"])
        self.assertEqual(
            shot_result["content"][1],
            {"type": "image", "data": "AQIDBA==", "mimeType": "image/jpeg"},
        )

    def test_display_launch_focus_mode_omitted_and_explicit_modes(self) -> None:
        self.registry.call(
            "display_launch",
            {"display_id": 2, "package_name": "com.example.demo"},
            self.client,
        )
        for mode in ("default", "launch_behind", "restore_main_focus", "launch_behind_restore"):
            self.registry.call(
                "display_launch",
                {"display_id": 2, "package_name": "com.example.demo", "focus_mode": f" {mode.upper()} "},
                self.client,
            )

        self.assertEqual(
            self.client.submit_calls[0]["params"],
            {"display_id": 2, "package_name": "com.example.demo"},
        )
        for idx, mode in enumerate(
            ("default", "launch_behind", "restore_main_focus", "launch_behind_restore"),
            start=1,
        ):
            self.assertEqual(
                self.client.submit_calls[idx]["params"],
                {"display_id": 2, "package_name": "com.example.demo", "focus_mode": mode},
            )

    def test_program_events_and_handoff_tools_mapping(self) -> None:
        prog = {"name": "daily_check", "steps": [{"action": "device.status"}]}
        self.registry.call("program_save", {"program": prog}, self.client)
        self.registry.call("program_list", {}, self.client)
        self.registry.call(
            "program_run",
            {"name": "daily_check", "args": {"k": "v"}, "save_on_success": True},
            self.client,
        )
        self.registry.call("program_delete", {"name": "daily_check"}, self.client)
        self.registry.call("handoff_resume", {"handoff_id": "hf-123"}, self.client)

        self.client.next_events = [
            DeviceEvent(
                msg_type="event.ui_changed",
                task_id="evt-1",
                seq=10,
                payload={"package_name": "com.example.demo"},
                envelope_meta={"sender_id": "device-test"},
            )
        ]
        ev_res = self.registry.call(
            "events_poll",
            {"wait_ms": 2000, "event_types": ["event.ui_changed", "event.handoff"]},
            self.client,
        )

        self.assertEqual(self.client.submit_calls[0]["action"], "program.save")
        self.assertEqual(self.client.submit_calls[0]["params"], {"program": prog})
        self.assertTrue(self.client.submit_calls[0]["allow_program"])

        self.assertEqual(self.client.submit_calls[1]["action"], "program.list")
        self.assertTrue(self.client.submit_calls[1]["allow_program"])

        self.assertEqual(self.client.submit_calls[2]["action"], "program.run")
        self.assertEqual(
            self.client.submit_calls[2]["params"],
            {"name": "daily_check", "args": {"k": "v"}, "save_on_success": True},
        )
        self.assertTrue(self.client.submit_calls[2]["allow_program"])

        self.assertEqual(self.client.submit_calls[3]["action"], "program.delete")
        self.assertEqual(self.client.submit_calls[3]["params"], {"name": "daily_check"})
        self.assertTrue(self.client.submit_calls[3]["allow_program"])

        self.assertEqual(self.client.submit_calls[4]["action"], "handoff.resume")
        self.assertEqual(self.client.submit_calls[4]["params"], {"handoff_id": "hf-123"})
        self.assertTrue(self.client.submit_calls[4]["allow_handoff"])

        self.assertEqual(
            self.client.poll_events_calls,
            [{"wait_ms": 2000, "event_types": ["event.ui_changed", "event.handoff"], "timeout": None}],
        )
        parsed_ev = json.loads(ev_res["content"][0]["text"])
        self.assertEqual(parsed_ev["count"], 1)
        self.assertEqual(parsed_ev["events"][0]["msg_type"], "event.ui_changed")


class ParameterValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = ToolRegistry()
        self.client = FakeBrainClient()

    def _assert_invalid(self, tool_name: str, args: dict[str, Any]) -> None:
        with self.assertRaises(ProtocolError) as ctx:
            self.registry.call(tool_name, args, self.client)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

    def test_unexpected_and_type_invalid_params_rejected(self) -> None:
        self._assert_invalid("device_status", {"unknown_key": 1})
        self._assert_invalid("device_status", {"wait_ms": True})
        self._assert_invalid("device_status", {"wait_ms": 30001})
        self._assert_invalid("device_status", {"ttl_seconds": 301})
        self._assert_invalid("apps_list", {"include_system": "yes"})
        self._assert_invalid("appops_query", {"hours": 0})
        self._assert_invalid("appops_query", {"hours": 721})
        self._assert_invalid("appops_query", {"package_name": "bad pkg"})

    def test_tap_and_gesture_validation(self) -> None:
        self._assert_invalid("ui_tap", {})
        self._assert_invalid("ui_tap", {"x": 10})
        self._assert_invalid("ui_tap", {"x": -1, "y": 10})
        self._assert_invalid("ui_tap", {"x": float("nan"), "y": 10})
        self._assert_invalid("ui_tap", {"text": "Go", "source": "invalid"})
        self._assert_invalid("ui_tap", {"source": "ocr"})
        self._assert_invalid("ui_long_press", {"x": 10, "y": 10, "duration_ms": 0})
        self._assert_invalid("ui_swipe", {"x1": 0, "y1": 0, "x2": 10})
        self._assert_invalid("ui_swipe", {"x1": 0, "y1": -5, "x2": 10, "y2": 10})
        self._assert_invalid("ui_input", {})
        self._assert_invalid("app_launch", {"package_name": "   "})
        self._assert_invalid("app_launch", {"package_name": "com.bad name"})
        for tool in ("app_freeze", "app_unfreeze", "app_hide", "app_unhide"):
            self._assert_invalid(tool, {})
            self._assert_invalid(tool, {"package_name": "   "})
            self._assert_invalid(tool, {"package_name": "com.bad name"})

    def test_virtual_display_forbids_main_display_zero(self) -> None:
        for tool in (
            "display_destroy",
            "display_tasks",
            "display_tree",
            "display_screenshot",
        ):
            self._assert_invalid(tool, {"display_id": 0})
            self._assert_invalid(tool, {"display_id": -1})
            self._assert_invalid(tool, {"display_id": True})

        self._assert_invalid("display_switch", {"display_id": 2})
        self._assert_invalid("display_tap", {"display_id": 2})
        self._assert_invalid("display_create", {"own_focus": "false"})
        self._assert_invalid("display_launch", {"display_id": 2, "package_name": "com.example.demo", "keep_task_on_destroy": "true"})
        self._assert_invalid("display_launch", {"display_id": 2, "package_name": "com.example.demo", "focus_mode": "invalid_mode"})
        self._assert_invalid("display_destroy", {"display_id": 2, "migrate_tasks": "false"})
        self._assert_invalid("display_screenshot", {"display_id": 2, "quality": 101})
        self._assert_invalid("display_key", {"display_id": 2, "key_code": 0})

    def test_program_and_events_validation(self) -> None:
        self._assert_invalid("program_save", {"program": "not-a-dict"})
        self._assert_invalid("program_run", {})
        self._assert_invalid("program_delete", {"name": ""})
        self._assert_invalid("events_poll", {"event_types": ["event.unknown"]})
        self._assert_invalid("events_poll", {"wait_ms": -1})


class SecurityAndProtocolIntegrationTests(unittest.TestCase):
    def test_phone_side_hard_deny_surfaced_as_mcp_error_without_bypass(self) -> None:
        client = FakeBrainClient()
        client.next_response = {
            "ok": False,
            "code": "ERR_BLACKLISTED_PACKAGE",
            "message": "Target package is blacklisted on device",
            "data": {"blocked": True},
        }
        server = McpStdioServer(client=client)
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "app_launch", "arguments": {"package_name": "com.eg.android.AlipayGphone"}},
            }
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        body = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(body["response"]["code"], "ERR_BLACKLISTED_PACKAGE")

    def test_secret_token_redacted_in_error_responses(self) -> None:
        secret = "ultra-secret-relay-token-abcdef123456"
        client = FakeBrainClient(token=secret)
        client.raise_on_submit = RelayHTTPError(f"failed with token {secret}", status_code=401)
        server = McpStdioServer(client=client)
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "device_status", "arguments": {}},
            }
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        text = resp["result"]["content"][0]["text"]
        self.assertNotIn(secret, text)
        self.assertIn("***REDACTED***", text)

    def test_example_config_has_only_placeholders_and_fails_submit_validation(self) -> None:
        example_path = Path(__file__).resolve().parents[1] / "config.example.json"
        client = load_brain_client(example_path, env={}, warn_key_permissions=False)
        with self.assertRaises(ConfigError):
            client.config.validate_for_submit()

    def test_reuses_brain_client_e2ee_crypto_for_phase2_and_virtual_display(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mcp_e2ee_test_") as tmp:
            keyset = generate_brain_keyset(
                Path(tmp) / "keys",
                sender_id="brain-mcp",
                device_id="phone-test-01",
                relay_url="https://relay.example.com:8443",
            )
            cfg = ClientConfig(
                relay_url="https://relay.example.com:8443",
                brain_token="test-token-for-unit-test-only-0123456789",
                sender_id="brain-mcp",
                device_id="phone-test-01",
                brain_sign_key_path=keyset["brain_sign_key_path"],
                brain_ecdh_key_path=keyset["brain_ecdh_key_path"],
                phone_sign_pubkey=keyset["brain_sign_pubkey"],
                phone_ecdh_pubkey=keyset["brain_ecdh_pubkey"],
            )
            real_client = BrainClient(cfg, warn_key_permissions=False)

            # Phase 1 default policy still rejects ui.tap
            with self.assertRaises(ActionNotAllowedError):
                evaluate_phase1_action("ui.tap")

            # Opt-in flags allow signing & encrypting Phase 2 and Virtual Display envelopes
            env_op, dec_op = real_client.create_task_envelope(
                "ui.tap", {"x": 10, "y": 20}, allow_operations=True
            )
            self.assertEqual(env_op["msg_type"], "task.request")
            self.assertEqual(dec_op.action, "ui.tap")
            self.assertTrue(env_op["signature"])
            self.assertTrue(env_op["ciphertext"])

            env_vd, dec_vd = real_client.create_task_envelope(
                "display.capture", {"display_id": 2}, allow_virtual_display=True
            )
            self.assertEqual(dec_vd.action, "display.capture")
            self.assertEqual(env_vd["seq"], env_op["seq"] + 1)


class StdioJsonRpcProtocolTests(unittest.TestCase):
    def test_stdio_lifecycle_initialize_list_call_and_errors(self) -> None:
        client = FakeBrainClient()
        server = McpStdioServer(client=client)

        requests = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "device_status", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "nonexistent_tool", "arguments": {}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "unknown/method"}),
            "{broken-json",
        ]

        stdin = io.StringIO("\n".join(requests) + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()

        rc = server.serve_stdio(stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")

        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        # 8 input lines minus 1 notification = 7 responses
        self.assertEqual(len(lines), 7)

        # 1. initialize
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[0]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], SERVER_NAME)

        # 2. ping
        self.assertEqual(lines[1]["id"], 2)
        self.assertEqual(lines[1]["result"], {})

        # 3. tools/list
        self.assertEqual(lines[2]["id"], 3)
        self.assertEqual(len(lines[2]["result"]["tools"]), 77)

        # 4. tools/call device_status
        self.assertEqual(lines[3]["id"], 4)
        self.assertFalse(lines[3]["result"]["isError"])

        # 5. tools/call unknown tool
        self.assertEqual(lines[4]["id"], 5)
        self.assertEqual(lines[4]["error"]["code"], JSONRPC_INVALID_PARAMS)

        # 6. unknown method
        self.assertEqual(lines[5]["id"], 6)
        self.assertEqual(lines[5]["error"]["code"], JSONRPC_METHOD_NOT_FOUND)

        # 7. parse error
        self.assertIsNone(lines[6]["id"])
        self.assertEqual(lines[6]["error"]["code"], JSONRPC_PARSE_ERROR)

    def test_ui_tree_and_display_tree_debug_plaintext_switch(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        registry.call("ui_tree", {"debug_plaintext": True}, client)
        registry.call("display_tree", {"display_id": 2, "debug_plaintext": True}, client)
        registry.call("ui_tree", {"debug_plaintext": False}, client)

        self.assertEqual(client.submit_calls[0]["action"], "ui.tree")
        self.assertEqual(client.submit_calls[0]["params"], {"accept_encoding": "identity"})
        self.assertEqual(client.submit_calls[1]["action"], "display.tree")
        self.assertEqual(
            client.submit_calls[1]["params"],
            {"display_id": 2, "accept_encoding": "identity"},
        )
        self.assertEqual(client.submit_calls[2]["params"], {"accept_encoding": "gzip"})

        with self.assertRaises(ProtocolError) as ctx:
            registry.call("ui_tree", {"debug_plaintext": "yes"}, client)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

    def test_device_wake_tool_mapping_and_validation(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        registry.call("device_wake", {}, client)
        registry.call(
            "device_wake",
            {"reason": "miui_unlock_prep", "method": "keycode_wakeup", "force": True},
            client,
        )

        self.assertEqual(client.submit_calls[0]["action"], "device.wake")
        self.assertEqual(client.submit_calls[0]["params"], {})
        self.assertTrue(client.submit_calls[0]["allow_operations"])
        self.assertEqual(client.submit_calls[1]["action"], "device.wake")
        self.assertEqual(
            client.submit_calls[1]["params"],
            {"reason": "miui_unlock_prep", "method": "keycode_wakeup", "force": True},
        )
        self.assertTrue(client.submit_calls[1]["allow_operations"])

        with self.assertRaises(ProtocolError) as ctx:
            registry.call("device_wake", {"method": "keycode_power"}, client)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

    def test_batch1_mcp_tools_mapping_image_extraction_and_validation(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        # ui_capture returns text metadata + MCP image block
        client.next_response = {
            "ok": True,
            "code": "OK",
            "message": "success",
            "data": {
                "display_id": 0,
                "mime_type": "image/jpeg",
                "encoding": "base64",
                "width": 720,
                "height": 1600,
                "byte_count": 4,
                "image_base64": "/9j/AA==",
            },
        }
        cap_out = registry.call("ui_capture", {"max_width": 720, "quality": 60}, client)
        self.assertFalse(cap_out["isError"])
        self.assertEqual(len(cap_out["content"]), 2)
        self.assertEqual(cap_out["content"][1]["type"], "image")
        self.assertEqual(cap_out["content"][1]["mimeType"], "image/jpeg")
        self.assertEqual(cap_out["content"][1]["data"], "/9j/AA==")
        self.assertEqual(client.submit_calls[0]["action"], "ui.capture")
        self.assertEqual(client.submit_calls[0]["params"], {"max_width": 720, "quality": 60})
        self.assertFalse(client.submit_calls[0]["allow_operations"])

        client.next_response = {"ok": True, "code": "OK", "message": "success", "data": {}}
        registry.call("ui_global_action", {"action": "quick_settings"}, client)
        registry.call("media_control", {"command": "play_pause", "package_name": "com.example.music"}, client)
        registry.call("device_torch", {"enabled": True}, client)
        registry.call("device_vibrate", {"duration_ms": 500, "amplitude": 128}, client)
        registry.call("device_tts", {"text": "测试朗读", "language": "zh-CN", "speech_rate": 1.1, "pitch": 1.0}, client)

        self.assertEqual(client.submit_calls[1]["action"], "ui.global_action")
        self.assertEqual(client.submit_calls[1]["params"], {"action": "quick_settings"})
        self.assertTrue(client.submit_calls[1]["allow_operations"])

        self.assertEqual(client.submit_calls[2]["action"], "media.control")
        self.assertEqual(
            client.submit_calls[2]["params"],
            {"command": "play_pause", "package_name": "com.example.music"},
        )
        self.assertTrue(client.submit_calls[2]["allow_operations"])

        self.assertEqual(client.submit_calls[3]["action"], "device.torch")
        self.assertEqual(client.submit_calls[3]["params"], {"enabled": True})
        self.assertTrue(client.submit_calls[3]["allow_operations"])

        self.assertEqual(client.submit_calls[4]["action"], "device.vibrate")
        self.assertEqual(client.submit_calls[4]["params"], {"duration_ms": 500, "amplitude": 128})
        self.assertTrue(client.submit_calls[4]["allow_operations"])

        self.assertEqual(client.submit_calls[5]["action"], "device.tts")
        self.assertEqual(
            client.submit_calls[5]["params"],
            {"text": "测试朗读", "language": "zh-CN", "speech_rate": 1.1, "pitch": 1.0},
        )
        self.assertTrue(client.submit_calls[5]["allow_operations"])

        # Strict validation errors
        for tool_name, bad_args in (
            ("ui_capture", {"quality": 101}),
            ("ui_global_action", {"action": "unknown"}),
            ("media_control", {"command": "fast_forward"}),
            ("device_torch", {"enabled": "true"}),
            ("device_vibrate", {"duration_ms": 5001}),
            ("device_tts", {"text": ""}),
        ):
            with self.assertRaises(ProtocolError) as ctx:
                registry.call(tool_name, bad_args, client)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS, f"Expected ERR_INVALID_PARAMS for {tool_name}")

    def test_batch2_mcp_tools_mapping_and_strict_validation(self) -> None:
        import base64
        import hashlib

        client = FakeBrainClient()
        registry = ToolRegistry()

        sample = b"hello-wishghost-batch2"
        sample_b64 = base64.b64encode(sample).decode("ascii")
        sample_sha = hashlib.sha256(sample).hexdigest()

        registry.call("app_force_stop", {"package_name": "com.example.demo"}, client)
        registry.call(
            "app_install",
            {
                "apk_path": "/sdcard/Download/demo.apk",
                "expected_package_name": "com.example.demo",
                "expected_sha256": sample_sha,
                "channel": "auto",
            },
            client,
        )
        registry.call("app_uninstall", {"package_name": "com.example.demo", "channel": "dhizuku"}, client)
        registry.call("app_clear_cache", {"package_name": "com.example.demo"}, client)
        registry.call("file_list", {"path": "/sdcard/Download", "limit": 50}, client)
        registry.call("file_read", {"path": "/sdcard/Download/a.txt", "offset": 0, "length": 4096}, client)
        registry.call(
            "file_write",
            {
                "path": "/sdcard/Download/out.txt",
                "data_base64": sample_b64,
                "total_size": len(sample),
                "sha256": sample_sha,
                "final": True,
            },
            client,
        )
        registry.call("file_delete", {"path": "/sdcard/Download/out.txt"}, client)

        expected_actions = [
            "app.force_stop",
            "app.install",
            "app.uninstall",
            "app.clear_cache",
            "file.list",
            "file.read",
            "file.write",
            "file.delete",
        ]
        self.assertEqual([c["action"] for c in client.submit_calls], expected_actions)
        self.assertTrue(all(c["allow_operations"] for c in client.submit_calls))

        # Strict validation: remote APK bytes/URL rejected, traversal rejected, chunk cap enforced, clear_data rejected
        for tool_name, bad_args in (
            ("app_install", {"apk_path": "/sdcard/Download/a.apk", "apk_base64": "AAAA"}),
            ("app_install", {"apk_path": "/sdcard/Download/../a.apk"}),
            ("app_clear_cache", {"package_name": "com.example.demo", "clear_data": True}),
            ("file_list", {"path": "/sdcard/Download/../etc"}),
            ("file_read", {"path": "/sdcard/Download/a.bin", "length": 122881}),
            ("file_write", {"path": "/sdcard/Download/a.bin", "data_base64": sample_b64, "final": True}),
            ("file_delete", {"path": "relative.txt"}),
        ):
            with self.assertRaises(ProtocolError) as ctx:
                registry.call(tool_name, bad_args, client)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS, f"Expected ERR_INVALID_PARAMS for {tool_name}")

    def test_batch3a_mcp_tools_mapping_and_strict_validation(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        registry.call("notifications_list", {"limit": 20, "include_ongoing": False}, client)
        registry.call("notifications_act", {"key": "k1", "action": "reply", "reply_text": "收到"}, client)
        registry.call(
            "app_launch",
            {"package_name": "com.example.app", "uri": "https://example.com/a", "extras": {"ref": "home"}},
            client,
        )
        registry.call("settings_get", {"key": "brightness"}, client)
        registry.call("settings_set", {"key": "airplane_mode", "value": False}, client)
        registry.call(
            "appops_set",
            {"package_name": "com.example.app", "op": "READ_CLIPBOARD", "mode": "ignore"},
            client,
        )
        registry.call(
            "app_permission_set",
            {"package_name": "com.example.app", "permission": "android.permission.CAMERA", "state": "revoke"},
            client,
        )
        registry.call("device_storage", {}, client)
        registry.call("apps_usage", {"hours": 24, "top_n": 10}, client)
        registry.call("device_processes", {"limit": 50, "sort_by": "rss"}, client)
        registry.call("device_wifi", {"include_scan": True, "limit": 20}, client)
        registry.call("device_location", {"provider": "auto"}, client)
        registry.call("shell_readonly", {"template": "getprop", "key": "ro.product.model"}, client)

        expected_actions = [
            "notifications.list",
            "notifications.act",
            "app.launch",
            "settings.get",
            "settings.set",
            "appops.set",
            "app.permission_set",
            "device.storage",
            "apps.usage",
            "device.processes",
            "device.wifi",
            "device.location",
            "shell.readonly",
        ]
        self.assertEqual([c["action"] for c in client.submit_calls], expected_actions)

        # Strict validation errors (injection, raw command, sensitive extras, missing reply)
        for tool_name, bad_args in (
            ("notifications_act", {"key": "k1", "action": "reply"}),
            ("app_launch", {"uri": "file:///etc/passwd"}),
            ("app_launch", {"package_name": "com.example.app", "extras": {"password": "123"}}),
            ("settings_set", {"key": "unknown_key", "value": True}),
            ("appops_set", {"package_name": "com.example.app", "op": "CAMERA", "mode": "invalid"}),
            ("app_permission_set", {"package_name": "com.example.app", "permission": "CAMERA", "state": "grant"}),
            ("shell_readonly", {"template": "getprop", "command": "id"}),
            ("shell_readonly", {"template": "ping", "host": "1.1.1.1;id"}),
            ("shell_readonly", {"template": "dumpsys_service", "service": "clipboard"}),
        ):
            with self.assertRaises(ProtocolError) as ctx:
                registry.call(tool_name, bad_args, client)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS, f"Expected ERR_INVALID_PARAMS for {tool_name}")

    def test_batch3b_program_trigger_mcp_tool(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        registry.call(
            "program_trigger",
            {
                "op": "bind",
                "program_name": "morning_routine",
                "type": "schedule",
                "config": {"mode": "daily", "hour": 8, "minute": 30},
            },
            client,
        )
        registry.call("program_trigger", {"op": "list", "program_name": "morning_routine"}, client)
        registry.call("program_trigger", {"op": "enable", "trigger_id": "trg_1"}, client)
        registry.call("program_trigger", {"op": "disable", "trigger_id": "trg_1"}, client)
        registry.call("program_trigger", {"op": "delete", "trigger_id": "trg_1"}, client)

        self.assertEqual([c["action"] for c in client.submit_calls], ["program.trigger"] * 5)
        self.assertTrue(all(c["allow_program"] for c in client.submit_calls))
        self.assertEqual(client.submit_calls[0]["params"]["op"], "bind")
        self.assertEqual(client.submit_calls[0]["params"]["type"], "schedule")
        self.assertNotIn("enabled", client.submit_calls[0]["params"])

        for bad_args in (
            {"op": "bind", "program_name": "p", "type": "schedule", "config": {"mode": "hourly"}},
            {"op": "bind", "program_name": "p", "type": "notification", "config": {"package_name": "com.example.app", "keywords": []}},
            {"op": "enable"},
            {"op": "invalid_op"},
        ):
            with self.assertRaises(ProtocolError) as ctx:
                registry.call("program_trigger", bad_args, client)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

    def test_batch4_high_risk_mcp_tools_mapping_and_guardrails(self) -> None:
        client = FakeBrainClient()
        registry = ToolRegistry()

        registry.call("shell_exec", {"command": "id", "timeout_ms": 5000}, client)
        registry.call("data_sms_list", {"box": "inbox", "limit": 10}, client)
        registry.call("data_contacts", {"query": "Bob", "limit": 10}, client)
        registry.call("data_calendar", {"start_ms": 1000, "end_ms": 2000}, client)
        registry.call("telephony_call", {"phone_number": "13800138000"}, client)
        registry.call("telephony_sms_send", {"phone_number": "13800138000", "message": "hello"}, client)
        registry.call("device_camera_capture", {"facing": "back", "max_width": 720, "quality": 70}, client)
        registry.call("device_mic_record", {"duration_sec": 15, "format": "m4a"}, client)
        registry.call("clipboard_get", {}, client)
        registry.call("clipboard_set", {"text": "copied", "sensitive": True}, client)
        registry.call("device_lock", {}, client)
        registry.call("device_wipe", {"reason": "test", "wipe_external_storage": False}, client)

        self.assertEqual(
            [c["action"] for c in client.submit_calls],
            [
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
            ],
        )
        self.assertTrue(all(c["allow_high_risk"] for c in client.submit_calls))

        # Emergency number blocked at MCP layer too
        with self.assertRaises(ProtocolError) as em_ctx:
            registry.call("telephony_call", {"phone_number": "110"}, client)
        self.assertEqual(em_ctx.exception.code, "ERR_EMERGENCY_CALL_BLOCKED")

        # Parameter bounds and forbidden wipe bypass fields rejected
        for tool_name, bad_args in (
            ("shell_exec", {"command": "a" * 2049}),
            ("data_sms_list", {"limit": 51}),
            ("device_mic_record", {"duration_sec": 61}),
            ("clipboard_set", {"text": "x" * 4097}),
            ("device_wipe", {"auto_arm": True}),
            ("device_wipe", {"passphrase": "123456"}),
        ):
            with self.assertRaises(ProtocolError) as ctx:
                registry.call(tool_name, bad_args, client)
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS, f"Expected ERR_INVALID_PARAMS for {tool_name}")


if __name__ == "__main__":
    unittest.main()
