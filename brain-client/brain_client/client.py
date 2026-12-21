"""Brain HTTP/TLS client over urllib for the blind relay (protocol.md Section 7)."""

from __future__ import annotations

import json
import logging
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
