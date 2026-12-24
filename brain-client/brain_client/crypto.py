"""Cryptographic primitives and envelope codec strictly following protocol.md §§2-4."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import stat
import time
import warnings
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import (
    ERR_BAD_SIGNATURE,
    ERR_DECRYPT_FAILED,
    ERR_ENVELOPE_EXPIRED,
    ERR_INVALID_PARAMS,
    ERR_INVALID_TIMESTAMP,
    ERR_REPLAY_DETECTED,
    KeyManagementError,
    ProtocolError,
)

PROTOCOL_VERSION = 1
MSG_TYPE_REQUEST = "task.request"
MSG_TYPE_RESPONSE = "task.response"
MSG_TYPE_EVENT_UI_CHANGED = "event.ui_changed"
MSG_TYPE_EVENT_NOTIFICATION = "event.notification"
MSG_TYPE_EVENT_HANDOFF = "event.handoff"
MSG_TYPE_EVENT_MIRROR_CHUNK = "event.mirror_chunk"
ALLOWED_EVENT_MSG_TYPES: tuple[str, ...] = (
    MSG_TYPE_EVENT_UI_CHANGED,
    MSG_TYPE_EVENT_NOTIFICATION,
    MSG_TYPE_EVENT_HANDOFF,
    MSG_TYPE_EVENT_MIRROR_CHUNK,
)

MAX_CLOCK_SKEW_SECONDS = 15
MAX_TTL_SECONDS = 300
DEFAULT_TTL_SECONDS = 60
MAX_ENVELOPE_BYTES = 262144  # 256 KiB

P256_SPKI_DER_LEN = 91
P256_SHARED_SECRET_LEN = 32
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16

AAD_DOMAIN = "muse-envelope-v1"
HKDF_INFO_PREFIX = "muse-phone-executor-v1|aes-256-gcm|"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]+$", re.ASCII)


class KeyOverwriteError(KeyManagementError, FileExistsError):
    """Raised when key generation refuses to overwrite an existing private key."""


def is_valid_safe_id(value: Any, min_len: int, max_len: int) -> bool:
    """Check protocol.md Section 3 identifier rule: ^[A-Za-z0-9._:-]{min,max}$."""
    if not isinstance(value, str):
        return False
    if not (min_len <= len(value) <= max_len):
        return False
    return _SAFE_ID_RE.match(value) is not None


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def encode_b64(data: bytes) -> str:
    """RFC 4648 standard single-line Base64 with '=' padding."""
    return base64.b64encode(data).decode("ascii")


def decode_b64_strict(value: Any, field_name: str) -> bytes:
    """Strictly decode RFC 4648 single-line padded Base64 without newlines."""
    if not isinstance(value, str) or not value:
        raise ProtocolError(f"字段 {field_name} 必须为非空 Base64 字符串", code=ERR_INVALID_PARAMS)
    if "\r" in value or "\n" in value or " " in value or "\t" in value:
        raise ProtocolError(f"字段 {field_name} 不允许包含换行或空白字符", code=ERR_INVALID_PARAMS)
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ProtocolError(f"字段 {field_name} Base64 解码失败: {exc}", code=ERR_INVALID_PARAMS) from exc
    if encode_b64(decoded) != value:
        raise ProtocolError(f"字段 {field_name} 不是规范 RFC 4648 Base64 编码", code=ERR_INVALID_PARAMS)
    return decoded


def _ensure_p256_private(key: Any, source: str) -> ec.EllipticCurvePrivateKey:
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise KeyManagementError(f"私钥 {source} 必须为 NIST P-256 (secp256r1) EC 密钥")
    return key


def _ensure_p256_public(key: Any, source: str) -> ec.EllipticCurvePublicKey:
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise KeyManagementError(f"公钥 {source} 必须为 NIST P-256 (secp256r1) EC 密钥")
    return key


def public_key_to_spki_b64(public_key: ec.EllipticCurvePublicKey) -> str:
    """Export a P-256 public key as SPKI DER (91 bytes) encoded in standard Base64."""
    _ensure_p256_public(public_key, "public_key")
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if len(der) != P256_SPKI_DER_LEN:
        raise KeyManagementError(f"P-256 SPKI DER 长度异常: 期望 {P256_SPKI_DER_LEN}, 实际 {len(der)}")
    return encode_b64(der)


def spki_b64_to_public_key(spki_b64: str, field_name: str = "public_key") -> ec.EllipticCurvePublicKey:
    """Parse a standard Base64 X.509 SPKI DER P-256 public key."""
    der = decode_b64_strict(spki_b64, field_name)
    if len(der) != P256_SPKI_DER_LEN:
        raise ProtocolError(
            f"字段 {field_name} SPKI DER 长度非法: 期望 {P256_SPKI_DER_LEN} 字节，实际 {len(der)} 字节",
            code=ERR_INVALID_PARAMS,
        )
    try:
        key = serialization.load_der_public_key(der)
    except Exception as exc:
        raise ProtocolError(f"字段 {field_name} 公钥解析失败: {exc}", code=ERR_INVALID_PARAMS) from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ProtocolError(f"字段 {field_name} 必须为 P-256 公钥", code=ERR_INVALID_PARAMS)
    return key


def load_public_key(value: str, *, source: str = "config") -> ec.EllipticCurvePublicKey:
    """Load a P-256 public key from SPKI DER Base64 string, PEM string, or file path."""
    if not isinstance(value, str) or not value.strip():
        raise KeyManagementError(f"公钥 ({source}) 不能为空")
    text = value.strip()

    if "-----BEGIN" in text:
        try:
            key = serialization.load_pem_public_key(text.encode("utf-8"))
        except Exception as exc:
            raise KeyManagementError(f"解析 PEM 公钥 ({source}) 失败: {exc}") from exc
        return _ensure_p256_public(key, source)

    # Check if it looks like an existing file path before trying inline Base64.
    candidate_path = Path(text)
    if candidate_path.is_file():
        file_text = candidate_path.read_text(encoding="utf-8").strip()
        return load_public_key(file_text, source=str(candidate_path))

    try:
        return spki_b64_to_public_key(text, field_name=source)
    except ProtocolError as exc:
        raise KeyManagementError(f"解析公钥 ({source}) 失败: {exc.message}") from exc


def check_private_key_permissions(
    path: str | Path,
    *,
    _stat_mode: int | None = None,
    _os_name: str | None = None,
) -> str | None:
    """Check private key file permissions and emit a UserWarning if too permissive.

    On POSIX systems, group/other permission bits (mode & 0o077 != 0) trigger a warning
    recommending `chmod 600`. On Windows NTFS, POSIX st_mode bits are synthetic and
    do not reflect NTFS ACLs, so POSIX bit checks are skipped unless explicitly tested.
    """
    key_path = Path(path)
    platform_name = _os_name if _os_name is not None else os.name
    if platform_name == "nt":
        return None

    mode_raw = _stat_mode if _stat_mode is not None else os.stat(key_path).st_mode
    mode = stat.S_IMODE(mode_raw)
    if mode & 0o077:
        msg = (
            f"私钥文件权限过宽: {key_path} (当前 {oct(mode)})，"
            "建议执行 chmod 600 限制仅属主可读。"
        )
        warnings.warn(msg, UserWarning, stacklevel=2)
        return msg
    return None


def load_private_key(
    path: str | Path,
    *,
    warn_permissions: bool = True,
) -> ec.EllipticCurvePrivateKey:
    """Load an unencrypted PKCS#8/SEC1 PEM P-256 private key from disk."""
    key_path = Path(path)
    if not key_path.is_file():
        raise KeyManagementError(f"私钥文件不存在: {key_path}")

    if warn_permissions:
        check_private_key_permissions(key_path)

    try:
        raw = key_path.read_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
    except Exception as exc:
        raise KeyManagementError(f"读取或解析私钥失败 ({key_path}): {exc}") from exc
    return _ensure_p256_private(key, str(key_path))


def _write_private_key_exclusive(path: Path, private_key: ec.EllipticCurvePrivateKey) -> None:
    """Write PEM private key with 0600 permissions, refusing to overwrite existing files."""
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError as exc:
        raise KeyOverwriteError(f"拒绝覆盖已存在的私钥文件: {path}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    if os.name != "nt":
        os.chmod(path, 0o600)


def generate_brain_keyset(
    out_dir: str | Path,
    *,
    sender_id: str = "brain-main",
    device_id: str = "YOUR_DEVICE_ID",
    relay_url: str = "https://relay.example.com:8443",
    single_key: bool = False,
) -> dict[str, Any]:
    """Generate Brain EC P-256 keypair(s) and a pairing JSON template with placeholder tokens.

    Refuses to overwrite any existing private key file in ``out_dir``.
    """
    if not out_dir or not str(out_dir).strip():
        raise KeyManagementError("必须显式指定密钥输出目录 (out_dir)")
    if not is_valid_safe_id(sender_id, 1, 64):
        raise KeyManagementError(f"非法 sender_id: {sender_id!r}")
    if not is_valid_safe_id(device_id, 1, 64):
        raise KeyManagementError(f"非法 device_id: {device_id!r}")

    target_dir = Path(out_dir)
    sign_key_path = target_dir / "brain_sign.pem"
    ecdh_key_path = target_dir / "brain_ecdh.pem"

    # Refuse to overwrite existing private keys BEFORE creating or writing anything.
    existing_keys = [sign_key_path]
    if not single_key:
        existing_keys.append(ecdh_key_path)
    for existing in existing_keys:
        if existing.exists():
            raise KeyOverwriteError(f"拒绝覆盖已存在的私钥文件: {existing}")

    target_dir.mkdir(parents=True, exist_ok=True)

    sign_priv = ec.generate_private_key(ec.SECP256R1())
    _write_private_key_exclusive(sign_key_path, sign_priv)
    sign_pub_b64 = public_key_to_spki_b64(sign_priv.public_key())
    sign_pub_path = target_dir / "brain_sign.pub.b64"
    sign_pub_path.write_text(sign_pub_b64 + "\n", encoding="utf-8")

    if single_key:
        ecdh_priv = sign_priv
        ecdh_key_out: str | None = None
        ecdh_pub_b64 = sign_pub_b64
        ecdh_pub_path: Path | None = None
    else:
        ecdh_priv = ec.generate_private_key(ec.SECP256R1())
        _write_private_key_exclusive(ecdh_key_path, ecdh_priv)
        ecdh_key_out = str(ecdh_key_path)
        ecdh_pub_b64 = public_key_to_spki_b64(ecdh_priv.public_key())
        ecdh_pub_path = target_dir / "brain_ecdh.pub.b64"
        ecdh_pub_path.write_text(ecdh_pub_b64 + "\n", encoding="utf-8")

    pairing_template = {
        "v": PROTOCOL_VERSION,
        "relay_url": relay_url,
        "sender_id": sender_id,
        "device_id": device_id,
        "brain_sign_pubkey": sign_pub_b64,
        "brain_ecdh_pubkey": ecdh_pub_b64,
        "brain_token": "REPLACE_WITH_BRAIN_TOKEN_MIN_24_CHARS",
        "device_token": "REPLACE_WITH_DEVICE_TOKEN_MIN_24_CHARS",
        "phone_sign_pubkey": "REPLACE_WITH_PHONE_SIGN_PUBKEY_SPKI_B64",
        "phone_ecdh_pubkey": "REPLACE_WITH_PHONE_ECDH_PUBKEY_SPKI_B64",
        "notes": (
            "配对模板仅含占位令牌；请通过安全带外通道填充真实令牌与手机端公钥，"
            "严禁提交真实令牌或私钥到版本库。"
        ),
    }
    pairing_path = target_dir / "pairing-template.json"
    pairing_path.write_text(
        json.dumps(pairing_template, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "out_dir": str(target_dir),
        "brain_sign_key_path": str(sign_key_path),
        "brain_ecdh_key_path": ecdh_key_out,
        "brain_sign_pub_path": str(sign_pub_path),
        "brain_ecdh_pub_path": str(ecdh_pub_path) if ecdh_pub_path else None,
        "pairing_template_path": str(pairing_path),
        "brain_sign_pubkey": sign_pub_b64,
        "brain_ecdh_pubkey": ecdh_pub_b64,
        "single_key": single_key,
    }


def build_aad(
    *,
    v: int,
    msg_type: str,
    task_id: str,
    seq: int,
    sender_id: str,
    recipient_id: str,
    issued_at: int,
    expires_at: int,
    ephemeral_pubkey: str,
    nonce: str,
) -> str:
    """Build canonical AAD string exactly per protocol.md Section 4.1."""
    return "\n".join(
        (
            AAD_DOMAIN,
            str(v),
            msg_type,
            task_id,
            str(seq),
            sender_id,
            recipient_id,
            str(issued_at),
            str(expires_at),
            ephemeral_pubkey,
            nonce,
        )
    )


def derive_aes_key(
    shared_secret: bytes,
    nonce_bytes: bytes,
    sender_id: str,
    recipient_id: str,
) -> bytes:
    """Derive 32-byte AES-256-GCM key via HKDF-SHA256 per protocol.md Section 4.2."""
    if len(shared_secret) != P256_SHARED_SECRET_LEN:
        raise ProtocolError(
            f"ECDH 共享秘密长度异常: {len(shared_secret)}",
            code=ERR_DECRYPT_FAILED,
        )
    if len(nonce_bytes) != GCM_NONCE_LEN:
        raise ProtocolError(f"GCM nonce 长度必须为 {GCM_NONCE_LEN} 字节", code=ERR_INVALID_PARAMS)
    info = f"{HKDF_INFO_PREFIX}{sender_id}|{recipient_id}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce_bytes,
        info=info,
    )
    return hkdf.derive(shared_secret)


class ReplayGuard:
    """In-memory replay protection tracking consumed responses and requests."""

    def __init__(self, *, max_entries: int = 4096) -> None:
        self._max_entries = max_entries
        self._seen_tasks: set[tuple[str, str]] = set()
        self._seen_seqs: set[tuple[str, str, int]] = set()

    def check(self, msg_type: str, task_id: str, sender_id: str, seq: int) -> None:
        if seq < 1:
            raise ProtocolError("seq 必须为正整数", code=ERR_REPLAY_DETECTED)
        if (msg_type, task_id) in self._seen_tasks or (msg_type, sender_id, seq) in self._seen_seqs:
            raise ProtocolError(
                f"检测到重放信封: msg_type={msg_type}, task_id={task_id}, seq={seq}",
                code=ERR_REPLAY_DETECTED,
            )

    def record(self, msg_type: str, task_id: str, sender_id: str, seq: int) -> None:
        if len(self._seen_tasks) >= self._max_entries:
            self._seen_tasks.clear()
            self._seen_seqs.clear()
        self._seen_tasks.add((msg_type, task_id))
        self._seen_seqs.add((msg_type, sender_id, seq))


def build_envelope(
    *,
    msg_type: str,
    task_id: str,
    seq: int,
    sender_id: str,
    recipient_id: str,
    inner_payload: dict[str, Any],
    sender_sign_key: ec.EllipticCurvePrivateKey,
    recipient_ecdh_pubkey: ec.EllipticCurvePublicKey,
    issued_at: int | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> dict[str, Any]:
    """Construct, encrypt (ECDH+HKDF+AES-256-GCM), and sign (ECDSA P-256) an envelope."""
    if msg_type not in (
        MSG_TYPE_REQUEST,
        MSG_TYPE_RESPONSE,
        MSG_TYPE_EVENT_UI_CHANGED,
        MSG_TYPE_EVENT_NOTIFICATION,
        MSG_TYPE_EVENT_HANDOFF,
        MSG_TYPE_EVENT_MIRROR_CHUNK,
    ):
        raise ProtocolError(f"非法 msg_type: {msg_type!r}", code=ERR_INVALID_PARAMS)
    if not is_valid_safe_id(task_id, 8, 64):
        raise ProtocolError(f"非法 task_id: {task_id!r}", code=ERR_INVALID_PARAMS)
    if not _is_strict_int(seq) or seq < 1:
        raise ProtocolError("seq 必须为正整数 (>= 1)", code=ERR_INVALID_PARAMS)
    if not is_valid_safe_id(sender_id, 1, 64):
        raise ProtocolError(f"非法 sender_id: {sender_id!r}", code=ERR_INVALID_PARAMS)
    if not is_valid_safe_id(recipient_id, 1, 64):
        raise ProtocolError(f"非法 recipient_id: {recipient_id!r}", code=ERR_INVALID_PARAMS)
    if not isinstance(inner_payload, dict):
        raise ProtocolError("内层业务载荷必须为 JSON 对象 (dict)", code=ERR_INVALID_PARAMS)
    if not _is_strict_int(ttl_seconds) or not (0 <= ttl_seconds <= MAX_TTL_SECONDS):
        raise ProtocolError(
            f"ttl_seconds 必须在 0..{MAX_TTL_SECONDS} 范围内",
            code=ERR_INVALID_TIMESTAMP,
        )

    now_ts = int(time.time()) if issued_at is None else issued_at
    if not _is_strict_int(now_ts) or now_ts <= 0:
        raise ProtocolError("issued_at 必须为正整数 Unix 秒时间戳", code=ERR_INVALID_TIMESTAMP)
    expires_at = now_ts + ttl_seconds

    _ensure_p256_private(sender_sign_key, "sender_sign_key")
    _ensure_p256_public(recipient_ecdh_pubkey, "recipient_ecdh_pubkey")

    # 1. Per-envelope ephemeral P-256 keypair (Forward Secrecy)
    eph_priv = ec.generate_private_key(ec.SECP256R1())
    ephemeral_pubkey_b64 = public_key_to_spki_b64(eph_priv.public_key())

    # 2. ECDH shared secret & HKDF-SHA256 symmetric key derivation
    shared_secret = eph_priv.exchange(ec.ECDH(), recipient_ecdh_pubkey)
    nonce_bytes = os.urandom(GCM_NONCE_LEN)
    nonce_b64 = encode_b64(nonce_bytes)
    aes_key = derive_aes_key(shared_secret, nonce_bytes, sender_id, recipient_id)

    # 3. Canonical AAD & AES-256-GCM encryption
    aad_str = build_aad(
        v=PROTOCOL_VERSION,
        msg_type=msg_type,
        task_id=task_id,
        seq=seq,
        sender_id=sender_id,
        recipient_id=recipient_id,
        issued_at=now_ts,
        expires_at=expires_at,
        ephemeral_pubkey=ephemeral_pubkey_b64,
        nonce=nonce_b64,
    )
    plaintext = json.dumps(
        inner_payload,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    ct_with_tag = AESGCM(aes_key).encrypt(nonce_bytes, plaintext, aad_str.encode("utf-8"))
    ciphertext_b64 = encode_b64(ct_with_tag)

    # 4. Encrypt-then-Sign (ECDSA-P256-SHA256 ASN.1 DER)
    signing_input = f"{aad_str}\n{ciphertext_b64}".encode("utf-8")
    signature_der = sender_sign_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    signature_b64 = encode_b64(signature_der)

    envelope = {
        "v": PROTOCOL_VERSION,
        "msg_type": msg_type,
        "task_id": task_id,
        "seq": seq,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "issued_at": now_ts,
        "expires_at": expires_at,
        "ephemeral_pubkey": ephemeral_pubkey_b64,
        "nonce": nonce_b64,
        "ciphertext": ciphertext_b64,
        "signature": signature_b64,
    }
    raw_bytes = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_bytes) > MAX_ENVELOPE_BYTES:
        raise ProtocolError(
            f"信封超过最大字节限制 ({len(raw_bytes)} > {MAX_ENVELOPE_BYTES})",
            code=ERR_INVALID_PARAMS,
        )
    return envelope


def open_envelope(
    envelope: dict[str, Any] | bytes | str,
    *,
    expected_msg_type: str | tuple[str, ...] | frozenset[str],
    expected_sender_id: str,
    expected_recipient_id: str,
    sender_sign_pubkey: ec.EllipticCurvePublicKey,
    recipient_ecdh_key: ec.EllipticCurvePrivateKey,
    expected_task_id: str | None = None,
    expected_seq: int | None = None,
    replay_guard: ReplayGuard | None = None,
    now: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strictly verify-then-decrypt an outer envelope per protocol.md Section 4.4.

    Order enforced:
      1. Size, structure & routing validation
      2. Timestamp & expiry check (MAX_CLOCK_SKEW=15s, MAX_TTL=300s)
      3. ECDSA P-256 signature verification (BEFORE any decryption)
      4. Replay & pending (task_id, seq) validation
      5. ECDH + HKDF-SHA256 + AES-256-GCM decryption with canonical AAD
      6. Record consumed envelope in ReplayGuard
    """
    if isinstance(envelope, (bytes, bytearray)):
        if len(envelope) > MAX_ENVELOPE_BYTES:
            raise ProtocolError("信封大小超过 256 KiB 限制", code=ERR_INVALID_PARAMS)
        try:
            env = json.loads(envelope.decode("utf-8"))
        except Exception as exc:
            raise ProtocolError(f"信封 JSON 解析失败: {exc}", code=ERR_INVALID_PARAMS) from exc
    elif isinstance(envelope, str):
        raw_utf8 = envelope.encode("utf-8")
        if len(raw_utf8) > MAX_ENVELOPE_BYTES:
            raise ProtocolError("信封大小超过 256 KiB 限制", code=ERR_INVALID_PARAMS)
        try:
            env = json.loads(envelope)
        except Exception as exc:
            raise ProtocolError(f"信封 JSON 解析失败: {exc}", code=ERR_INVALID_PARAMS) from exc
    elif isinstance(envelope, dict):
        env = envelope
    else:
        raise ProtocolError("信封必须为 dict、JSON 字符串或字节串", code=ERR_INVALID_PARAMS)

    if not isinstance(env, dict):
        raise ProtocolError("信封顶层必须为 JSON 对象", code=ERR_INVALID_PARAMS)

    # Step 1: Structure & routing validation
    v = env.get("v")
    if not _is_strict_int(v) or v != PROTOCOL_VERSION:
        raise ProtocolError(f"不支持的协议版本: {v!r}", code=ERR_INVALID_PARAMS)

    msg_type = env.get("msg_type")
    if isinstance(expected_msg_type, str):
        msg_type_ok = msg_type == expected_msg_type
    else:
        msg_type_ok = isinstance(msg_type, str) and msg_type in expected_msg_type
    if not msg_type_ok:
        raise ProtocolError(
            f"msg_type 不匹配: 期望 {expected_msg_type!r}, 实际 {msg_type!r}",
            code=ERR_INVALID_PARAMS,
        )

    task_id = env.get("task_id")
    if not is_valid_safe_id(task_id, 8, 64):
        raise ProtocolError("非法 task_id", code=ERR_INVALID_PARAMS)

    seq = env.get("seq")
    if not _is_strict_int(seq) or seq < 1:
        raise ProtocolError("seq 必须为正整数", code=ERR_REPLAY_DETECTED)

    sender_id = env.get("sender_id")
    recipient_id = env.get("recipient_id")
    if not is_valid_safe_id(sender_id, 1, 64) or not is_valid_safe_id(recipient_id, 1, 64):
        raise ProtocolError("sender_id 或 recipient_id 含非法字符", code=ERR_INVALID_PARAMS)
    if recipient_id != expected_recipient_id:
        raise ProtocolError(
            f"recipient_id 不匹配本机标识: 期望 {expected_recipient_id!r}, 实际 {recipient_id!r}",
            code=ERR_INVALID_PARAMS,
        )
    if sender_id != expected_sender_id:
        raise ProtocolError(
            f"sender_id 不匹配已配对对端: 期望 {expected_sender_id!r}, 实际 {sender_id!r}",
            code=ERR_INVALID_PARAMS,
        )

    issued_at = env.get("issued_at")
    expires_at = env.get("expires_at")
    if not _is_strict_int(issued_at) or not _is_strict_int(expires_at):
        raise ProtocolError("issued_at 与 expires_at 必须为整数", code=ERR_INVALID_TIMESTAMP)

    ephemeral_pubkey_b64 = env.get("ephemeral_pubkey")
    nonce_b64 = env.get("nonce")
    ciphertext_b64 = env.get("ciphertext")
    signature_b64 = env.get("signature")

    eph_pub = spki_b64_to_public_key(ephemeral_pubkey_b64, "ephemeral_pubkey")
    nonce_bytes = decode_b64_strict(nonce_b64, "nonce")
    if len(nonce_bytes) != GCM_NONCE_LEN:
        raise ProtocolError(
            f"nonce 长度非法: 期望 {GCM_NONCE_LEN} 字节，实际 {len(nonce_bytes)} 字节",
            code=ERR_INVALID_PARAMS,
        )
    ct_with_tag = decode_b64_strict(ciphertext_b64, "ciphertext")
    if len(ct_with_tag) < GCM_TAG_LEN:
        raise ProtocolError("ciphertext 长度小于 16 字节认证标签", code=ERR_DECRYPT_FAILED)
    signature_der = decode_b64_strict(signature_b64, "signature")

    # Step 2: Timestamp & expiry check
    now_ts = int(time.time()) if now is None else now
    if (
        issued_at <= 0
        or issued_at > now_ts + MAX_CLOCK_SKEW_SECONDS
        or expires_at < issued_at
        or (expires_at - issued_at) > MAX_TTL_SECONDS
    ):
        raise ProtocolError(
            f"时间戳非法: issued_at={issued_at}, expires_at={expires_at}, now={now_ts}",
            code=ERR_INVALID_TIMESTAMP,
        )
    if now_ts > expires_at + MAX_CLOCK_SKEW_SECONDS:
        raise ProtocolError(
            f"信封已过期: expires_at={expires_at}, now={now_ts}",
            code=ERR_ENVELOPE_EXPIRED,
        )

    # Step 3: ECDSA P-256 signature verification (strictly BEFORE decryption)
    _ensure_p256_public(sender_sign_pubkey, "sender_sign_pubkey")
    _ensure_p256_private(recipient_ecdh_key, "recipient_ecdh_key")

    aad_str = build_aad(
        v=v,
        msg_type=msg_type,
        task_id=task_id,
        seq=seq,
        sender_id=sender_id,
        recipient_id=recipient_id,
        issued_at=issued_at,
        expires_at=expires_at,
        ephemeral_pubkey=ephemeral_pubkey_b64,
        nonce=nonce_b64,
    )
    signing_input = f"{aad_str}\n{ciphertext_b64}".encode("utf-8")
    try:
        sender_sign_pubkey.verify(signature_der, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ProtocolError("ECDSA P-256 签名校验失败", code=ERR_BAD_SIGNATURE) from exc
    except Exception as exc:
        raise ProtocolError(f"ECDSA 验签异常: {exc}", code=ERR_BAD_SIGNATURE) from exc

    # Step 4: Replay & pending request matching
    if expected_task_id is not None and task_id != expected_task_id:
        raise ProtocolError(
            f"响应 task_id 不匹配挂起请求: 期望 {expected_task_id!r}, 实际 {task_id!r}",
            code=ERR_REPLAY_DETECTED,
        )
    if expected_seq is not None and seq != expected_seq:
        raise ProtocolError(
            f"响应 seq 不匹配挂起请求: 期望 {expected_seq}, 实际 {seq}",
            code=ERR_REPLAY_DETECTED,
        )
    if replay_guard is not None:
        replay_guard.check(msg_type, task_id, sender_id, seq)

    # Step 5: ECDH + HKDF-SHA256 + AES-256-GCM decryption
    try:
        shared_secret = recipient_ecdh_key.exchange(ec.ECDH(), eph_pub)
        aes_key = derive_aes_key(shared_secret, nonce_bytes, sender_id, recipient_id)
        plaintext = AESGCM(aes_key).decrypt(nonce_bytes, ct_with_tag, aad_str.encode("utf-8"))
    except (InvalidTag, ValueError) as exc:
        raise ProtocolError("AES-256-GCM 解密或 AAD 认证失败", code=ERR_DECRYPT_FAILED) from exc
    except ProtocolError:
        raise
    except Exception as exc:
        raise ProtocolError(f"密钥协商或解密失败: {exc}", code=ERR_DECRYPT_FAILED) from exc

    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError(f"解密后内层 JSON 解析失败: {exc}", code=ERR_DECRYPT_FAILED) from exc
    if not isinstance(inner, dict):
        raise ProtocolError("解密后内层载荷必须为 JSON 对象", code=ERR_DECRYPT_FAILED)

    # Step 6: Commit to replay cache ONLY after verify + decrypt succeed
    if replay_guard is not None:
        replay_guard.record(msg_type, task_id, sender_id, seq)

    return env, inner
