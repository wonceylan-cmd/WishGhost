"""Command-line interface for brain-client (keygen, pairing, pair, checkup, submit, poll, health)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .checkup import run_checkup
from .client import BrainClient
from .config import ClientConfig, build_pairing_template
from .crypto import DEFAULT_TTL_SECONDS, generate_brain_keyset
from .errors import BrainClientError, ConfigError
from .pairing import (
    build_android_pairing_payload,
    generate_device_token,
    render_pairing_payload,
    write_pairing_file,
)


def _add_common_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=None,
        help="配置文件路径 (JSON)，也可通过环境变量 BRAIN_CLIENT_CONFIG 指定",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="brain-client",
        description="手机直连执行器（第一阶段）团子大脑端 E2EE 客户端",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. keygen
    p_keygen = sub.add_parser(
        "keygen",
        help="生成团子端 EC P-256 密钥对与配对模板 JSON（占位令牌，绝不覆盖已有私钥）",
    )
    p_keygen.add_argument(
        "--out-dir",
        required=True,
        help="输出目录（必填；若已存在私钥文件将直接报错拒绝覆盖）",
    )
    p_keygen.add_argument("--sender-id", default="brain-main", help="大脑端节点 ID (默认: brain-main)")
    p_keygen.add_argument("--device-id", default="YOUR_DEVICE_ID", help="手机端设备 ID (默认: YOUR_DEVICE_ID)")
    p_keygen.add_argument(
        "--relay-url",
        default="https://relay.example.com:8443",
        help="写入配对模板的中继地址占位值",
    )
    p_keygen.add_argument(
        "--single-key",
        action="store_true",
        help="仅生成单个密钥对并复用于签名与 ECDH（默认推荐分离生成）",
    )

    # 2. pairing
    p_pairing = sub.add_parser(
        "pairing",
        help="基于已有大脑私钥生成配对模板 JSON（仅含占位令牌，绝不输出真实令牌）",
    )
    _add_common_config_arg(p_pairing)
    p_pairing.add_argument("--brain-sign-key", default=None, help="大脑签名私钥 PEM 路径")
    p_pairing.add_argument("--brain-ecdh-key", default=None, help="大脑 ECDH 私钥 PEM 路径（可选，默认回退复用签名密钥）")
    p_pairing.add_argument("--sender-id", default=None, help="大脑端节点 ID")
    p_pairing.add_argument("--device-id", default=None, help="手机端设备 ID")
    p_pairing.add_argument("--relay-url", default=None, help="中继地址")
    p_pairing.add_argument("--out", default=None, help="输出配对模板 JSON 文件路径（省略则输出到 stdout）")
    p_pairing.add_argument("--out-dir", default=None, help="输出目录（写入 <out-dir>/pairing-template.json）")

    # 3. submit
    p_submit = sub.add_parser(
        "submit",
        help="提交第一阶段只读任务信封并验签解密响应（操作类动作将被客户端直接拒绝）",
    )
    _add_common_config_arg(p_submit)
    p_submit.add_argument("--action", required=True, help="动作名称（第一阶段白名单: ui.tree, apps.list, device.status, app.foreground, appops.query）")
    p_submit.add_argument("--params", default="{}", help="动作参数 JSON 对象字符串 (默认: '{}')")
    p_submit.add_argument("--wait-ms", type=int, default=None, help="同步挂起等待响应毫秒数 (0..30000)")
    p_submit.add_argument("--ttl", type=int, default=None, help=f"信封有效期秒数 (0..300, 默认: {DEFAULT_TTL_SECONDS})")
    p_submit.add_argument(
        "--plaintext-tree",
        action="store_true",
        help="调试开关：拉取未压缩未裁剪的明文界面树（不声明 accept_encoding=gzip）",
    )

    # 4. poll
    p_poll = sub.add_parser(
        "poll",
        help="轮询已提交挂起任务的响应信封（GET /v1/tasks/{task_id}/response）",
    )
    _add_common_config_arg(p_poll)
    p_poll.add_argument("--task-id", required=True, help="任务 UUID")
    p_poll.add_argument("--seq", type=int, required=True, help="提交任务时使用的 seq 序号（防重放校验）")

    # 5. events
    p_events = sub.add_parser(
        "events",
        help="拉取并验签解密手机主动上报的事件信封（event.ui_changed / event.notification / event.handoff，GET /v1/events）",
    )
    _add_common_config_arg(p_events)
    p_events.add_argument("--wait-ms", type=int, default=0, help="长轮询等待毫秒数 (0..30000, 默认: 0)")
    p_events.add_argument(
        "--event-type",
        action="append",
        default=None,
        help="按事件类型过滤（可重复传入，支持 event.ui_changed, event.notification, event.handoff）",
    )

    # 6. health
    p_health = sub.add_parser(
        "health",
        help="检查盲中继健康状态 (GET /healthz)",
    )
    _add_common_config_arg(p_health)
    p_health.add_argument("--relay-url", default=None, help="覆盖配置中的中继地址")
    p_health.add_argument("--tls-ca-file", default=None, help="自定义自签 CA 证书文件路径")
    p_health.add_argument("--allow-insecure-http", action="store_true", help="仅限本地测试允许明文 HTTP")

    # 7. pair (Android-ready pairing JSON / compact QR payload)
    p_pair = sub.add_parser(
        "pair",
        help="生成兼容 Android 端导入的配对 JSON（支持紧凑 QR 载荷；绝不包含 brain_token）",
    )
    _add_common_config_arg(p_pair)
    p_pair.add_argument("--brain-sign-key", default=None, help="大脑签名私钥 PEM 路径")
    p_pair.add_argument("--brain-ecdh-key", default=None, help="大脑 ECDH 私钥 PEM 路径（可选）")
    p_pair.add_argument("--brain-id", "--sender-id", dest="brain_id", default=None, help="大脑端节点 ID")
    p_pair.add_argument("--device-id", default=None, help="手机端设备 ID")
    p_pair.add_argument("--relay-url", default=None, help="中继地址 (https:// 或 wss://，自动转换为 wss://.../v1/ws)")
    p_pair.add_argument("--tls-ca-file", default=None, help="可选：自定义 CA 证书 PEM 路径（内嵌为 tls_ca_pem）")
    p_pair.add_argument("--device-token", default=None, help="写入手机配对载荷的 device_token（省略则使用占位符）")
    p_pair.add_argument(
        "--generate-device-token",
        action="store_true",
        help="自动生成高熵随机 device_token 并写入配对载荷（需同步配置到 relay）",
    )
    p_pair.add_argument(
        "--format",
        choices=("android-json", "qr-compact"),
        default="android-json",
        help="输出格式：android-json (默认格式化 JSON) 或 qr-compact (单行紧凑 JSON，可直接管道给 qrencode)",
    )
    p_pair.add_argument("--out", default=None, help="输出文件路径（含真实令牌时自动设 0600 权限；省略则输出到 stdout）")
    p_pair.add_argument("--force", action="store_true", help="允许覆盖 --out 指向的已有文件")

    # 8. checkup / self-check
    p_checkup = sub.add_parser(
        "checkup",
        aliases=["self-check"],
        help="运行端到端自检（配置占位符、私钥权限、手机公钥、中继 /healthz、device.status 往返）",
    )
    _add_common_config_arg(p_checkup)
    p_checkup.add_argument("--offline", action="store_true", help="离线模式：仅检查本地配置与密钥，跳过网络请求")
    p_checkup.add_argument("--wait-ms", type=int, default=8000, help="device.status 同步等待毫秒数 (默认: 8000)")
    p_checkup.add_argument("--json", dest="as_json", action="store_true", help="以 JSON 格式输出自检结果")

    return parser


def _cmd_keygen(args: argparse.Namespace) -> int:
    result = generate_brain_keyset(
        args.out_dir,
        sender_id=args.sender_id,
        device_id=args.device_id,
        relay_url=args.relay_url,
        single_key=args.single_key,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _cmd_pairing(args: argparse.Namespace) -> int:
    cfg = ClientConfig.load(args.config) if (args.config or not args.brain_sign_key) else ClientConfig()
    sign_key = args.brain_sign_key or cfg.brain_sign_key_path
    if not sign_key:
        raise ConfigError("请通过 --brain-sign-key、--config 或 BRAIN_SIGN_KEY_PATH 指定大脑签名私钥路径")
    ecdh_key = args.brain_ecdh_key or cfg.brain_ecdh_key_path
    sender_id = args.sender_id or cfg.sender_id or "brain-main"
    device_id = args.device_id or cfg.device_id or "YOUR_DEVICE_ID"
    relay_url = args.relay_url or cfg.relay_url or "https://relay.example.com:8443"

    template = build_pairing_template(
        brain_sign_key_path=sign_key,
        brain_ecdh_key_path=ecdh_key,
        sender_id=sender_id,
        device_id=device_id,
        relay_url=relay_url,
    )
    rendered = json.dumps(template, ensure_ascii=False, indent=2) + "\n"

    if args.out and args.out_dir:
        raise ConfigError("--out 与 --out-dir 不能同时指定")
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(json.dumps({"pairing_template_path": str(out_path)}, ensure_ascii=False, indent=2))
    elif args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / "pairing-template.json"
        out_path.write_text(rendered, encoding="utf-8")
        print(json.dumps({"pairing_template_path": str(out_path)}, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_submit(args: argparse.Namespace) -> int:
    try:
        params = json.loads(args.params)
    except Exception as exc:
        raise ConfigError(f"--params 不是合法 JSON: {exc}") from exc
    if not isinstance(params, dict):
        raise ConfigError("--params 必须为 JSON 对象，例如 '{\"include_system\":false}'")

    cfg = ClientConfig.load(args.config)
    client = BrainClient(cfg)
    result = client.submit(
        args.action,
        params,
        wait_ms=args.wait_ms,
        ttl_seconds=args.ttl,
        debug_plaintext_tree=True if args.plaintext_tree else None,
    )
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


def _cmd_poll(args: argparse.Namespace) -> int:
    cfg = ClientConfig.load(args.config)
    client = BrainClient(cfg)
    result = client.poll_response(args.task_id, expected_seq=args.seq)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


def _cmd_events(args: argparse.Namespace) -> int:
    cfg = ClientConfig.load(args.config)
    client = BrainClient(cfg)
    events = client.poll_events(
        wait_ms=args.wait_ms,
        event_types=args.event_type,
    )
    print(json.dumps([ev.to_dict() for ev in events], ensure_ascii=False, indent=2))
    return 0


def _cmd_health(args: argparse.Namespace) -> int:
    cfg = ClientConfig.load(args.config)
    if args.relay_url:
        cfg.relay_url = args.relay_url
    if args.tls_ca_file:
        cfg.tls_ca_file = args.tls_ca_file
    if args.allow_insecure_http:
        cfg.allow_insecure_http = True
    client = BrainClient(cfg)
    result = client.health()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _cmd_pair(args: argparse.Namespace) -> int:
    if args.device_token and args.generate_device_token:
        raise ConfigError("--device-token 与 --generate-device-token 不能同时指定")

    cfg = ClientConfig.load(args.config) if (args.config or not args.brain_sign_key) else ClientConfig()
    sign_key = args.brain_sign_key or cfg.brain_sign_key_path
    if not sign_key:
        raise ConfigError("请通过 --brain-sign-key、--config 或 BRAIN_SIGN_KEY_PATH 指定大脑签名私钥路径")
    ecdh_key = args.brain_ecdh_key or cfg.brain_ecdh_key_path
    brain_id = args.brain_id or cfg.sender_id or "brain-main"
    device_id = args.device_id or cfg.device_id or "YOUR_DEVICE_ID"
    relay_url = args.relay_url or cfg.relay_url or "https://relay.example.com:8443"
    tls_ca_file = args.tls_ca_file or cfg.tls_ca_file

    device_token: str | None = args.device_token
    if args.generate_device_token:
        device_token = generate_device_token()

    payload, meta = build_android_pairing_payload(
        brain_sign_key_path=sign_key,
        brain_ecdh_key_path=ecdh_key,
        relay_url=relay_url,
        device_id=device_id,
        brain_id=brain_id,
        device_token=device_token,
        tls_ca_file=tls_ca_file,
    )
    rendered = render_pairing_payload(payload, compact=(args.format == "qr-compact"))

    if args.out:
        out_path = write_pairing_file(
            args.out,
            rendered + ("\n" if not rendered.endswith("\n") else ""),
            sensitive=bool(meta["contains_real_device_token"]),
            force=bool(args.force),
        )
        summary = {
            "pairing_payload_path": str(out_path),
            "format": args.format,
            **meta,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(rendered + ("\n" if not rendered.endswith("\n") else ""))
    return 0


def _cmd_checkup(args: argparse.Namespace) -> int:
    cfg = ClientConfig.load(args.config)
    report = run_checkup(
        cfg,
        offline=bool(args.offline),
        wait_ms=int(args.wait_ms),
    )
    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.format_text())
    return report.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _cmd_keygen(args)
        if args.command == "pairing":
            return _cmd_pairing(args)
        if args.command == "pair":
            return _cmd_pair(args)
        if args.command in ("checkup", "self-check"):
            return _cmd_checkup(args)
        if args.command == "submit":
            return _cmd_submit(args)
        if args.command == "poll":
            return _cmd_poll(args)
        if args.command == "events":
            return _cmd_events(args)
        if args.command == "health":
            return _cmd_health(args)
        parser.error(f"未知子命令: {args.command}")
        return 2
    except BrainClientError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
