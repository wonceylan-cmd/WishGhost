"""CLI entrypoint for running the phone-executor MCP stdio server."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .server import McpStdioServer, SERVER_NAME, SERVER_VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description="WishGhost / phone-executor MCP stdio server (reuses brain-client E2EE protocol).",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to brain-client JSON config file (or set PHONE_EXECUTOR_CONFIG / BRAIN_CLIENT_CONFIG).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{SERVER_NAME} {SERVER_VERSION}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    server = McpStdioServer(config_path=args.config)
    return server.serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
