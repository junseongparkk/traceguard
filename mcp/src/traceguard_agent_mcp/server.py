# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""MCP stdio server exposing four existing TraceGuard functions as tools."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import __version__, core
from .paths import ROOT_ENV, ToolInputError, default_root

SERVER_NAME = "traceguard-agent"

INSTRUCTIONS = (
    "TraceGuard offline tools. verify_receipt checks a hash-chained receipt ledger; "
    "analyze_traces summarizes captured Sentry envelopes (JSONL); render_trace_report "
    "writes the self-contained HTML replay report; run_guard_demo runs the offline "
    "before/after guard demo. Nothing is sent to Sentry. Every path must resolve inside "
    f"the server's allowed root (the working directory it was started in, or --root / {ROOT_ENV})."
)


def build_server(root: Path | None = None) -> MCPServer:
    """Build the MCP server whose tools only touch paths under *root*."""
    root_path = (root if root is not None else default_root()).expanduser().resolve()
    server = MCPServer(
        name=SERVER_NAME,
        title="TraceGuard",
        instructions=INSTRUCTIONS,
        version=__version__,
    )

    def _guarded(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return fn(*args, **kwargs)
        except ToolInputError as exc:
            raise ToolError(str(exc)) from exc
        except (OSError, ValueError) as exc:
            # ValueError covers json.JSONDecodeError for malformed capture or ledger files.
            raise ToolError(f"{type(exc).__name__}: {exc}") from exc

    @server.tool(name="verify_receipt")
    def verify_receipt(receipt_path: str) -> dict[str, Any]:
        """Verify the SHA-256 hash chain of a TraceGuard receipt ledger (JSONL).

        Calls traceguard.receipt.ReceiptLedger.load(receipt_path).verify().
        Returns {"ok": bool, "message": str}; ok is false if the file is missing or unreadable.
        receipt_path is relative to the server's allowed root unless absolute inside it.
        """
        return _guarded(core.verify_receipt, receipt_path, root=root_path)

    @server.tool(name="analyze_traces")
    def analyze_traces(captures: list[str]) -> dict[str, Any]:
        """Summarize captured Sentry envelope files (JSONL) offline.

        Calls traceguard.replay.load_records(captures) and analyze(records).
        Returns {"totals": {...}, "findings": int}: the same totals the
        `traceguard replay` command prints, and the number of findings.
        Each capture path must be a file inside the server's allowed root.
        """
        return _guarded(core.analyze_traces, captures, root=root_path)

    @server.tool(name="render_trace_report")
    def render_trace_report(
        captures: list[str],
        out_path: str,
        title: str = core.DEFAULT_REPORT_TITLE,
    ) -> dict[str, Any]:
        """Write the self-contained HTML replay report for captured envelopes.

        Calls traceguard.replay.render_report_html(load_records(captures), title=title)
        and writes it to out_path (creating parent directories), like
        `traceguard replay --out`. Returns {"out_path": str, "bytes": int}.
        Both capture and output paths must be inside the server's allowed root.
        """
        return _guarded(
            core.render_trace_report,
            captures,
            out_path,
            title=title,
            root=root_path,
        )

    @server.tool(name="run_guard_demo")
    def run_guard_demo(out_dir: str) -> dict[str, Any]:
        """Run the offline TraceGuard before/after demo into out_dir.

        Calls traceguard.demo.run_demo(out_dir, quiet=True) with the offline replay
        model and live=False (nothing is sent to Sentry). Returns the artifact paths:
        {"out_dir", "index_html", "before_replay", "after_replay", "after_receipt"}.
        out_dir must be inside the server's allowed root.
        """
        return _guarded(core.run_guard_demo, out_dir, root=root_path)

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="traceguard-agent-mcp",
        description=(
            "Minimal stdio MCP server over four existing TraceGuard functions "
            "(verify_receipt, analyze_traces, render_trace_report, run_guard_demo)."
        ),
        epilog=(
            f"The allowed path root is --root if given, else ${ROOT_ENV}, "
            "else the current working directory."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"traceguard-agent-mcp {__version__}",
    )
    parser.add_argument(
        "--root",
        default=None,
        help=f"directory that every tool path must stay inside (default: ${ROOT_ENV} or the current directory)",
    )
    args = parser.parse_args(argv)

    if args.root is not None:
        root = Path(args.root).expanduser().resolve()
        if not root.is_dir():
            print(f"error: --root is not a directory: {root}", file=sys.stderr)
            return 2
    else:
        root = default_root()
        if not root.is_dir():
            print(f"error: allowed root is not a directory: {root}", file=sys.stderr)
            return 2

    build_server(root).run("stdio")
    return 0
