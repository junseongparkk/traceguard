# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""``python -m traceguard`` command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from . import demo
from .replay import analyze, load_records, render_report_html
from .receipt import ReceiptLedger


def _cmd_replay(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="traceguard replay",
        description="Render captured Sentry envelopes (JSONL) as a self-contained HTML report.",
    )
    parser.add_argument("captures", nargs="+", help="capture file(s) written by the traceguard capture transport")
    parser.add_argument("--out", default=None, help="output HTML path (default: replay.html next to the first capture)")
    parser.add_argument("--title", default="TraceGuard trace replay")
    parser.add_argument("--live", action="store_true", help="label the capture as a live Sentry capture")
    args = parser.parse_args(argv)

    records = load_records(args.captures)
    report = analyze(records)
    out_path = Path(args.out) if args.out else Path(args.captures[0]).with_name("replay.html")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        render_report_html(records, title=args.title, live=args.live),
        encoding="utf-8",
    )
    totals = report.totals
    print(f"Wrote {out_path}")
    print(
        f"traces={totals['traces']} spans={totals['spans']} model_calls={totals['model_calls']} "
        f"tool_calls={totals['tool_calls']} tokens={totals['total_tokens']} "
        f"allow/hold/deny={totals['allow']}/{totals['hold']}/{totals['deny']} findings={len(report.findings)}"
    )
    return 0


def _cmd_verify(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="traceguard verify", description="Verify a receipt ledger hash chain.")
    parser.add_argument("receipt")
    args = parser.parse_args(argv)
    ledger = ReceiptLedger.load(args.receipt)
    ok, message = ledger.verify()
    print(message)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="traceguard",
        description="Guarded, Sentry-traced agent + offline replay viewer.",
    )
    parser.add_argument("--version", action="version", version=f"traceguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("replay", help="render captured envelopes as an HTML report (traceguard replay -h)")
    sub.add_parser("verify", help="verify a receipt ledger (traceguard verify -h)")
    sub.add_parser("demo", help="run the before/after demo (traceguard demo -h)")
    sub.add_parser("approve", help="approve a held tool call")
    sub.add_parser("decline", help="decline a held tool call")
    sub.add_parser("resume", help="resume a run after an approval decision")

    args, rest = parser.parse_known_args(argv)
    if args.command == "replay":
        return _cmd_replay(rest)
    if args.command == "verify":
        return _cmd_verify(rest)
    if args.command == "demo":
        return demo.main(rest, prog="traceguard demo")
    if args.command in ("approve", "decline", "resume"):
        return demo.main([args.command, *rest], prog=f"traceguard {args.command}")
    return 1
