# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""The four tool bodies: thin calls into traceguard's existing functions.

Nothing here analyses, parses or renders on its own.  Each function checks the
paths it was given (inside the allowed root, existing regular files) and then
calls the matching function from the installed ``traceguard`` package.
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path
from typing import Any

from .paths import ToolInputError, resolve_under_root

DEFAULT_REPORT_TITLE = "TraceGuard trace replay"


def _resolve_capture_files(captures: Any, root: Path) -> list[Path]:
    if not isinstance(captures, list) or not captures:
        raise ToolInputError("captures must be a non-empty list of capture file paths")
    paths: list[Path] = []
    for index, raw in enumerate(captures):
        label = f"captures[{index}]"
        path = resolve_under_root(raw, root, label=label)
        if not path.exists():
            raise ToolInputError(f"{label} not found: {path}")
        if not path.is_file():
            raise ToolInputError(f"{label} is not a regular file: {path}")
        paths.append(path)
    return paths


def verify_receipt(receipt_path: str, *, root: Path) -> dict[str, Any]:
    """Verify a TraceGuard receipt ledger with ``ReceiptLedger.load(path).verify()``."""
    from traceguard.receipt import ReceiptLedger

    path = resolve_under_root(receipt_path, root, label="receipt_path")
    if not path.exists():
        return {"ok": False, "message": f"receipt file not found: {path}"}
    if not path.is_file():
        return {"ok": False, "message": f"receipt path is not a regular file: {path}"}
    try:
        ledger = ReceiptLedger.load(path)
        ok, message = ledger.verify()
    except (OSError, ValueError) as exc:
        return {"ok": False, "message": f"could not read receipt ledger: {exc}"}
    return {"ok": bool(ok), "message": message}


def analyze_traces(captures: list[str], *, root: Path) -> dict[str, Any]:
    """Summarize captured Sentry envelopes with ``load_records`` + ``analyze``."""
    from traceguard.replay import analyze, load_records

    paths = _resolve_capture_files(captures, root)
    records = load_records(paths)
    report = analyze(records)
    return {"totals": report.totals, "findings": len(report.findings)}


def render_trace_report(
    captures: list[str],
    out_path: str,
    *,
    title: str = DEFAULT_REPORT_TITLE,
    root: Path,
) -> dict[str, Any]:
    """Render the replay HTML report with ``render_report_html`` and write it to ``out_path``."""
    from traceguard.replay import load_records, render_report_html

    paths = _resolve_capture_files(captures, root)
    out = resolve_under_root(out_path, root, label="out_path")
    if out.exists() and out.is_dir():
        raise ToolInputError(f"out_path is a directory: {out}")
    records = load_records(paths)
    html_text = render_report_html(records, title=title)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_text, encoding="utf-8")
    return {"out_path": str(out), "bytes": len(html_text.encode("utf-8"))}


def run_guard_demo(out_dir: str, *, root: Path) -> dict[str, Any]:
    """Run the offline before/after demo with ``run_demo(out_dir, quiet=True)``."""
    from traceguard.demo import run_demo

    out = resolve_under_root(out_dir, root, label="out_dir")
    if out.exists() and not out.is_dir():
        raise ToolInputError(f"out_dir exists and is not a directory: {out}")
    # Keep the MCP stdio stream (stdout) clean: any print from the demo goes to stderr.
    sink = sys.stderr if sys.stderr is not None else io.StringIO()
    with contextlib.redirect_stdout(sink):
        result = run_demo(out, quiet=True)
    return {
        "out_dir": str(out),
        "index_html": result.get("index_html", str(out / "index.html")),
        "before_replay": result.get("before_replay", str(out / "before" / "replay.html")),
        "after_replay": result.get("after_replay", str(out / "after" / "replay.html")),
        "after_receipt": str(out / "after" / "receipt.jsonl"),
    }
