# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Direct execution of the four tool bodies against the real traceguard functions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from traceguard.receipt import ReceiptLedger
from traceguard.replay import analyze, load_records, render_report_html

from traceguard_agent_mcp import core
from traceguard_agent_mcp.paths import ToolInputError


# -- verify_receipt ---------------------------------------------------------


def test_verify_receipt_matches_traceguard_on_an_intact_ledger(workspace):
    expected_ok, expected_message = ReceiptLedger.load(workspace.receipt).verify()
    result = core.verify_receipt("captures/receipt.jsonl", root=workspace.root)
    assert result == {"ok": expected_ok, "message": expected_message}
    assert result == {"ok": True, "message": "OK: 25 entries, chain intact"}


def test_verify_receipt_reports_a_tampered_entry(workspace):
    lines = workspace.receipt.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    assert entry["decision"] == "allow"
    entry["decision"] = "deny"  # change the body, keep the old hash
    lines[0] = json.dumps(entry, ensure_ascii=False)
    tampered = workspace.root / "captures" / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")

    expected = ReceiptLedger.load(tampered).verify()
    result = core.verify_receipt("captures/tampered.jsonl", root=workspace.root)

    assert result == {"ok": False, "message": expected[1]}
    assert result["ok"] is False
    assert "entry 1: hash mismatch" in result["message"]


def test_verify_receipt_missing_file_is_not_ok(workspace):
    result = core.verify_receipt("captures/nope.jsonl", root=workspace.root)
    assert result["ok"] is False
    assert "receipt file not found" in result["message"]
    assert not (workspace.root / "captures" / "nope.jsonl").exists()


def test_verify_receipt_directory_is_not_ok(workspace):
    result = core.verify_receipt("captures", root=workspace.root)
    assert result["ok"] is False
    assert "not a regular file" in result["message"]


def test_verify_receipt_malformed_file_is_not_ok(workspace):
    bad = workspace.root / "captures" / "bad.jsonl"
    bad.write_text("this is not json\n", encoding="utf-8")
    result = core.verify_receipt("captures/bad.jsonl", root=workspace.root)
    assert result["ok"] is False
    assert result["message"].startswith("could not read receipt ledger:")


def test_verify_receipt_rejects_traversal(workspace):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        core.verify_receipt("../outside/receipt.jsonl", root=workspace.root)


# -- analyze_traces ---------------------------------------------------------


def test_analyze_traces_matches_traceguard_analyze(workspace):
    report = analyze(load_records([workspace.after]))
    result = core.analyze_traces(["captures/after.jsonl"], root=workspace.root)

    assert set(result) == {"totals", "findings"}
    assert result["totals"] == report.totals
    assert result["findings"] == len(report.findings)
    assert result["totals"]["traces"] > 0
    assert result["findings"] > 0


def test_analyze_traces_accepts_several_captures(workspace):
    paths = [workspace.before, workspace.after]
    report = analyze(load_records(paths))
    result = core.analyze_traces(["captures/before.jsonl", "captures/after.jsonl"], root=workspace.root)

    assert result["totals"] == report.totals
    assert result["findings"] == len(report.findings)
    single = core.analyze_traces(["captures/after.jsonl"], root=workspace.root)
    assert result["totals"]["traces"] > single["totals"]["traces"]


def test_analyze_traces_rejects_empty_list(workspace):
    with pytest.raises(ToolInputError, match="non-empty list"):
        core.analyze_traces([], root=workspace.root)


def test_analyze_traces_rejects_non_list(workspace):
    with pytest.raises(ToolInputError, match="non-empty list"):
        core.analyze_traces("captures/after.jsonl", root=workspace.root)  # type: ignore[arg-type]


def test_analyze_traces_rejects_traversal_in_any_item(workspace):
    with pytest.raises(ToolInputError, match=r"captures\[1\] resolves outside"):
        core.analyze_traces(["captures/after.jsonl", "../outside/secret.jsonl"], root=workspace.root)


def test_analyze_traces_rejects_missing_file(workspace):
    with pytest.raises(ToolInputError, match="captures\\[0\\] not found"):
        core.analyze_traces(["captures/missing.jsonl"], root=workspace.root)


def test_analyze_traces_rejects_directory(workspace):
    with pytest.raises(ToolInputError, match="not a regular file"):
        core.analyze_traces(["captures"], root=workspace.root)


# -- render_trace_report ----------------------------------------------------


def test_render_trace_report_writes_the_same_html_as_traceguard(workspace):
    expected = render_report_html(load_records([workspace.after]), title="Custom title")
    result = core.render_trace_report(
        ["captures/after.jsonl"], "reports/nested/after.html", title="Custom title", root=workspace.root
    )

    out = workspace.root / "reports" / "nested" / "after.html"
    assert result["out_path"] == str(out.resolve())
    assert result["bytes"] == len(expected.encode("utf-8"))
    assert out.read_text(encoding="utf-8") == expected
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert "<title>Custom title</title>" in out.read_text(encoding="utf-8")


def test_render_trace_report_uses_the_default_title(workspace):
    result = core.render_trace_report(["captures/after.jsonl"], "replay.html", root=workspace.root)
    html = Path(result["out_path"]).read_text(encoding="utf-8")
    assert "<title>TraceGuard trace replay</title>" in html
    assert html == render_report_html(load_records([workspace.after]))


def test_render_trace_report_rejects_out_path_traversal(workspace):
    escape = workspace.tmp / "outside" / "escape.html"
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        core.render_trace_report(["captures/after.jsonl"], "../outside/escape.html", root=workspace.root)
    assert not escape.exists()


def test_render_trace_report_rejects_capture_traversal(workspace):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        core.render_trace_report(["../outside/secret.jsonl"], "out.html", root=workspace.root)
    assert not (workspace.root / "out.html").exists()


def test_render_trace_report_rejects_a_directory_out_path(workspace):
    with pytest.raises(ToolInputError, match="out_path is a directory"):
        core.render_trace_report(["captures/after.jsonl"], "captures", root=workspace.root)


# -- run_guard_demo ---------------------------------------------------------


def test_run_guard_demo_writes_artifacts_and_its_receipt_verifies(workspace, capsys):
    result = core.run_guard_demo("demo_out", root=workspace.root)

    out = (workspace.root / "demo_out").resolve()
    assert result["out_dir"] == str(out)
    for key in ("index_html", "before_replay", "after_replay", "after_receipt"):
        path = Path(result[key])
        assert path.is_file(), f"{key} missing: {path}"
        assert out in path.parents

    html = Path(result["index_html"]).read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>")
    assert (out / "benchmark.json").is_file()
    assert (out / "summary.json").is_file()

    verification = core.verify_receipt("demo_out/after/receipt.jsonl", root=workspace.root)
    assert verification == {"ok": True, "message": "OK: 25 entries, chain intact"}

    captured = capsys.readouterr()
    assert captured.out == ""  # stdout stays clean for the MCP stdio stream


def test_run_guard_demo_rejects_traversal(workspace):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        core.run_guard_demo("../outside/demo_out", root=workspace.root)
    assert not (workspace.outside / "demo_out").exists()


def test_run_guard_demo_rejects_a_file_as_out_dir(workspace):
    (workspace.root / "plain_file").write_text("x", encoding="utf-8")
    with pytest.raises(ToolInputError, match="not a directory"):
        core.run_guard_demo("plain_file", root=workspace.root)
