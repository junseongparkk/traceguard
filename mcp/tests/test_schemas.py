# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""MCP tool schemas and error behaviour, exercised through the real mcp SDK in-process."""

from __future__ import annotations

import asyncio
import json

from mcp import Client

from traceguard_agent_mcp.server import build_server

EXPECTED_TOOLS = ["verify_receipt", "analyze_traces", "render_trace_report", "run_guard_demo"]


def _run(coro):
    return asyncio.run(coro)


def _list_tools(root):
    async def go():
        async with Client(build_server(root)) as client:
            return await client.list_tools()

    return _run(go())


def test_exactly_four_tools_are_exposed(workspace):
    tools = _list_tools(workspace.root).tools
    assert [tool.name for tool in tools] == EXPECTED_TOOLS


def test_verify_receipt_schema(workspace):
    tool = {t.name: t for t in _list_tools(workspace.root).tools}["verify_receipt"]
    schema = tool.input_schema
    assert schema["type"] == "object"
    assert schema["properties"] == {"receipt_path": {"type": "string"}}
    assert schema["required"] == ["receipt_path"]
    assert "ReceiptLedger" in tool.description


def test_analyze_traces_schema(workspace):
    tool = {t.name: t for t in _list_tools(workspace.root).tools}["analyze_traces"]
    schema = tool.input_schema
    assert schema["required"] == ["captures"]
    assert schema["properties"] == {"captures": {"type": "array", "items": {"type": "string"}}}
    assert "totals" in tool.description


def test_render_trace_report_schema(workspace):
    tool = {t.name: t for t in _list_tools(workspace.root).tools}["render_trace_report"]
    schema = tool.input_schema
    assert schema["required"] == ["captures", "out_path"]
    assert schema["properties"]["captures"] == {"type": "array", "items": {"type": "string"}}
    assert schema["properties"]["out_path"] == {"type": "string"}
    assert schema["properties"]["title"] == {"type": "string", "default": "TraceGuard trace replay"}


def test_run_guard_demo_schema(workspace):
    tool = {t.name: t for t in _list_tools(workspace.root).tools}["run_guard_demo"]
    schema = tool.input_schema
    assert schema["required"] == ["out_dir"]
    assert schema["properties"] == {"out_dir": {"type": "string"}}
    assert "offline" in tool.description.lower()


def test_every_tool_has_a_description_and_object_output_schema(workspace):
    for tool in _list_tools(workspace.root).tools:
        assert tool.description and len(tool.description) > 20
        assert tool.output_schema == {"type": "object", "additionalProperties": True}


def test_tools_run_through_mcp_and_return_json_content(workspace):
    async def go():
        async with Client(build_server(workspace.root)) as client:
            verify = await client.call_tool("verify_receipt", {"receipt_path": "captures/receipt.jsonl"})
            analyzed = await client.call_tool("analyze_traces", {"captures": ["captures/after.jsonl"]})
            rendered = await client.call_tool(
                "render_trace_report",
                {"captures": ["captures/after.jsonl"], "out_path": "reports/after.html"},
            )
            demo = await client.call_tool("run_guard_demo", {"out_dir": "demo_mcp"})
            return verify, analyzed, rendered, demo

    verify, analyzed, rendered, demo = _run(go())

    assert not verify.is_error
    assert verify.structured_content == {"ok": True, "message": "OK: 25 entries, chain intact"}
    assert json.loads(verify.content[0].text) == verify.structured_content

    assert not analyzed.is_error
    assert set(analyzed.structured_content) == {"totals", "findings"}
    assert analyzed.structured_content["totals"]["traces"] == 6
    assert json.loads(analyzed.content[0].text) == analyzed.structured_content

    assert not rendered.is_error
    assert rendered.structured_content["out_path"] == str((workspace.root / "reports" / "after.html").resolve())
    assert (workspace.root / "reports" / "after.html").is_file()

    assert not demo.is_error
    assert demo.structured_content["out_dir"] == str((workspace.root / "demo_mcp").resolve())
    assert (workspace.root / "demo_mcp" / "index.html").is_file()


def test_mcp_tool_errors_reject_paths_outside_the_root(workspace):
    async def go():
        async with Client(build_server(workspace.root)) as client:
            return [
                await client.call_tool("verify_receipt", {"receipt_path": "../outside/receipt.jsonl"}),
                await client.call_tool("analyze_traces", {"captures": ["../outside/secret.jsonl"]}),
                await client.call_tool(
                    "render_trace_report",
                    {"captures": ["captures/after.jsonl"], "out_path": "../outside/escape.html"},
                ),
                await client.call_tool("run_guard_demo", {"out_dir": "../outside/demo"}),
            ]

    results = _run(go())
    for result in results:
        assert result.is_error is True
        assert "outside the allowed root" in result.content[0].text
    assert not (workspace.outside / "escape.html").exists()
    assert not (workspace.outside / "demo").exists()


def test_mcp_reports_malformed_capture_as_a_tool_error(workspace):
    (workspace.root / "captures" / "broken.jsonl").write_text("{not json}\n", encoding="utf-8")

    async def go():
        async with Client(build_server(workspace.root)) as client:
            return await client.call_tool("analyze_traces", {"captures": ["captures/broken.jsonl"]})

    result = _run(go())
    assert result.is_error is True
    assert "JSONDecodeError" in result.content[0].text
