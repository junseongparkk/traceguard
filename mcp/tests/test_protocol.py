# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""End-to-end MCP over stdio: a real subprocess, initialize handshake, tools/list, tool calls."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from traceguard_agent_mcp.paths import ROOT_ENV

EXPECTED_TOOLS = ["verify_receipt", "analyze_traces", "render_trace_report", "run_guard_demo"]
TIMEOUT_SECONDS = 120


def _server_command():
    """The installed console script when present, otherwise ``python -m traceguard_agent_mcp``."""
    script = Path(sys.executable).with_name("traceguard-agent-mcp")
    if script.exists():
        return str(script), []
    return sys.executable, ["-m", "traceguard_agent_mcp"]


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT_SECONDS))


def test_stdio_handshake_lists_tools_and_calls_each_once(workspace):
    command, args = _server_command()
    params = StdioServerParameters(command=command, args=args, cwd=str(workspace.root), env={})

    async def go():
        async with Client(params) as client:
            info = client.server_info
            listed = await client.list_tools()
            verify = await client.call_tool("verify_receipt", {"receipt_path": "captures/receipt.jsonl"})
            analyze = await client.call_tool("analyze_traces", {"captures": ["captures/after.jsonl"]})
            render = await client.call_tool(
                "render_trace_report",
                {"captures": ["captures/after.jsonl"], "out_path": "reports/after.html"},
            )
            demo = await client.call_tool("run_guard_demo", {"out_dir": "demo_stdio"})
            verify_demo = await client.call_tool(
                "verify_receipt", {"receipt_path": "demo_stdio/after/receipt.jsonl"}
            )
            return info, listed, verify, analyze, render, demo, verify_demo

    info, listed, verify, analyze, render, demo, verify_demo = _run(go())

    assert info is not None
    assert info.name == "traceguard-agent"
    assert info.version == "0.1.0"
    assert [t.name for t in listed.tools] == EXPECTED_TOOLS

    assert verify.is_error is False
    assert verify.structured_content == {"ok": True, "message": "OK: 25 entries, chain intact"}

    assert analyze.is_error is False
    assert analyze.structured_content["totals"]["traces"] == 6
    assert isinstance(analyze.structured_content["findings"], int)

    assert render.is_error is False
    rendered_path = Path(render.structured_content["out_path"])
    assert rendered_path == (workspace.root / "reports" / "after.html").resolve()
    assert rendered_path.is_file()
    assert rendered_path.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert render.structured_content["bytes"] == rendered_path.stat().st_size

    assert demo.is_error is False
    assert Path(demo.structured_content["index_html"]).is_file()
    assert Path(demo.structured_content["after_receipt"]).is_file()

    assert verify_demo.structured_content == {"ok": True, "message": "OK: 25 entries, chain intact"}


def test_stdio_root_flag_moves_the_allowed_root(workspace):
    command, args = _server_command()
    allowed = workspace.tmp / "allowed"
    elsewhere = workspace.tmp / "elsewhere"
    allowed.mkdir()
    elsewhere.mkdir()
    shutil.copy(workspace.receipt, allowed / "receipt.jsonl")
    shutil.copy(workspace.receipt, elsewhere / "receipt.jsonl")

    params = StdioServerParameters(
        command=command, args=[*args, "--root", str(allowed)], cwd=str(elsewhere), env={}
    )

    async def go():
        async with Client(params) as client:
            relative = await client.call_tool("verify_receipt", {"receipt_path": "receipt.jsonl"})
            cwd_file = await client.call_tool(
                "verify_receipt", {"receipt_path": str(elsewhere / "receipt.jsonl")}
            )
            return relative, cwd_file

    relative, cwd_file = _run(go())
    assert relative.is_error is False
    assert relative.structured_content["ok"] is True
    assert cwd_file.is_error is True
    assert "outside the allowed root" in cwd_file.content[0].text


def test_stdio_env_var_moves_the_allowed_root(workspace):
    command, args = _server_command()
    allowed = workspace.tmp / "env_allowed"
    elsewhere = workspace.tmp / "env_elsewhere"
    allowed.mkdir()
    elsewhere.mkdir()
    shutil.copy(workspace.receipt, allowed / "receipt.jsonl")

    params = StdioServerParameters(
        command=command,
        args=args,
        cwd=str(elsewhere),
        env={ROOT_ENV: str(allowed)},
    )

    async def go():
        async with Client(params) as client:
            return await client.call_tool("verify_receipt", {"receipt_path": "receipt.jsonl"})

    result = _run(go())
    assert result.is_error is False
    assert result.structured_content["ok"] is True


def test_stdio_traversal_is_a_tool_error(workspace):
    command, args = _server_command()
    params = StdioServerParameters(command=command, args=args, cwd=str(workspace.root), env={})

    async def go():
        async with Client(params) as client:
            return await client.call_tool("verify_receipt", {"receipt_path": "../outside/receipt.jsonl"})

    result = _run(go())
    assert result.is_error is True
    assert "outside the allowed root" in result.content[0].text


def test_cli_help_and_version_exit_zero():
    command, args = _server_command()
    helped = subprocess.run([command, *args, "--help"], capture_output=True, text=True, timeout=60)
    assert helped.returncode == 0
    assert "traceguard-agent-mcp" in helped.stdout
    assert "--root" in helped.stdout

    versioned = subprocess.run([command, *args, "--version"], capture_output=True, text=True, timeout=60)
    assert versioned.returncode == 0
    assert versioned.stdout.strip() == "traceguard-agent-mcp 0.1.0"


def test_module_entry_point_responds_to_version():
    result = subprocess.run(
        [sys.executable, "-m", "traceguard_agent_mcp", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "traceguard-agent-mcp 0.1.0"


def test_bad_root_flag_exits_with_error(tmp_path):
    command, args = _server_command()
    result = subprocess.run(
        [command, *args, "--root", str(tmp_path / "does-not-exist")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 2
    assert "not a directory" in result.stderr
