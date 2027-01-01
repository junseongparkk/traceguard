# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Packaging metadata: README ownership marker, server.json, pyproject and version consistency."""

from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path

import pytest

from traceguard_agent_mcp import __version__

PROJECT = Path(__file__).resolve().parents[1]
SERVER_NAME = "io.github.junseongparkk/traceguard-agent"
PACKAGE_NAME = "traceguard-agent-mcp"


def _pyproject():
    return tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))


def _server_json():
    return json.loads((PROJECT / "server.json").read_text(encoding="utf-8"))


def test_readme_carries_the_mcp_name_ownership_marker():
    readme = (PROJECT / "README.md").read_text(encoding="utf-8")
    assert "<!-- mcp-name: io.github.junseongparkk/traceguard-agent -->" in readme
    # The registry looks for `mcp-name: <server name>` followed by a boundary (whitespace, newline or -->).
    match = re.search(r"mcp-name:\s*(io\.github\.junseongparkk/traceguard-agent)(?=[\s>]|-->|$)", readme)
    assert match is not None
    assert match.group(1) == _server_json()["name"]


def test_readme_marker_is_the_only_mcp_name_occurrence():
    readme = (PROJECT / "README.md").read_text(encoding="utf-8")
    assert readme.count("mcp-name:") == 1


def test_server_json_required_fields():
    data = _server_json()
    assert data["$schema"] == "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    assert data["name"] == SERVER_NAME
    assert re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", data["name"])
    assert data["title"] == "TraceGuard"
    assert 1 <= len(data["description"]) <= 100
    assert data["description"] == "Verify TraceGuard receipt ledgers and analyze captured agent traces offline."
    assert data["version"] == __version__ == "0.1.0"
    assert data["repository"] == {"url": "https://github.com/junseongparkk/traceguard", "source": "github"}


def test_server_json_package_entry():
    data = _server_json()
    assert len(data["packages"]) == 1
    package = data["packages"][0]
    assert package["registryType"] == "pypi"
    assert package["identifier"] == PACKAGE_NAME
    assert package["identifier"] != "traceguard-mcp"  # an unrelated project on PyPI owns that name
    assert package["version"] == __version__
    assert package["runtimeHint"] == "uvx"
    assert package["transport"] == {"type": "stdio"}


def test_pyproject_metadata_matches():
    project = _pyproject()["project"]
    assert project["name"] == PACKAGE_NAME
    assert project["version"] == __version__
    assert project["license"] == "MIT"
    assert project["authors"] == [{"name": "Junseong Park"}]
    assert project["requires-python"] == ">=3.11"
    assert project["scripts"] == {PACKAGE_NAME: "traceguard_agent_mcp.server:main"}
    deps = project["dependencies"]
    assert "traceguard-agent>=0.2.0,<0.4" in deps
    assert "mcp>=2.0,<3" in deps


def test_license_file_is_mit():
    text = (PROJECT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert "Junseong Park" in text


@pytest.mark.skipif(
    not os.environ.get("MCP_SERVER_SCHEMA"),
    reason="set MCP_SERVER_SCHEMA to a local copy of the official server.schema.json to validate against it",
)
def test_server_json_validates_against_the_official_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(Path(os.environ["MCP_SERVER_SCHEMA"]).read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(schema)
    errors = sorted(validator.iter_errors(_server_json()), key=lambda e: list(e.path))
    assert errors == [], [f"{list(e.path)}: {e.message}" for e in errors]
