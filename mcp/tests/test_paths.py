# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
from pathlib import Path

import pytest

from traceguard_agent_mcp.paths import ROOT_ENV, ToolInputError, default_root, resolve_under_root


def test_relative_path_resolves_inside_root(workspace):
    resolved = resolve_under_root("captures/receipt.jsonl", workspace.root, label="receipt_path")
    assert resolved == (workspace.root / "captures" / "receipt.jsonl").resolve()


def test_absolute_path_inside_root_is_allowed(workspace):
    target = workspace.root / "captures" / "receipt.jsonl"
    assert resolve_under_root(str(target), workspace.root, label="receipt_path") == target.resolve()


def test_root_itself_resolves(workspace):
    assert resolve_under_root(".", workspace.root, label="out_dir") == workspace.root.resolve()


@pytest.mark.parametrize(
    "raw",
    [
        "../outside/secret.jsonl",
        "captures/../../outside/secret.jsonl",
        "./captures/../captures/../../outside/secret.jsonl",
        "../root/../outside/receipt.jsonl",
    ],
)
def test_dotdot_traversal_is_rejected(workspace, raw):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root(raw, workspace.root, label="receipt_path")


def test_absolute_path_outside_root_is_rejected(workspace):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root(str(workspace.outside / "secret.jsonl"), workspace.root, label="receipt_path")


def test_etc_passwd_is_rejected(workspace):
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root("/etc/passwd", workspace.root, label="receipt_path")


def test_sibling_with_shared_prefix_is_rejected(workspace):
    sibling = workspace.tmp / "root_other"
    sibling.mkdir()
    (sibling / "file.jsonl").write_text("{}\n", encoding="utf-8")
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root(str(sibling / "file.jsonl"), workspace.root, label="receipt_path")


def test_symlink_pointing_outside_root_is_rejected(workspace):
    link = workspace.root / "link.jsonl"
    link.symlink_to(workspace.outside / "secret.jsonl")
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root("link.jsonl", workspace.root, label="receipt_path")


def test_symlinked_directory_pointing_outside_is_rejected(workspace):
    (workspace.root / "escape_dir").symlink_to(workspace.outside, target_is_directory=True)
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root("escape_dir/new-report.html", workspace.root, label="out_path")


def test_symlink_staying_inside_root_is_allowed(workspace):
    link = workspace.root / "alias.jsonl"
    link.symlink_to(workspace.receipt)
    assert resolve_under_root("alias.jsonl", workspace.root, label="receipt_path") == workspace.receipt.resolve()


def test_nonexistent_output_inside_root_resolves(workspace):
    resolved = resolve_under_root("reports/nested/out.html", workspace.root, label="out_path")
    assert resolved == (workspace.root / "reports" / "nested" / "out.html").resolve()


def test_tilde_is_expanded_and_rejected_when_outside(workspace, monkeypatch):
    home = workspace.tmp / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ToolInputError, match="outside the allowed root"):
        resolve_under_root("~/receipt.jsonl", workspace.root, label="receipt_path")


@pytest.mark.parametrize("raw", ["", "   ", "bad\x00path"])
def test_empty_and_nul_paths_are_rejected(workspace, raw):
    with pytest.raises(ToolInputError):
        resolve_under_root(raw, workspace.root, label="receipt_path")


def test_non_string_path_is_rejected(workspace):
    with pytest.raises(ToolInputError):
        resolve_under_root(None, workspace.root, label="receipt_path")  # type: ignore[arg-type]


def test_default_root_uses_env_when_set(monkeypatch, tmp_path):
    monkeypatch.setenv(ROOT_ENV, str(tmp_path))
    assert default_root() == tmp_path.resolve()


def test_default_root_falls_back_to_cwd(monkeypatch):
    monkeypatch.delenv(ROOT_ENV, raising=False)
    assert default_root() == Path(os.getcwd()).resolve()
