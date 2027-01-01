# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

from __future__ import annotations

import shutil
from types import SimpleNamespace

import pytest

from traceguard.demo import run_demo


@pytest.fixture(scope="session")
def demo_dir(tmp_path_factory):
    """One offline TraceGuard demo run, reused by the tests as real capture/receipt input."""
    out = tmp_path_factory.mktemp("tg_demo") / "demo"
    run_demo(out, quiet=True)
    return out


@pytest.fixture()
def workspace(tmp_path, demo_dir):
    """An allowed root holding real capture/receipt files, plus an outside sibling."""
    root = tmp_path / "root"
    (root / "captures").mkdir(parents=True)
    shutil.copy(demo_dir / "after" / "receipt.jsonl", root / "captures" / "receipt.jsonl")
    shutil.copy(demo_dir / "after" / "envelopes.jsonl", root / "captures" / "after.jsonl")
    shutil.copy(demo_dir / "before" / "envelopes.jsonl", root / "captures" / "before.jsonl")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"secret": true}\n', encoding="utf-8")
    (outside / "receipt.jsonl").write_text("", encoding="utf-8")
    return SimpleNamespace(
        tmp=tmp_path,
        root=root,
        outside=outside,
        receipt=root / "captures" / "receipt.jsonl",
        after=root / "captures" / "after.jsonl",
        before=root / "captures" / "before.jsonl",
    )
