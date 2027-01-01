# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Path checks for the traceguard-agent-mcp tools.

Every path a tool reads or writes must stay inside one directory: the server's
allowed root.  By default that is the working directory the server was started
in; ``--root`` or the ``TRACEGUARD_MCP_ROOT`` environment variable can name a
different directory instead.
"""

from __future__ import annotations

import os
from pathlib import Path

ROOT_ENV = "TRACEGUARD_MCP_ROOT"


class ToolInputError(ValueError):
    """The caller passed something the wrapper refuses to act on."""


def default_root() -> Path:
    """The allowed root: ``TRACEGUARD_MCP_ROOT`` if set, else the current directory."""
    raw = os.environ.get(ROOT_ENV, "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.cwd().resolve()


def resolve_under_root(raw: str, root: Path, *, label: str) -> Path:
    """Resolve *raw* against *root* and refuse anything that leaves *root*.

    Relative paths are joined to *root*.  ``..`` segments, absolute paths and
    symlinks are resolved first (``Path.resolve``), so a path can only pass if
    the location it actually names is *root* or one of its descendants.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError(f"{label} must be a non-empty path string")
    if "\x00" in raw:
        raise ToolInputError(f"{label} contains a NUL byte")
    if not isinstance(root, Path):
        root = Path(root)
    root = root.expanduser().resolve()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve(strict=False)
    if resolved != root and root not in resolved.parents:
        raise ToolInputError(f"{label} resolves outside the allowed root {str(root)!r}")
    return resolved
