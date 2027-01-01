# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Hash-chained ledger of guard decisions, approvals and executions.

Each entry stores the SHA-256 hash of the previous entry (``prev_hash``) and
its own hash, computed over the previous hash plus the canonical JSON of the
entry body.  Changing, removing or reordering any entry breaks the chain, and
``verify`` reports the first broken position.  It is a tamper-evident local
log, not a signature scheme.

A ledger created with a ``path`` (or loaded with :meth:`ReceiptLedger.load`)
is *durable*: every :meth:`append` writes that entry to the file immediately
and calls ``flush`` + ``os.fsync`` before returning, so a record survives a
crash that happens right after the event it describes.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(prev_hash: str, entry: dict[str, Any]) -> str:
    body = {key: value for key, value in entry.items() if key != "hash"}
    material = prev_hash + "\n" + canonical_json(body)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _durable_append(path: Path, entry: dict[str, Any]) -> None:
    """Append one JSON line and force it to disk before returning."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


class ReceiptLedger:
    def __init__(
        self,
        entries: list[dict[str, Any]] | None = None,
        *,
        path: str | os.PathLike[str] | None = None,
    ) -> None:
        self.entries: list[dict[str, Any]] = list(entries or [])
        self.path: Path | None = Path(path) if path is not None else None

    def _new_entry(self, record: dict[str, Any]) -> dict[str, Any]:
        if "seq" in record or "hash" in record or "prev_hash" in record:
            raise ValueError("record must not set seq, prev_hash or hash")
        entry = {"seq": len(self.entries) + 1, **record}
        entry["prev_hash"] = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        entry["hash"] = compute_hash(entry["prev_hash"], entry)
        return entry

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        """Add an entry in memory and, when bound to a path, durably on disk."""
        entry = self._new_entry(record)
        self.entries.append(entry)
        if self.path is not None:
            _durable_append(self.path, entry)
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS_HASH
        for index, entry in enumerate(self.entries, start=1):
            if entry.get("seq") != index:
                return False, f"entry {index}: seq is {entry.get('seq')!r}, expected {index}"
            if entry.get("prev_hash") != prev:
                return False, f"entry {index}: prev_hash does not match entry {index - 1}"
            expected = compute_hash(prev, entry)
            if entry.get("hash") != expected:
                return False, f"entry {index}: hash mismatch, the entry was changed"
            prev = entry["hash"]
        return True, f"OK: {len(self.entries)} entries, chain intact"

    # -- persistence --------------------------------------------------------
    def save(self, path: str | os.PathLike[str]) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(entry, ensure_ascii=False) for entry in self.entries]
        target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    def append_to_file(self, path: str | os.PathLike[str], record: dict[str, Any]) -> dict[str, Any]:
        """Append one record to a ledger file and keep memory in sync."""
        target = Path(path)
        if self.path is not None and self.path == target:
            return self.append(record)
        entry = self._new_entry(record)
        self.entries.append(entry)
        _durable_append(target, entry)
        return entry

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "ReceiptLedger":
        """Load the entries from *path* and bind the ledger to that file.

        A ledger loaded from an existing file appends future entries to the same
        file durably; a missing file yields an empty ledger already bound to the
        path.
        """
        target = Path(path)
        if not target.exists():
            return cls(path=target)
        entries = []
        for line in target.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return cls(entries, path=target)
