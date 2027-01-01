# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Approval queue for tool calls the guard held.

A held call is stored with the exact tool name, arguments and a SHA-256 digest
of both.  Approving it marks that record ``approved``; the agent only executes
the pending call when the stored digest still matches the checkpoint, so a
edited checkpoint cannot smuggle a different refund through an old approval.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ApprovalError(RuntimeError):
    """Raised for unknown ids or invalid state transitions."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def arguments_digest(tool: str, arguments: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"tool": tool, "arguments": arguments},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class Approval:
    approval_id: str
    run_id: str
    conversation_id: str
    tool: str
    arguments: dict[str, Any]
    arguments_digest: str
    rule: str
    reason: str
    status: str = "pending"  # pending | approved | declined | executed
    created_at: str = ""
    decided_at: str | None = None
    decided_by: str | None = None
    note: str | None = None
    executed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Approval":
        known = {field: data[field] for field in cls.__dataclass_fields__ if field in data}
        return cls(**known)


class ApprovalStore:
    """A tiny JSON-file backed approval queue."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._items: dict[str, Approval] = {}
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        raw = json.loads(self.path.read_text(encoding="utf-8") or "{}")
        self._items = {key: Approval.from_dict(value) for key, value in raw.items()}

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps({key: item.to_dict() for key, item in self._items.items()}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        tmp.replace(self.path)

    def create(
        self,
        *,
        run_id: str,
        conversation_id: str,
        tool: str,
        arguments: dict[str, Any],
        rule: str,
        reason: str,
        now: str | None = None,
    ) -> Approval:
        digest = arguments_digest(tool, arguments)
        approval_id = "apl_" + hashlib.sha256(f"{run_id}|{digest}".encode("utf-8")).hexdigest()[:10]
        existing = self._items.get(approval_id)
        if existing is not None:
            return existing
        approval = Approval(
            approval_id=approval_id,
            run_id=run_id,
            conversation_id=conversation_id,
            tool=tool,
            arguments=arguments,
            arguments_digest=digest,
            rule=rule,
            reason=reason,
            status="pending",
            created_at=now or _now(),
        )
        self._items[approval_id] = approval
        self._save()
        return approval

    def get(self, approval_id: str) -> Approval | None:
        return self._items.get(approval_id)

    def require(self, approval_id: str) -> Approval:
        approval = self.get(approval_id)
        if approval is None:
            raise ApprovalError(f"unknown approval id: {approval_id}")
        return approval

    def approve(self, approval_id: str, *, by: str, note: str = "", now: str | None = None) -> Approval:
        return self._decide(approval_id, "approved", by=by, note=note, now=now)

    def decline(self, approval_id: str, *, by: str, note: str = "", now: str | None = None) -> Approval:
        return self._decide(approval_id, "declined", by=by, note=note, now=now)

    def _decide(self, approval_id: str, status: str, *, by: str, note: str, now: str | None) -> Approval:
        approval = self.require(approval_id)
        if approval.status != "pending":
            raise ApprovalError(f"approval {approval_id} is already {approval.status}")
        if not by or not by.strip():
            raise ApprovalError("an approver name is required")
        approval.status = status
        approval.decided_at = now or _now()
        approval.decided_by = by.strip()
        approval.note = note.strip() or None
        self._save()
        return approval

    def mark_executed(self, approval_id: str, *, now: str | None = None) -> Approval:
        approval = self.require(approval_id)
        if approval.status != "approved":
            raise ApprovalError(f"approval {approval_id} is {approval.status}, not approved")
        approval.status = "executed"
        approval.executed_at = now or _now()
        self._save()
        return approval

    def list_pending(self) -> list[Approval]:
        return [item for item in self._items.values() if item.status == "pending"]

    def all(self) -> list[Approval]:
        return list(self._items.values())
