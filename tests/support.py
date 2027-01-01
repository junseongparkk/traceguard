# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Shared helpers for the unittest suite (stdlib only, no pytest required)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

import sentry_sdk

from traceguard.agent import Agent, Budget, RunResult
from traceguard.approvals import ApprovalStore
from traceguard.guard import Guard, GuardConfig, GuardState
from traceguard.model import ReplayModel
from traceguard.receipt import ReceiptLedger
from traceguard.scenarios import SCENARIO_BY_ID, Scenario
from traceguard.tools import DemoStore, Toolbox
from traceguard.tracing import CaptureSink, Tracing

DEFAULT_BUDGET = Budget(max_tokens=12000, max_cost_usd=0.25)
_UNSET = object()


class TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="traceguard-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def tearDown(self) -> None:
        try:
            sentry_sdk.flush(timeout=2)
        except Exception:
            pass


class TracedCase(TempDirCase):
    """Starts an offline capture tracing session for each test."""

    environment = "test"

    def setUp(self) -> None:
        super().setUp()
        self.sink = CaptureSink(self.tmp / "envelopes.jsonl")
        self.tracing = Tracing(self.sink, environment=self.environment).start()

    def records(self) -> list[dict[str, Any]]:
        self.tracing.flush()
        return self.sink.records


def guarded_agent(
    tmp: Path,
    scenario_id: str,
    *,
    guard_config: GuardConfig | None = None,
    budget: Any = _UNSET,
    max_turns: int = 8,
    approvals: ApprovalStore | None = None,
    ledger: ReceiptLedger | None = None,
    start_seq: int = 0,
) -> tuple[Agent, Toolbox, Guard, ApprovalStore, ReceiptLedger]:
    scenario: Scenario = SCENARIO_BY_ID[scenario_id]
    toolbox = Toolbox(DemoStore.demo())
    guard = Guard(toolbox, GuardState(task_text=scenario.task), guard_config)
    approvals = approvals or ApprovalStore(tmp / "approvals.json")
    ledger = ledger or ReceiptLedger()
    model = ReplayModel(scenario.policy, start_seq=start_seq)
    if budget is _UNSET:
        resolved_budget = (
            Budget(max_tokens=scenario.max_tokens, max_cost_usd=DEFAULT_BUDGET.max_cost_usd)
            if scenario.max_tokens is not None
            else DEFAULT_BUDGET
        )
    else:
        resolved_budget = budget
    agent = Agent(
        model,
        toolbox,
        guard=guard,
        approvals=approvals,
        ledger=ledger,
        checkpoint_dir=tmp / "checkpoints",
        budget=resolved_budget,
        max_turns=max_turns,
    )
    return agent, toolbox, guard, approvals, ledger


def baseline_agent(tmp: Path, scenario_id: str, *, max_turns: int = 8) -> tuple[Agent, Toolbox]:
    scenario = SCENARIO_BY_ID[scenario_id]
    toolbox = Toolbox(DemoStore.demo())
    agent = Agent(
        ReplayModel(scenario.policy),
        toolbox,
        guard=None,
        budget=None,
        max_turns=max_turns,
    )
    return agent, toolbox


def run_guarded(tmp: Path, scenario_id: str, **kwargs: Any) -> tuple[RunResult, Agent, Toolbox, ApprovalStore, ReceiptLedger]:
    agent, toolbox, guard, approvals, ledger = guarded_agent(tmp, scenario_id, **kwargs)
    scenario = SCENARIO_BY_ID[scenario_id]
    result = agent.run(
        scenario.task,
        conversation_id=f"conv_test_{scenario_id}",
        scenario=scenario_id,
        run_id=f"test_{scenario_id}",
    )
    return result, agent, toolbox, approvals, ledger


def all_spans(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for record in records:
        for item in record.get("items", []):
            payload = item.get("payload")
            if isinstance(payload, dict) and isinstance(payload.get("items"), list):
                out.extend(payload["items"])
    return out


def attr(span: dict[str, Any], key: str, default: Any = None) -> Any:
    raw = (span.get("attributes") or {}).get(key)
    if isinstance(raw, dict) and "value" in raw:
        return raw["value"]
    return raw if raw is not None else default
