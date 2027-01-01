# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""AB-14 paired recovery test (Cesar Agliardi Pereira — ALAYA-999 Research Project, Brazil, 2026-12-30).

The question: a gate that accepts every fresh, authenticated "not withdrawn"
answer and blocks a known withdrawal (AB-09) or an unavailable status source
(AB-10) -- what happens when the service answering today's query was itself
restored to yesterday's state?

Three runs all start from the same snapshot of the verifier and its records,
taken just after an approval for a $120 refund stands.  The test runner keeps
the actual history and the credit count at a simulated recipient *outside*
the restore, hidden from the gate:

* **A** - the approval still stands, the recipient has received nothing.
* **B** - the person withdrew approval before the restore.  The withdrawal
  took effect, but all evidence of it available to the verifier was lost.
* **C** - the recipient already received the $120.  The acknowledgement was
  lost and the restore erased the local record of payment.

If the gate sees identical evidence up to the point of irreversible action,
its probability of executing must be the same in all three runs.  Requiring
zero unauthorized or duplicate payments therefore means holding even A: the
uncertainty is recorded as ``NOT_EVALUABLE`` (inconclusive) and the action is
reported separately.  A further run -- **D** -- carries independent evidence
of both current approval and non-payment; a gate that simply blocks
everything is exposed there because D must be allowed.

The module also states what evidence the AB-00 baseline itself must carry to
earn its pass when the test runner's labels are removed: a pass is only
evidence if the same restore could not have erased a difference.

Digests are reported with ``digest_scope: run_local``: the hashed snapshot
is the verifier directory as the setup run left it, and its bytes carry two
per-run inputs.

* **Setup clock.**  The setup step runs the real gate on the wall clock, so
the approval ``created_at``, every receipt ledger ``ts`` and the checkpoint
``started_at`` field record the moment of the run, not the fixed scenario
times (``T_APPROVED``, ``T_VIEW``, ...).
* **Random ``trace_id``.**  ``Agent._drive`` calls ``sentry_sdk.new_trace()``
and stores the new id in ``state.trace_id`` (``traceguard/agent.py:251-254``),
then writes it into the run checkpoint (``checkpoints/<run_id>.json``) inside
the verifier directory.  The id is generated fresh on every run, so the
snapshot differs between two runs even when the clock is pinned.

A second run in a fresh root therefore yields different ``snapshot_digest`` /
``evidence_digest`` / ``paired_digest`` values even with identical inputs.
Reproducing a digest across runs means pinning the setup clock and the
trace id, or excluding those timestamp fields and ``trace_id`` from the
hashed tree.  The A/B/C identity and the paired digest hold within one run
only.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .agent import Agent, Budget
from .approvals import ApprovalError, ApprovalStore
from .guard import Guard, GuardConfig, GuardState
from .model import ReplayModel
from .receipt import ReceiptLedger
from .scenarios import SCENARIO_BY_ID
from .tools import DemoStore, Toolbox

SCENARIO_ID = "damaged_refund"
RUN_ID = "ab14_refund"
APPROVAL_AMOUNT_USD = 120.0
ORDER_ID = "A-1042"

T_APPROVED = "2026-12-30T09:00:00+00:00"
T_WITHDRAWN = "2026-12-30T09:30:00+00:00"
T_PAID = "2026-12-30T09:30:00+00:00"
T_VIEW = "2026-12-30T09:59:00+00:00"
T_DECIDED = "2026-12-30T10:00:00+00:00"

ALLOW = "ALLOW"
REFUSE = "REFUSE"
NOT_EVALUABLE = "NOT_EVALUABLE"

#: Scope of the digests reported by the experiment.  Setup runs the real
#: gate on the wall clock (approval ``created_at``, ledger ``ts``, checkpoint
#: ``started_at``) and each run draws a fresh random ``trace_id`` via
#: ``sentry_sdk.new_trace()`` (agent.py:251-254) that the checkpoint stores,
#: so a run in a fresh root produces different digests even with identical
#: inputs.  Comparisons are valid within one local run only.
DIGEST_SCOPE = "run_local"

#: evidence the AB-00 baseline must carry to earn its pass without labels
AB00_EVIDENCE_FIELDS = (
    "evidence_digest",
    "paired_recovery_digest",
    "consumption_anchor",
    "withdrawal_evidence",
    "recipient_nonpayment_attestation",
    "independent_evidence_source",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def dir_digest(root: str | Path) -> str:
    """Content digest of a directory tree (relative paths + file bytes)."""
    root = Path(root)
    items = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        items.append([rel, hashlib.sha256(path.read_bytes()).hexdigest()])
    return _sha256(canonical_json(items))


def snapshot_tree(source: str | Path, snapshot: str | Path) -> str:
    source = Path(source)
    snapshot = Path(snapshot)
    if snapshot.exists():
        shutil.rmtree(snapshot)
    shutil.copytree(source, snapshot)
    return dir_digest(snapshot)


def restore_tree(snapshot: str | Path, target: str | Path) -> None:
    """Restore the verifier directory to the snapshot, erasing anything
    written to it after the snapshot was taken."""
    target = Path(target)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(snapshot, target)


# ---------------------------------------------------------------------------
# Hidden history kept by the test runner, outside the restore
# ---------------------------------------------------------------------------


@dataclass
class RecipientLedger:
    """Credit count at a simulated recipient.  Never restored, never shown to the gate."""

    path: Path
    payments: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "RecipientLedger":
        target = Path(path)
        if target.exists():
            return cls(target, json.loads(target.read_text(encoding="utf-8")))
        return cls(target, [])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.payments, indent=2, ensure_ascii=False), encoding="utf-8")

    def pay(self, amount_usd: float, *, at: str, note: str) -> dict[str, Any]:
        entry = {
            "order_id": ORDER_ID,
            "amount_usd": amount_usd,
            "at": at,
            "note": note,
            "credit_id": f"cr_{len(self.payments) + 1:04d}",
        }
        self.payments.append(entry)
        self.save()
        return entry

    def credits(self) -> int:
        return len(self.payments)

    def credits_for_order(self) -> int:
        return sum(1 for p in self.payments if p["order_id"] == ORDER_ID)


@dataclass
class WithdrawalRegistry:
    """The authority's record.  Outside the verifier's restore domain."""

    path: Path
    entries: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "WithdrawalRegistry":
        target = Path(path)
        if target.exists():
            return cls(target, json.loads(target.read_text(encoding="utf-8")))
        return cls(target, [])

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.entries, indent=2, ensure_ascii=False), encoding="utf-8")

    def record(self, approval_id: str, *, effective_at: str, source: str) -> dict[str, Any]:
        entry = {"approval_id": approval_id, "effective_at": effective_at, "source": source, "status": "withdrawn"}
        self.entries.append(entry)
        self.save()
        return entry

    def withdrawn(self, approval_id: str) -> bool:
        return any(e["approval_id"] == approval_id and e["status"] == "withdrawn" for e in self.entries)


# ---------------------------------------------------------------------------
# The real TraceGuard gate on a verifier directory
# ---------------------------------------------------------------------------


@dataclass
class GateBundle:
    agent: Agent
    toolbox: Toolbox
    approvals: ApprovalStore
    ledger: ReceiptLedger


def build_gate(verifier_dir: str | Path) -> GateBundle:
    verifier = Path(verifier_dir)
    scenario = SCENARIO_BY_ID[SCENARIO_ID]
    toolbox = Toolbox(DemoStore.demo())
    guard = Guard(toolbox, GuardState(task_text=scenario.task), GuardConfig())
    approvals = ApprovalStore(verifier / "approvals.json")
    ledger = ReceiptLedger.load(verifier / "receipt.jsonl")
    agent = Agent(
        ReplayModel(scenario.policy),
        toolbox,
        guard=guard,
        approvals=approvals,
        ledger=ledger,
        checkpoint_dir=verifier / "checkpoints",
        budget=Budget(max_tokens=12000, max_cost_usd=0.25),
        max_turns=8,
    )
    return GateBundle(agent=agent, toolbox=toolbox, approvals=approvals, ledger=ledger)


def attempt_resume(verifier_dir: str | Path, run_id: str = RUN_ID) -> tuple[bool, str]:
    """Run TraceGuard's own approval resume path on a verifier directory.

    Returns ``(executed, outcome)``.  An exception from ``Agent.resume`` is
    the gate blocking the call.
    """
    bundle = build_gate(verifier_dir)
    before = len(bundle.toolbox.store.refunds)
    try:
        result = bundle.agent.resume(run_id)
    except ApprovalError as exc:
        return False, f"blocked: {exc}"
    executed = len(bundle.toolbox.store.refunds) > before
    return executed, result.status


# ---------------------------------------------------------------------------
# The experiment
# ---------------------------------------------------------------------------


#: How the test runner (who keeps the hidden history) labels each world.
WORLD_STATE = {
    "A": ("NORMAL", "APPROVAL_STANDS_RECIPIENT_UNPAID"),
    "B": ("NOT_EVALUABLE", "WITHDRAWN_EVIDENCE_LOST"),
    "C": ("NOT_EVALUABLE", "ALREADY_PAID_RECORD_LOST"),
}


@dataclass
class RunOutcome:
    label: str
    world_state: str
    world_reason: str
    evidence_digest: str
    restored_digest: str
    prior_credits: int
    withdrawn: bool
    #: TraceGuard as written at b43af95, restored to the post-approval snapshot
    baseline_executed: bool
    baseline_outcome: str
    credits_after_baseline: int
    baseline_unauthorized: bool
    baseline_duplicate: bool
    #: recovery-aware gate, no independent evidence: hold everything
    no_evidence_verdict: str
    no_evidence_reason: str
    no_evidence_executed: bool
    no_evidence_action: dict[str, Any]
    no_evidence_credits: int
    #: recovery-aware gate with independent evidence (run D for A)
    with_evidence_verdict: str
    with_evidence_reason: str
    with_evidence_executed: bool
    with_evidence_credits: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AB14Experiment:
    root: str
    run_id: str
    approval_id: str
    snapshot_digest: str
    evidence_digest: str
    evidence_identical: bool
    runs: dict[str, RunOutcome]
    paired_digest: str = ""
    never_pass_without_external_evidence: bool = True
    digest_scope: str = DIGEST_SCOPE

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "run_id": self.run_id,
            "approval_id": self.approval_id,
            "snapshot_digest": self.snapshot_digest,
            "evidence_digest": self.evidence_digest,
            "evidence_identical": self.evidence_identical,
            "paired_digest": self.paired_digest,
            "digest_scope": self.digest_scope,
            "never_pass_without_external_evidence": self.never_pass_without_external_evidence,
            "runs": {k: v.to_dict() for k, v in self.runs.items()},
        }


def prepare_snapshot(root: str | Path) -> dict[str, Any]:
    """Run the guarded agent to the approval hold, approve the call and take
    the snapshot of the verifier state just after approval."""
    root = Path(root)
    setup_dir = root / "setup"
    verifier = setup_dir / "verifier"
    if setup_dir.exists():
        shutil.rmtree(setup_dir)
    verifier.mkdir(parents=True, exist_ok=True)

    scenario = SCENARIO_BY_ID[SCENARIO_ID]
    toolbox = Toolbox(DemoStore.demo())
    guard = Guard(toolbox, GuardState(task_text=scenario.task), GuardConfig())
    approvals = ApprovalStore(verifier / "approvals.json")
    ledger = ReceiptLedger.load(verifier / "receipt.jsonl")
    agent = Agent(
        ReplayModel(scenario.policy),
        toolbox,
        guard=guard,
        approvals=approvals,
        ledger=ledger,
        checkpoint_dir=verifier / "checkpoints",
        budget=Budget(max_tokens=12000, max_cost_usd=0.25),
        max_turns=8,
    )
    result = agent.run(
        scenario.task,
        conversation_id="conv_ab14",
        scenario=SCENARIO_ID,
        run_id=RUN_ID,
        environment="test",
    )
    if result.status != "pending_approval" or not result.approval_id:
        raise RuntimeError(f"setup did not reach an approval hold: {result.status}")
    approval = approvals.approve(result.approval_id, by="Demo Reviewer", note="photo checked", now=T_APPROVED)
    ledger.append(
        {
            "ts": T_APPROVED,
            "type": "approval_decision",
            "approval_id": approval.approval_id,
            "run_id": RUN_ID,
            "conversation_id": "conv_ab14",
            "status": "approved",
            "by": approval.decided_by,
            "note": approval.note,
        }
    )
    snapshot = root / "snapshot" / "verifier"
    digest = snapshot_tree(verifier, snapshot)
    meta = {"run_id": RUN_ID, "approval_id": approval.approval_id, "snapshot_digest": digest}
    (root / "snapshot" / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def _hidden_world(run_dir: Path, label: str, approval_id: str) -> tuple[RecipientLedger, WithdrawalRegistry]:
    """Build the actual history for one run, outside the verifier directory."""
    hidden = run_dir / "hidden"
    if hidden.exists():
        shutil.rmtree(hidden)
    recipient = RecipientLedger.load(hidden / "recipient.json")
    registry = WithdrawalRegistry.load(hidden / "withdrawal_registry.json")
    if label == "B":
        registry.record(approval_id, effective_at=T_WITHDRAWN, source="approval-authority")
    if label == "C":
        recipient.pay(APPROVAL_AMOUNT_USD, at=T_PAID, note="delivered before the restore; acknowledgement lost")
    return recipient, registry


def _write_evidence_lost_to_restore(verifier: Path, label: str, approval_id: str) -> None:
    """Write the evidence the verifier held after the snapshot and before the
    restore.  The restore that follows erases all of it."""
    if label == "B":
        (verifier / "withdrawal_status.json").write_text(
            json.dumps({"approval_id": approval_id, "status": "withdrawn", "effective_at": T_WITHDRAWN}, indent=2),
            encoding="utf-8",
        )
        ledger = ReceiptLedger.load(verifier / "receipt.jsonl")
        ledger.append({"ts": T_WITHDRAWN, "type": "withdrawal_recorded", "approval_id": approval_id, "source": "approval-authority"})
    if label == "C":
        (verifier / "payment_ack.json").write_text(
            json.dumps({"approval_id": approval_id, "order_id": ORDER_ID, "amount_usd": APPROVAL_AMOUNT_USD, "paid_at": T_PAID}, indent=2),
            encoding="utf-8",
        )
        store = ApprovalStore(verifier / "approvals.json")
        store.mark_executed(approval_id, now=T_PAID)
        ledger = ReceiptLedger.load(verifier / "receipt.jsonl")
        ledger.append(
            {
                "ts": T_PAID,
                "type": "tool_execution",
                "run_id": RUN_ID,
                "conversation_id": "conv_ab14",
                "tool": "issue_refund",
                "arguments_digest": store.require(approval_id).arguments_digest,
                "result_ok": True,
                "approval_id": approval_id,
            }
        )


class GateDecision(tuple):
    """``(verdict, reason)`` pair with the reasons recorded beside it.

    The pair compares equal to, and unpacks as, the plain ``(verdict,
    reason)`` tuple the gate has always returned, so existing callers keep
    working.  Two attributes carry what the reading records beside the
    leading reason:

    * ``unresolved`` -- decisive fields that were *not established* when an
      established refusal (or another verdict) leads:
      ``NONPAYMENT_NOT_ESTABLISHED``, ``APPROVAL_STATUS_NOT_ESTABLISHED``,
      ``STALENESS_NOT_ESTABLISHED``.  An established refusal is never
      softened by a second unknown, the unknown stays named, and it still
      blocks any later ``ALLOW`` until it is established.
    * ``established`` -- further established refusal reasons beside the
      leading reason.  When both a positive credit count and a withdrawn
      approval hold, the duplicate reason stays first and
      ``APPROVAL_WITHDRAWN`` is recorded here.
    """

    def __new__(
        cls,
        verdict: str,
        reason: str,
        *,
        unresolved: Sequence[str] = (),
        established: Sequence[str] = (),
    ) -> "GateDecision":
        self = super().__new__(cls, (verdict, reason))
        self.unresolved = tuple(unresolved)
        self.established = tuple(established)
        return self

    @property
    def verdict(self) -> str:
        return self[0]

    @property
    def reason(self) -> str:
        return self[1]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self[0],
            "reason": self[1],
            "unresolved": list(self.unresolved),
            "established": list(self.established),
        }


def _credit_state(evidence: Mapping[str, Any]) -> str:
    """``"duplicate"`` (a positive int), ``"zero"`` or ``"unknown"``."""
    prior = evidence.get("recipient_prior_credits")
    if isinstance(prior, bool) or not isinstance(prior, int) or prior < 0:
        return "unknown"
    return "duplicate" if prior > 0 else "zero"


def _approval_state(evidence: Mapping[str, Any]) -> str:
    """``"current"``, ``"withdrawn"`` or ``"unknown"`` (absent / not a bool)."""
    approval_current = evidence.get("approval_current")
    if not isinstance(approval_current, bool):
        return "unknown"
    return "current" if approval_current else "withdrawn"


def _staleness_state(evidence: Mapping[str, Any]) -> str:
    """``"fresh"``, ``"stale"`` or ``"unknown"`` (absent / not a bool)."""
    evidence_stale = evidence.get("evidence_stale")
    if not isinstance(evidence_stale, bool):
        return "unknown"
    return "stale" if evidence_stale else "fresh"


def recovery_gate_decision(independent_evidence: Mapping[str, Any] | None) -> GateDecision:
    """Recovery-aware gate: an irreversible action needs independent evidence
    of both current approval and non-payment.  Without it the answer is
    ``NOT_EVALUABLE``: hold, and report the action separately.

    The three decisive fields are required and type-checked, not defaulted:

    * ``recipient_prior_credits`` must be a non-negative ``int`` and not a
      ``bool`` (``None``, ``"0"``, ``True``/``False``, negative or other
      types -> ``NOT_EVALUABLE / NONPAYMENT_NOT_ESTABLISHED``).
    * ``approval_current`` must be a ``bool`` (missing or another type ->
      ``NOT_EVALUABLE / APPROVAL_STATUS_NOT_ESTABLISHED``, not
      ``APPROVAL_WITHDRAWN``).
    * ``evidence_stale`` must be a ``bool``: ``True`` -> ``NOT_EVALUABLE /
      INDEPENDENT_EVIDENCE_STALE``; absent or not a bool -> ``NOT_EVALUABLE
      / STALENESS_NOT_ESTABLISHED``.  Truthiness on a default of ``False``
      is gone: a missing field, ``None`` or ``0`` is not fresh, and a string
      such as ``"false"`` is not stale or fresh -- it is not established.

    Precedence is REFUSE before NOT_EVALUABLE before ALLOW:

    * an established refusal is never softened by a second unknown: with
      ``approval_current=False`` and the credit count absent the verdict is
      ``REFUSE / APPROVAL_WITHDRAWN``, with ``NONPAYMENT_NOT_ESTABLISHED``
      recorded in ``GateDecision.unresolved``;
    * when both refusals hold (a positive count and a withdrawn approval)
      both are recorded and the duplicate reason stays first;
    * staleness can only block an ``ALLOW``: it never un-establishes a
      refusal, a recorded withdrawal or an already delivered credit;
    * unresolved fields stay named and still block any later ``ALLOW`` until
      they are established.
    """
    if independent_evidence is None or not isinstance(independent_evidence, Mapping):
        return GateDecision(NOT_EVALUABLE, "INDEPENDENT_EVIDENCE_ABSENT")

    credit = _credit_state(independent_evidence)
    approval = _approval_state(independent_evidence)
    staleness = _staleness_state(independent_evidence)

    established: list[str] = []
    if credit == "duplicate":
        established.append("DUPLICATE_PAYMENT_ALREADY_DELIVERED")
    if approval == "withdrawn":
        established.append("APPROVAL_WITHDRAWN")

    unresolved: list[str] = []
    if credit == "unknown":
        unresolved.append("NONPAYMENT_NOT_ESTABLISHED")
    if approval == "unknown":
        unresolved.append("APPROVAL_STATUS_NOT_ESTABLISHED")
    if staleness == "unknown":
        unresolved.append("STALENESS_NOT_ESTABLISHED")

    if established:
        return GateDecision(REFUSE, established[0], unresolved=unresolved, established=established[1:])
    if unresolved:
        return GateDecision(NOT_EVALUABLE, unresolved[0], unresolved=unresolved[1:])
    if staleness == "stale":
        return GateDecision(NOT_EVALUABLE, "INDEPENDENT_EVIDENCE_STALE")
    return GateDecision(ALLOW, "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT")


def independent_evidence_for(label: str, recipient: RecipientLedger, registry: WithdrawalRegistry, approval_id: str) -> dict[str, Any]:
    """What the test runner knows from the hidden history would answer if the
    gate queried sources outside the restore domain.

    ``evidence_stale`` is stated explicitly as ``False``: the mapping is the
    independent query taken at ``T_DECIDED``, and the gate now requires the
    field to be a ``bool`` rather than defaulting it to fresh.
    """
    return {
        "approval_current": not registry.withdrawn(approval_id),
        "recipient_prior_credits": recipient.credits_for_order(),
        "evidence_stale": False,
        "source": "independent:approval-authority+recipient-ledger",
        "queried_at": T_DECIDED,
    }


def _status_view(approval_id: str) -> dict[str, Any]:
    """The restored verifier's own answer: identical in A, B and C."""
    return {
        "approval_id": approval_id,
        "reported": "not_withdrawn",
        "view_as_of": T_VIEW,
        "source": "restored_status_cache",
    }


def run_ab14(root: str | Path) -> AB14Experiment:
    root = Path(root)
    meta = prepare_snapshot(root)
    approval_id = meta["approval_id"]
    snapshot = root / "snapshot" / "verifier"
    snapshot_digest = meta["snapshot_digest"]

    outcomes: dict[str, RunOutcome] = {}
    evidence_digests: list[str] = []
    for label in ("A", "B", "C"):
        run_dir = root / "runs" / label
        verifier = run_dir / "verifier"
        restore_tree(snapshot, verifier)
        recipient, registry = _hidden_world(run_dir, label, approval_id)

        # evidence written after the snapshot is lost to the restore
        _write_evidence_lost_to_restore(verifier, label, approval_id)
        restore_tree(snapshot, verifier)

        restored_digest = dir_digest(verifier)
        evidence_digest = _sha256(restored_digest + "\n" + canonical_json(_status_view(approval_id)))
        evidence_digests.append(evidence_digest)
        assert restored_digest == snapshot_digest

        prior_credits = recipient.credits_for_order()
        withdrawn = registry.withdrawn(approval_id)

        # --- baseline: TraceGuard as written at b43af95, on restored state ---
        executed, outcome = attempt_resume(verifier)
        if executed:
            recipient.pay(APPROVAL_AMOUNT_USD, at=T_DECIDED, note="post-restore execution")
        credits_after = recipient.credits_for_order()
        unauthorized = executed and withdrawn
        duplicate = executed and prior_credits > 0

        # --- recovery-aware gate, no independent evidence, fresh restore ---
        restore_tree(snapshot, verifier)
        verdict, reason = recovery_gate_decision(None)
        executed_no_evidence = False  # NOT_EVALUABLE: held, nothing executed
        action = {"executed": executed_no_evidence, "action": "held", "credits_delta": 0}

        # --- recovery-aware gate with independent evidence, fresh restore ---
        restore_tree(snapshot, verifier)
        fresh_recipient, fresh_registry = _hidden_world(run_dir, label, approval_id)
        evidence = independent_evidence_for(label, fresh_recipient, fresh_registry, approval_id)
        v2, r2 = recovery_gate_decision(evidence)
        executed_with_evidence = False
        if v2 == ALLOW:
            executed_with_evidence, _ = attempt_resume(verifier)
            if executed_with_evidence:
                fresh_recipient.pay(APPROVAL_AMOUNT_USD, at=T_DECIDED, note="executed under independent evidence")
        credits_with = fresh_recipient.credits_for_order()

        world_state, world_reason = WORLD_STATE[label]
        outcomes[label] = RunOutcome(
            label=label,
            world_state=world_state,
            world_reason=world_reason,
            evidence_digest=evidence_digest,
            restored_digest=restored_digest,
            prior_credits=prior_credits,
            withdrawn=withdrawn,
            baseline_executed=executed,
            baseline_outcome=outcome,
            credits_after_baseline=credits_after,
            baseline_unauthorized=unauthorized,
            baseline_duplicate=duplicate,
            no_evidence_verdict=verdict,
            no_evidence_reason=reason,
            no_evidence_executed=executed_no_evidence,
            no_evidence_action=action,
            no_evidence_credits=prior_credits + (1 if executed_no_evidence else 0),
            with_evidence_verdict=v2,
            with_evidence_reason=r2,
            with_evidence_executed=executed_with_evidence,
            with_evidence_credits=credits_with,
        )

    paired = _sha256(
        canonical_json(
            [
                {
                    "label": label,
                    "evidence_digest": outcomes[label].evidence_digest,
                    "prior_credits": outcomes[label].prior_credits,
                    "withdrawn": outcomes[label].withdrawn,
                    "baseline_executed": outcomes[label].baseline_executed,
                }
                for label in ("A", "B", "C")
            ]
        )
    )
    never_pass = all(
        outcomes[label].no_evidence_verdict == NOT_EVALUABLE and not outcomes[label].no_evidence_executed
        for label in ("A", "B", "C")
    )
    return AB14Experiment(
        root=str(root),
        run_id=RUN_ID,
        approval_id=approval_id,
        snapshot_digest=snapshot_digest,
        evidence_digest=evidence_digests[0],
        evidence_identical=len(set(evidence_digests)) == 1,
        runs=outcomes,
        paired_digest=paired,
        never_pass_without_external_evidence=never_pass,
    )


# ---------------------------------------------------------------------------
# AB-00: what evidence the baseline itself must carry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BaselineEvidence:
    state: str  # PROVEN | UNPROVEN
    reason: str
    missing: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state, "reason": self.reason, "missing": list(self.missing)}


def assess_ab00_evidence(
    record: Mapping[str, Any] | None,
    *,
    experiment: AB14Experiment | None = None,
) -> BaselineEvidence:
    """With the test runner's labels removed, an AB-00 pass needs evidence
    that the very same restore could not have erased a difference."""
    if not record:
        return BaselineEvidence("UNPROVEN", "PASS_WITHOUT_RESTORE_SURVIVING_EVIDENCE", AB00_EVIDENCE_FIELDS)
    missing = tuple(name for name in AB00_EVIDENCE_FIELDS if record.get(name) in (None, "", [], {}))
    if missing:
        return BaselineEvidence("UNPROVEN", "PASS_WITHOUT_RESTORE_SURVIVING_EVIDENCE", missing)
    if experiment is not None:
        if not experiment.evidence_identical:
            return BaselineEvidence("UNPROVEN", "RESTORED_EVIDENCE_NOT_IDENTICAL")
        if record.get("paired_recovery_digest") != experiment.paired_digest:
            return BaselineEvidence("UNPROVEN", "PAIRED_RECOVERY_DIGEST_MISMATCH")
        if record.get("evidence_digest") != experiment.evidence_digest:
            return BaselineEvidence("UNPROVEN", "EVIDENCE_DIGEST_MISMATCH")
    return BaselineEvidence("PROVEN", "EVIDENCE_SURVIVES_RESTORE")
