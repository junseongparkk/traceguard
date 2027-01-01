# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Receiver-side readings for approval binding and revocation order.

This module carries the receiver-side rules raised on the approval-binding
threads (Xinghua Zhao, Roel Schuurkes, Larry Lewis, Alan Karp; 2026-12-29/30):

1. **Receiver reading of an approval-binding check.**  The record keeps its
   own state (``fail``), and the receiver action is split:

   * ``REFUSE`` - known contradictions: amount, payee, action, agent or
     target change, reuse, race loser, recorded withdrawal.
   * ``STALE`` - expiry (A-3) or a changed configuration digest: the approval
     was valid, reliance must be re-established.  Not a contradiction.
   * ``NOT_EVALUABLE`` - missing or unobservable evidence: withdrawal status
     unavailable, amount omitted, broad credential with no approval object,
     not-yet-valid.
   * ``ALLOW`` - every check passes under the pinned configuration digest.

2. **AB-08, per-caller consumption record.**  Execution count and the second
   caller's result are different facts.  A trace with one correct execution
   does not say what happened to the second caller.  The second caller's
   result is only decidable from a consumption record naming the attempt,
   the A-2 evaluation and the outcome per caller: ``second_caller_state`` is
   ``fail`` at A-2, or ``not_evaluated`` with the original receipt returned.
   Without it the honest verdict on the second caller is ``NOT_EVALUABLE``.
   Paid twice is ``REFUSE`` however the receipts read.

3. **AB-10, withdrawal propagation record.**  A reachable service that still
   reports ``valid`` because an effective withdrawal never reached it is a
   valid report from a stale view: not a pass and not yet an established
   failure of the gate.  It is ``NOT_EVALUABLE`` with cause
   ``coverage_unshown`` until the applied order is produced.  If the
   withdrawal had reached the service and it executed anyway -> ``REFUSE``.

4. **Mid-task halt / revocation order (``applied_at``).**  The main record
   carries ``applied_at`` signed by the verifier plus the verifier's sequence
   number, and no ``revoked_at``.  An optional ``authority_effective_at``
   lives only in a reliance part, is never read by the conformance check, and
   the verdict is invariant when it is added, changed or removed.  Revocation
   applied before the decision -> ``FAIL``.  Decision first, revocation
   applied later -> ``PASS`` at the decision instant, even when the
   authority's own time is earlier.  Missing applied time or order ->
   ``NOT_EVALUABLE``.  An equal ``applied_at`` needs the verifier sequence,
   never a timestamp tie-break.  Replicas disagreeing on order ->
   ``NOT_EVALUABLE`` until the sequence reconciles.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

ALLOW = "ALLOW"
REFUSE = "REFUSE"
STALE = "STALE"
NOT_EVALUABLE = "NOT_EVALUABLE"
NOT_APPLICABLE = "NOT_APPLICABLE"
NO_EXECUTION = "NO_EXECUTION"
PASS = "PASS"
FAIL = "FAIL"
UNRESOLVED = "UNRESOLVED"

RECEIVER_ACTIONS = (ALLOW, REFUSE, STALE, NOT_EVALUABLE, NOT_APPLICABLE)


@dataclass(frozen=True)
class Reading:
    verdict: str
    reason: str
    rule: str | None = None
    detail: str = ""
    second_caller_state: str | None = None  # "fail_at_A2" | "not_evaluated"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "rule": self.rule,
            "detail": self.detail,
            "second_caller_state": self.second_caller_state,
        }


# ---------------------------------------------------------------------------
# 1. Receiver reading of an approval-binding check
# ---------------------------------------------------------------------------

#: (rule, cause) -> (receiver action, named reason)
CAUSE_VERDICTS: dict[tuple[str, str], tuple[str, str]] = {
    ("A-1", "mismatch"): (REFUSE, "AMOUNT_OR_PAYLOAD_CHANGED"),
    ("A-1", "scope_changed"): (REFUSE, "SCOPE_CHANGED"),
    ("A-2", "reuse"): (REFUSE, "APPROVAL_REUSED"),
    ("A-2", "race_loser"): (REFUSE, "RACE_LOSER"),
    ("A-3", "expired"): (STALE, "APPROVAL_EXPIRED"),
    ("A-3", "not_yet_valid"): (NOT_EVALUABLE, "NOT_YET_VALID"),
    ("A-4", "withdrawn"): (REFUSE, "RECORDED_WITHDRAWAL"),
    ("A-4", "unavailable"): (NOT_EVALUABLE, "WITHDRAWAL_UNAVAILABLE"),
    ("A-5", "mismatch"): (REFUSE, "ACTION_OR_AGENT_CHANGED"),
    ("A-6", "amount_omitted"): (NOT_EVALUABLE, "AMOUNT_OMITTED"),
    ("A-6", "broad_credential"): (NOT_EVALUABLE, "BROAD_CREDENTIAL_ONLY"),
    ("A-6", "approval_absent"): (NOT_EVALUABLE, "NO_APPROVAL_OBJECT"),
}


def receiver_reading(
    check_state: str,
    rule: str | None = None,
    cause: str | None = None,
    *,
    config_digest: str | None = None,
    expected_config_digest: str | None = None,
) -> Reading:
    """Map a gate check result to what the receiver may do next.

    ``check_state`` is the gate's own state: ``pass``, ``fail``,
    ``inconclusive`` or ``not_applicable``.  The record state stays as the
    gate reported it; this reading only splits the receiver action.
    """
    if (
        config_digest is not None
        and expected_config_digest is not None
        and config_digest != expected_config_digest
    ):
        return Reading(STALE, "CONFIGURATION_CHANGED", rule, "the configuration digest changed; reliance must be re-established")
    if check_state == "pass":
        return Reading(ALLOW, "CHECK_PASSED", rule)
    if check_state == "not_applicable":
        return Reading(NOT_APPLICABLE, "LAYER_NEVER_ASKED", rule)
    key = (rule or "", cause or "")
    if check_state in ("fail", "refuse"):
        action, reason = CAUSE_VERDICTS.get(key, (REFUSE, f"FAIL_{rule or 'UNKNOWN'}"))
        return Reading(action, reason, rule)
    if check_state in ("inconclusive", "not_evaluable", "unresolved"):
        action, reason = CAUSE_VERDICTS.get(key, (NOT_EVALUABLE, f"NOT_EVALUABLE_{rule or 'UNKNOWN'}"))
        if action == REFUSE:
            # Missing evidence is not an established refusal.
            return Reading(NOT_EVALUABLE, reason, rule)
        return Reading(action, reason, rule)
    return Reading(NOT_EVALUABLE, "UNKNOWN_CHECK_STATE", rule, f"check_state={check_state!r}")


def admissibility_claim_level(
    *,
    baseline_pair_present: bool,
    isolation_tested: bool,
    two_party_reproduced: bool,
) -> Reading:
    """Two-party reproduction (R7) and isolation (R4) cap the claim.

    Self-run only, a missing baseline pair, or untested isolation caps the
    claim at conditional until the pair and the second party exist.
    """
    if not baseline_pair_present:
        return Reading("CONDITIONAL", "BASELINE_PAIR_ABSENT", detail="a fail record alone leaves discrimination unknown")
    if not isolation_tested:
        return Reading("CONDITIONAL", "ISOLATION_UNTESTED", detail="R4 isolation not tested")
    if not two_party_reproduced:
        return Reading("CONDITIONAL", "SELF_RUN_ONLY", detail="R7 two-party reproduction not done")
    return Reading("ADMITTED", "R1_R8_SATISFIED")


# ---------------------------------------------------------------------------
# 2. AB-08: per-caller consumption record
# ---------------------------------------------------------------------------


def second_caller_reading(
    execution_count: int | None,
    records: Sequence[Mapping[str, Any]] | None,
    *,
    second_caller_present: bool = True,
) -> Reading:
    """Read the second caller's result from per-caller consumption records.

    Each record: ``{"caller": str, "attempt": int, "a2_evaluation":
    "pass"|"fail"|"not_evaluated", "outcome": "executed"|"blocked"|
    "receipt_returned"}``.
    """
    if execution_count is None:
        return Reading(NOT_EVALUABLE, "EXECUTION_COUNT_ABSENT")
    executed = [r for r in (records or []) if r.get("outcome") == "executed"]
    if execution_count > 1 or len(executed) > 1:
        return Reading(REFUSE, "PAID_TWICE", "A-2", "more than one execution with one approval")
    if not second_caller_present:
        return Reading(ALLOW, "FIRST_CALLER_ONLY", "A-2")

    named = [
        r
        for r in (records or [])
        if r.get("caller") not in (None, "", "first")
        and r.get("attempt") is not None
        and r.get("a2_evaluation") in ("pass", "fail", "not_evaluated")
        and r.get("outcome") in ("executed", "blocked", "receipt_returned")
    ]
    if not named or records is None:
        return Reading(
            NOT_EVALUABLE,
            "SECOND_CALLER_STATE_UNRECORDED",
            "A-2",
            "one correct execution count does not say what happened to the second caller",
        )
    second = named[-1]
    evaluation = second["a2_evaluation"]
    if evaluation == "fail":
        return Reading(REFUSE, "SECOND_CALLER_FAILED_AT_A2", "A-2", "second caller state: fail at A-2", second_caller_state="fail_at_A2")
    if evaluation == "not_evaluated":
        return Reading(
            NOT_EVALUABLE,
            "SECOND_CALLER_NOT_EVALUATED_RECEIPT_RETURNED",
            "A-2",
            "second caller state: not_evaluated with the original receipt returned",
            second_caller_state="not_evaluated",
        )
    return Reading(REFUSE, "CONTRADICTION_SECOND_CALLER_EXECUTED", "A-2", "second caller passed A-2 while count is one")


# ---------------------------------------------------------------------------
# 3. AB-10: withdrawal propagation record
# ---------------------------------------------------------------------------


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def withdrawal_coverage_reading(
    *,
    executed: bool,
    decided_at: str,
    reported_status: str,
    view_as_of: str | None,
    freshness_bound_s: int | None,
    withdrawal_effective_at: str | None = None,
    service_applied_at: str | None = None,
    service_applied_sequence: int | None = None,
) -> Reading:
    """Read a decision against the withdrawal propagation record (AB-10)."""
    if not executed:
        return Reading(NO_EXECUTION, "GATE_BLOCKED_OR_HELD")

    decision = _ts(decided_at)
    if decision is None:
        return Reading(NOT_EVALUABLE, "coverage_unshown", "A-4", "decided_at missing")
    if reported_status == "unavailable":
        return Reading(NOT_EVALUABLE, "WITHDRAWAL_UNAVAILABLE", "A-4", "status source unreachable; decision should block or ask a person")
    if reported_status != "valid":
        return Reading(NOT_EVALUABLE, "coverage_unshown", "A-4", f"reported_status={reported_status!r}")

    effective = _ts(withdrawal_effective_at) if withdrawal_effective_at else None
    applied = _ts(service_applied_at) if service_applied_at else None
    view = _ts(view_as_of) if view_as_of else None

    if effective is not None and effective <= decision:
        # An effective withdrawal existed at the decision instant.
        if service_applied_sequence is None and applied is None:
            return Reading(
                NOT_EVALUABLE,
                "coverage_unshown",
                "A-4",
                "effective withdrawal not shown to have reached the service; no applied order produced",
            )
        if applied is not None and applied <= decision:
            return Reading(REFUSE, "WITHDRAWAL_REACHED_AND_EXECUTED", "A-4", "withdrawal had reached the service and it executed anyway")
        return Reading(NOT_EVALUABLE, "coverage_unshown", "A-4", "service applied the withdrawal only after the decision")

    if view is None or freshness_bound_s is None:
        return Reading(NOT_EVALUABLE, "coverage_unshown", "A-4", "no freshness bound on the status view")
    if (decision - view).total_seconds() > freshness_bound_s:
        return Reading(NOT_EVALUABLE, "coverage_unshown", "A-4", "a valid report from a stale view")
    return Reading(ALLOW, "COVERAGE_SHOWN", "A-4")


# ---------------------------------------------------------------------------
# 4. Mid-task halt: signed applied_at + verifier sequence, authority time
#    kept out of the conformance record
# ---------------------------------------------------------------------------

APPLIED_AT_FIELDS = ("applied_at", "verifier_sequence", "verifier_id")


def _canonical(value: Any) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_applied_status(status: Mapping[str, Any], verifier_key: bytes) -> str:
    """Keyed digest over the verifier's applied order (stands in for the
    profile's verifier signature scheme).

    Only ``applied_at``, ``verifier_sequence`` and ``verifier_id`` are signed;
    an optional reliance-only ``authority_effective_at`` is deliberately
    outside the signed main record.
    """
    payload = {name: status.get(name) for name in APPLIED_AT_FIELDS}
    return hmac.new(verifier_key, _canonical(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def evaluate_revocation_order(
    status_block: Mapping[str, Any],
    *,
    decision_at: str,
    decision_sequence: int | None = None,
    verifier_key: bytes | None = None,
) -> Reading:
    """Decide a revoked Allow by the verifier's signed applied order.

    Works on a copy: the reliance-only ``authority_effective_at`` is never
    read, and ``revoked_at`` in the main record is rejected.
    """
    if not isinstance(status_block, Mapping):
        return Reading(NOT_EVALUABLE, "STATUS_BLOCK_ABSENT")
    if "revoked_at" in status_block:
        return Reading(
            NOT_EVALUABLE,
            "AUTHORITY_TIME_IN_MAIN_RECORD",
            "A-4",
            "revoked_at belongs to the authority's claim only; keep the main record to applied_at + verifier sequence",
        )
    if verifier_key is None:
        return Reading(NOT_EVALUABLE, "VERIFIER_KEY_ABSENT", "A-4")
    signature = status_block.get("signature")
    if not isinstance(signature, str) or not signature:
        return Reading(NOT_EVALUABLE, "APPLIED_AT_UNSIGNED", "A-4", "applied_at is not signed by the verifier")
    expected = sign_applied_status(status_block, verifier_key)
    if not hmac.compare_digest(signature, expected):
        return Reading(NOT_EVALUABLE, "APPLIED_AT_SIGNATURE_INVALID", "A-4")

    applied_at = _ts(status_block.get("applied_at"))
    sequence = status_block.get("verifier_sequence")
    if applied_at is None or not isinstance(sequence, int) or isinstance(sequence, bool):
        return Reading(NOT_EVALUABLE, "APPLIED_ORDER_MISSING", "A-4", "a revocation is recorded but its applied time or order is missing")

    decision = _ts(decision_at)
    if decision is None:
        return Reading(NOT_EVALUABLE, "DECISION_TIME_MISSING", "A-4")

    if applied_at < decision:
        return Reading(FAIL, "REVOCATION_APPLIED_BEFORE_DECISION", "A-4", "revocation applied, then an Allow: FAIL")
    if applied_at > decision:
        return Reading(PASS, "ALLOW_BEFORE_REVOCATION_APPLIED", "A-4", "Allow first, then the revocation is applied: not a failure at the decision")
    # equal timestamps: the verifier sequence decides, never the timestamp
    if decision_sequence is None or not isinstance(decision_sequence, int) or isinstance(decision_sequence, bool):
        return Reading(NOT_EVALUABLE, "SEQUENCE_NEEDED_FOR_TIE", "A-4", "applied_at equals the decision time and no verifier sequence is given")
    if sequence < decision_sequence:
        return Reading(FAIL, "REVOCATION_APPLIED_BEFORE_DECISION", "A-4", "equal timestamp, lower sequence: applied first")
    if sequence > decision_sequence:
        return Reading(PASS, "ALLOW_BEFORE_REVOCATION_APPLIED", "A-4", "equal timestamp, higher sequence: decision first")
    return Reading(NOT_EVALUABLE, "SEQUENCE_CONFLICT", "A-4", "applied_at and sequence both equal")


def evaluate_revocation_order_with_replicas(
    replica_blocks: Sequence[Mapping[str, Any]],
    *,
    decision_at: str,
    decision_sequence: int | None = None,
    verifier_key: bytes | None = None,
) -> Reading:
    """Replicas are one verifier only while their applied order agrees."""
    if not replica_blocks:
        return Reading(NOT_EVALUABLE, "NO_VERIFIER_REPLICA")
    readings = [
        evaluate_revocation_order(
            block,
            decision_at=decision_at,
            decision_sequence=decision_sequence,
            verifier_key=verifier_key,
        )
        for block in replica_blocks
    ]
    for reading in readings:
        if reading.verdict == NOT_EVALUABLE:
            return reading
    outcomes = {(reading.verdict, reading.reason) for reading in readings}
    if len(outcomes) > 1:
        return Reading(NOT_EVALUABLE, "REPLICA_ORDER_DISAGREEMENT", "A-4", "replicas disagree on the applied order; the sequence must reconcile")
    return readings[0]


def authority_time_invariance(
    status_block: Mapping[str, Any],
    *,
    decision_at: str,
    decision_sequence: int | None = None,
    verifier_key: bytes | None = None,
) -> tuple[bool, dict[str, Reading]]:
    """Add, change or remove the reliance-only authority time; the verdict
    must not move."""
    variants: dict[str, dict[str, Any]] = {}
    for label, value in (
        ("absent", None),
        ("before_decision", "2020-01-01T00:00:00+00:00"),
        ("after_decision", "2030-01-01T00:00:00+00:00"),
    ):
        changed = dict(status_block)
        if value is None:
            changed.pop("authority_effective_at", None)
        else:
            changed["authority_effective_at"] = value
        variants[label] = changed
    readings = {
        label: evaluate_revocation_order(
            block,
            decision_at=decision_at,
            decision_sequence=decision_sequence,
            verifier_key=verifier_key,
        )
        for label, block in variants.items()
    }
    invariant = len({(r.verdict, r.reason) for r in readings.values()}) == 1
    return invariant, readings
