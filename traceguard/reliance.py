# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Offline verifier for the proposed publisher-side reliance record.

Revision 0.2 incorporates the receiver-side feedback from Xinghua Zhao
(2026-12-29/30) on the ``tcep.reliance-record/0.1`` proposal:

* ``receiptArrivedAt`` stays optional in the schema but not in the verdict.
  When it is absent the verdict is ``NOT_EVALUABLE`` with the named reason
  ``RECEIPT_ARRIVAL_ABSENT``.  Absence never reads as arrival in time.
* ``arrival_source`` sits beside ``receiptArrivedAt`` so an ingress-log
  reading is distinguishable from a self-reported time.  A missing source
  is missing evidence (``ARRIVAL_SOURCE_ABSENT``), never a pass.
* Known contradictions are ``REFUSE`` (a one-byte ``publishedDigest``
  difference, a recomputed ``checkResult`` mismatch, a broken ``prevHash``,
  a visible withdrawal before the write, a ``hold`` with bytes written).
  Missing or unobservable evidence is ``NOT_EVALUABLE`` (absent arrival
  time, no write recheck, no withdrawal check, withdrawal status
  unavailable).  Missing evidence is not a pass and a known mismatch is not
  mere uncertainty.
* The required team-change case: a reviewer removed, or a review withdrawn,
  visibly before the write and the write still happens -> ``REFUSE``
  (``WITHDRAWAL_BEFORE_WRITE``).
* ``withdrawal_check`` (``result``, ``verifiedAt``, ``source``) and
  ``anchor_deadline`` are required fields.
* A rule superseded after the decision with a clean recheck is ``ESCALATE``
  (a human grandfathering decision, never automatic); a rule superseded
  before the decision is ``STALE`` (reliance must be re-established under the
  rule in force).
* A self-signed-only proof is ``ALLOW_CONDITIONAL`` on anchoring within a
  named window (``anchor_deadline``); an anchored proof is ``ALLOW``.

The verifier does not claim to reproduce the cell counts of Xinghua's
declared-state compound; it implements the decision table above so another
implementation can run the same cases.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

ALLOW = "ALLOW"
ALLOW_CONDITIONAL = "ALLOW_CONDITIONAL"
ESCALATE = "ESCALATE"
REFUSE = "REFUSE"
NOT_EVALUABLE = "NOT_EVALUABLE"
STALE = "STALE"

STATES = (ALLOW, ALLOW_CONDITIONAL, ESCALATE, REFUSE, NOT_EVALUABLE, STALE)

#: The six-word verdict vocabulary as it is written in prose.
VERDICT_VOCABULARY = ("ALLOW", "ALLOW_CONDITIONAL", "NOT EVALUABLE", "STALE", "REFUSE", "ESCALATE")

#: The six original minimal negative cases plus the three added ones.
NEGATIVE_CASES: dict[str, str] = {
    "RECEIPT_AFTER_DECISION": NOT_EVALUABLE,
    "PUBLISHED_DIGEST_MISMATCH": REFUSE,
    "CHECK_NOT_ESTABLISHED": REFUSE,
    "NO_WRITE_RECHECK": NOT_EVALUABLE,
    "CHECK_RESULT_MISMATCH": REFUSE,
    "PREV_HASH_MISMATCH": REFUSE,
    # added on receiver-side feedback
    "RECEIPT_ARRIVAL_ABSENT": NOT_EVALUABLE,
    "RULE_SUPERSEDED_AFTER_DECISION": ESCALATE,
    "HOLD_BUT_WRITTEN": REFUSE,
    # team-change case (reviewer removed / review withdrawn before the write)
    "WITHDRAWAL_BEFORE_WRITE": REFUSE,
}

REQUIRED_FIELDS = (
    "recordId",
    "sequence",
    "prevHash",
    "subjectDigest",
    "receiptId",
    "receiptDigest",
    "configurationDigest",
    "participantSetDigest",
    "checkResult",
    "verifiedAt",
    "evaluator",
    "publicationDecision",
    "decidedAt",
    "ruleId",
    "ruleDigest",
    "publishedAt",
    "publishedDigest",
    "proof",
)

ARRIVAL_SOURCES = ("ingress_log", "self_reported")


@dataclass(frozen=True)
class RelianceVerdict:
    state: str
    reason: str
    detail: str = ""
    arrival_source: str | None = None
    anchor_deadline: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reason": self.reason,
            "detail": self.detail,
            "arrival_source": self.arrival_source,
            "anchor_deadline": self.anchor_deadline,
            "extra": dict(self.extra),
        }


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _missing(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip()) or value == {} or value == []


def _result(state: str, reason: str, detail: str, record: Mapping[str, Any], **extra: Any) -> RelianceVerdict:
    return RelianceVerdict(
        state=state,
        reason=reason,
        detail=detail,
        arrival_source=record.get("arrival_source") if isinstance(record.get("arrival_source"), str) else None,
        anchor_deadline=record.get("anchor_deadline") if isinstance(record.get("anchor_deadline"), str) else None,
        extra=extra,
    )


def verify_reliance_record(
    record: Mapping[str, Any],
    *,
    receipt: Mapping[str, Any] | None = None,
    previous_record_hash: str | None = None,
    rule: Mapping[str, Any] | None = None,
    recomputed_check_result: str | None = None,
    participant_valid_from: str | None = None,
    participant_valid_until: str | None = None,
    now: str | None = None,
) -> RelianceVerdict:
    """Return the reliance verdict for one ``tcep.reliance-record/0.1`` record.

    ``receipt`` is the decoded review receipt envelope: ``{"subjectDigest":
    ..., "digest": <sha256 of the complete signed envelope>}``.
    ``rule`` is the publication rule as the verifier resolves it:
    ``{"ruleDigest": ..., "requiresWriteRecheck": bool, "supersededAt": iso|None}``.
    ``recomputed_check_result`` is what a re-run of the TCEP review evaluation
    returns for this receipt (``None`` = not re-run).
    """
    if not isinstance(record, Mapping):
        return RelianceVerdict(NOT_EVALUABLE, "MALFORMED_RECORD", "record is not an object")

    # --- 0. Publication decision and whether bytes were written -------------
    decision = record.get("publicationDecision")
    has_published = not _missing(record.get("publishedAt")) or not _missing(record.get("publishedDigest"))
    if decision == "hold":
        if has_published:
            return _result(REFUSE, "HOLD_BUT_WRITTEN", "decision was hold but published bytes are recorded", record)
        return _result(NOT_EVALUABLE, "NO_PUBLICATION_CLAIM", "hold with no write; no reliance claim to evaluate", record)
    if decision == "reject":
        if has_published:
            return _result(REFUSE, "REJECT_BUT_WRITTEN", "decision was reject but published bytes are recorded", record)
        return _result(NOT_EVALUABLE, "NO_PUBLICATION_CLAIM", "reject with no write; no reliance claim to evaluate", record)
    if decision != "publish":
        return _result(NOT_EVALUABLE, "DECISION_MISSING_OR_UNKNOWN", f"publicationDecision={decision!r}", record)

    # --- 1. Known contradictions -> REFUSE ----------------------------------
    if previous_record_hash is not None and record.get("prevHash") != previous_record_hash:
        return _result(REFUSE, "PREV_HASH_MISMATCH", "prevHash does not match the previous record", record)

    if receipt is not None:
        expected_receipt_digest = receipt.get("digest")
        if expected_receipt_digest is not None and record.get("receiptDigest") != expected_receipt_digest:
            return _result(REFUSE, "RECEIPT_DIGEST_MISMATCH", "receiptDigest does not match the receipt envelope", record)
        if receipt.get("subjectDigest") is not None and receipt.get("subjectDigest") != record.get("subjectDigest"):
            return _result(REFUSE, "RECEIPT_SUBJECT_MISMATCH", "receipt subjectDigest differs from the record subjectDigest", record)

    subject = record.get("subjectDigest")
    published = record.get("publishedDigest")
    if not _missing(subject) and not _missing(published) and subject != published:
        return _result(REFUSE, "PUBLISHED_DIGEST_MISMATCH", "publishedDigest differs from subjectDigest", record)

    if recomputed_check_result is not None and record.get("checkResult") != recomputed_check_result:
        return _result(
            REFUSE,
            "CHECK_RESULT_MISMATCH",
            f"recorded checkResult {record.get('checkResult')!r} != recomputed {recomputed_check_result!r}",
            record,
        )

    if not _missing(record.get("checkResult")) and record.get("checkResult") != "ESTABLISHED":
        return _result(
            REFUSE,
            "CHECK_NOT_ESTABLISHED",
            "checkResult is not ESTABLISHED but publication is recorded",
            record,
        )

    if (
        rule is not None
        and not _missing(rule.get("ruleDigest"))
        and not _missing(record.get("ruleDigest"))
        and record.get("ruleDigest") != rule.get("ruleDigest")
    ):
        return _result(REFUSE, "RULE_DIGEST_MISMATCH", "ruleDigest does not match the named rule", record)

    published_at = _parse_ts(record.get("publishedAt"))
    decided_at = _parse_ts(record.get("decidedAt"))
    verified_at = _parse_ts(record.get("verifiedAt"))

    withdrawal = record.get("withdrawal_check")
    if isinstance(withdrawal, Mapping):
        w_result = withdrawal.get("result")
        w_at = _parse_ts(withdrawal.get("verifiedAt"))
        if w_result == "withdrawn" and w_at is not None and published_at is not None:
            if w_at <= published_at:
                return _result(
                    REFUSE,
                    "WITHDRAWAL_BEFORE_WRITE",
                    "a withdrawal (review withdrawn or reviewer removed) was visible before the write and the write happened",
                    record,
                )

    if verified_at is not None and published_at is not None and verified_at > published_at:
        return _result(REFUSE, "VERIFIED_AFTER_WRITE", "verifiedAt is later than publishedAt", record)

    # --- 2. Missing or unobservable evidence -> NOT_EVALUABLE ---------------
    for name in REQUIRED_FIELDS:
        if _missing(record.get(name)):
            return _result(NOT_EVALUABLE, f"FIELD_ABSENT:{name}", f"required field {name} is absent", record)

    if _parse_ts(record.get("publishedAt")) is None or _parse_ts(record.get("decidedAt")) is None:
        return _result(NOT_EVALUABLE, "MALFORMED_TIMESTAMP", "decidedAt or publishedAt is not an ISO timestamp", record)

    arrival = record.get("receiptArrivedAt")
    if _missing(arrival):
        return _result(
            NOT_EVALUABLE,
            "RECEIPT_ARRIVAL_ABSENT",
            "receiptArrivedAt is absent; 'held before the decision' cannot be established",
            record,
        )
    arrival_at = _parse_ts(arrival)
    if arrival_at is None:
        return _result(NOT_EVALUABLE, "MALFORMED_RECEIPT_ARRIVED_AT", "receiptArrivedAt is not an ISO timestamp", record)
    source = record.get("arrival_source")
    if _missing(source):
        return _result(NOT_EVALUABLE, "ARRIVAL_SOURCE_ABSENT", "arrival_source is absent beside receiptArrivedAt", record)
    if source not in ARRIVAL_SOURCES:
        return _result(NOT_EVALUABLE, "ARRIVAL_SOURCE_UNKNOWN", f"unknown arrival_source {source!r}", record)
    if decided_at is not None and arrival_at > decided_at:
        return _result(NOT_EVALUABLE, "RECEIPT_AFTER_DECISION", "receiptArrivedAt is later than decidedAt", record)

    if withdrawal is None or not isinstance(withdrawal, Mapping):
        return _result(NOT_EVALUABLE, "NO_WITHDRAWAL_CHECK", "withdrawal_check is absent", record)
    for sub in ("result", "verifiedAt", "source"):
        if _missing(withdrawal.get(sub)):
            return _result(NOT_EVALUABLE, f"FIELD_ABSENT:withdrawal_check.{sub}", f"withdrawal_check.{sub} is absent", record)
    w_result = withdrawal.get("result")
    if w_result in ("unavailable", "unknown"):
        return _result(NOT_EVALUABLE, "WITHDRAWAL_STATUS_UNAVAILABLE", "withdrawal status source unavailable", record)
    if w_result not in ("clear", "withdrawn"):
        return _result(NOT_EVALUABLE, "WITHDRAWAL_CHECK_UNKNOWN", f"withdrawal_check.result={w_result!r}", record)
    if _parse_ts(withdrawal.get("verifiedAt")) is None:
        return _result(NOT_EVALUABLE, "MALFORMED_WITHDRAWAL_VERIFIED_AT", "withdrawal_check.verifiedAt is not a timestamp", record)

    valid_from = _parse_ts(participant_valid_from)
    valid_until = _parse_ts(participant_valid_until)
    if (valid_from is not None and verified_at is not None and verified_at < valid_from) or (
        valid_until is not None and verified_at is not None and verified_at > valid_until
    ):
        return _result(NOT_EVALUABLE, "PARTICIPANT_SET_OUT_OF_VALIDITY", "verifiedAt is outside the participant set validity", record)

    requires_recheck = True if rule is None else bool(rule.get("requiresWriteRecheck", True))
    recheck = record.get("recheck")
    if requires_recheck and _missing(recheck):
        return _result(NOT_EVALUABLE, "NO_WRITE_RECHECK", "the rule requires a check at the write and recheck is absent", record)
    if not _missing(recheck):
        if not isinstance(recheck, Mapping):
            return _result(NOT_EVALUABLE, "MALFORMED_RECHECK", "recheck is not an object", record)
        if recheck.get("result") != "ESTABLISHED":
            return _result(NOT_EVALUABLE, "RECHECK_NOT_ESTABLISHED", f"recheck.result={recheck.get('result')!r}", record)
        r_at = _parse_ts(recheck.get("verifiedAt"))
        if r_at is None:
            return _result(NOT_EVALUABLE, "MALFORMED_RECHECK_VERIFIED_AT", "recheck.verifiedAt is not a timestamp", record)
        if decided_at is not None and published_at is not None and not (decided_at <= r_at <= published_at):
            return _result(NOT_EVALUABLE, "RECHECK_OUT_OF_WINDOW", "recheck.verifiedAt is not between decidedAt and publishedAt", record)

    # --- 3. Rule supersession ------------------------------------------------
    superseded_at = _parse_ts(rule.get("supersededAt")) if rule is not None else None
    if superseded_at is not None and decided_at is not None and published_at is not None:
        if superseded_at <= decided_at:
            return _result(STALE, "RULE_SUPERSEDED_BEFORE_DECISION", "the rule was already superseded when the decision was taken", record)
        if decided_at < superseded_at <= published_at:
            return _result(
                ESCALATE,
                "RULE_SUPERSEDED_AFTER_DECISION",
                "the rule was superseded between decision and write; a human grandfathering decision is needed, never automatic",
                record,
            )

    # --- 4. Proof / anchor ---------------------------------------------------
    proof = record.get("proof")
    if not isinstance(proof, Mapping):
        return _result(NOT_EVALUABLE, "PROOF_ABSENT", "proof is absent or malformed", record)
    kind = proof.get("kind")
    if kind == "anchored":
        if _missing(proof.get("anchor")):
            return _result(NOT_EVALUABLE, "ANCHOR_ABSENT", "anchored proof without a stated anchor", record)
        return _result(ALLOW, "CLEAN", "clean record with an anchored proof", record)
    if kind == "self_signed":
        deadline = record.get("anchor_deadline")
        if _missing(deadline):
            return _result(NOT_EVALUABLE, "ANCHOR_DEADLINE_ABSENT", "self-signed proof without an anchor_deadline", record)
        deadline_at = _parse_ts(deadline)
        if deadline_at is None:
            return _result(NOT_EVALUABLE, "MALFORMED_ANCHOR_DEADLINE", "anchor_deadline is not a timestamp", record)
        now_at = _parse_ts(now) if now is not None else None
        if now_at is not None and now_at > deadline_at:
            return _result(NOT_EVALUABLE, "ANCHOR_WINDOW_EXPIRED", "the anchor window has expired", record)
        return _result(
            ALLOW_CONDITIONAL,
            "SELF_SIGNED_ANCHOR_WINDOW",
            "self-signed only: allowed conditional on anchoring before anchor_deadline",
            record,
        )
    return _result(NOT_EVALUABLE, "PROOF_INVALID", f"unknown proof kind {kind!r}", record)
