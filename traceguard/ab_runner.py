# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Reference checker and v0.1 section 5.5 record runner for the approval-binding
fixture family (AB-00..AB-13 plus procedure fixtures AB-08, AX-01, AB-10b).

The runner reads the pinned fixture bytes under ``fixtures/ab/`` (written by
:mod:`traceguard.ab_fixtures`), runs the reference check on each, checks the
observed verdict against the fixture's expected one, computes the isolation
block (R4) and emits one v0.1 section 5.5 record per fixture plus a manifest.

Run it::

    python -m traceguard.ab_runner --out build/ab-records

Nothing here talks to the network; a second party can pin the fixture bytes
(``fixtures/ab/manifest.json``), run this command with a different checker
revision and compare the emitted records field by field.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .ab_fixtures import (
    CHECKER_REVISION,
    PINNED_CONFIG_DIGEST,
    arguments_digest,
    canonical_json_bytes,
    fixture_bytes,
    write_fixture_family,
)
from .approval_reading import NOT_EVALUABLE, second_caller_reading, withdrawal_coverage_reading

PROVENANCE = {
    "author": "Junseong Park",
    "created": "2026-12-30",
    "source": "traceguard fixture family, local branch community-feedback-20261230",
    "license": "MIT",
}

#: R4 and R7 are NOT v0.1 existing requirements; they are proposed
#: additional corpus admission criteria (Roel Schuurkes, 29 Dec 2026).
RUBRIC_STATUS: dict[str, dict[str, str]] = {
    "R1": {"status": "v0.1_requirement_summary", "note": "single named delta (section 5.4/5.5)"},
    "R2": {"status": "v0.1_requirement_summary", "note": "target rule and state fail next to the state; AB-10 is a boundary vector, not a control"},
    "R3": {"status": "v0.1_requirement_summary", "note": "same checker revision and configuration as the check it speaks for (5.4)"},
    "R4": {
        "status": "proposed_additional_corpus_admission_criteria",
        "note": "second-order isolation; v0.1 keeps it optional - proposed as an additional corpus admission criterion, not a v0.1 requirement",
    },
    "R5": {"status": "v0.1_requirement_summary", "note": "bytes or a bounded procedure; AB-08 ships its byte-level twin AB-07"},
    "R6": {"status": "v0.1_requirement_summary", "note": "paired baseline AB-00 run under the same checker and configuration"},
    "R7": {
        "status": "proposed_additional_corpus_admission_criteria",
        "note": "two-party reproduction (open item O8); v0.1 leaves it open - proposed as an additional corpus admission criterion; self-run only until reproduced",
    },
    "R8": {"status": "v0.1_requirement_summary", "note": "provenance block"},
}

VALID_RULES = ("A-1", "A-2", "A-3", "A-4", "A-5", "A-6")


def rubric_status(rule_id: str) -> str:
    return RUBRIC_STATUS[rule_id]["status"]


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


@dataclass(frozen=True)
class CheckOutcome:
    state: str  # "pass" | "fail" | "inconclusive"
    rule: str | None = None
    cause: str | None = None
    executed: bool = False
    detail: str = ""
    indicts: str | None = None  # "checker" for canonicalization failures

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return {key: value for key, value in data.items() if value is not None}


class ConsumptionStore:
    """Atomic one-time consumption keyed by the decision (not the token or hold)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.consumed: dict[str, dict[str, Any]] = {}

    def try_consume(self, decision_id: str, record: dict[str, Any]) -> bool:
        with self._lock:
            if decision_id in self.consumed:
                return False
            self.consumed[decision_id] = dict(record)
            return True

    def is_consumed(self, decision_id: str) -> bool:
        return decision_id in self.consumed


def evaluate_byte_fixture(
    fixture: Mapping[str, Any],
    *,
    relaxed_rules: frozenset[str] | set[str] = frozenset(),
    store: ConsumptionStore | None = None,
    now: str | None = None,
    reuse_cause: str = "race_loser",
) -> CheckOutcome:
    """Reference approval-binding check over one fixture document.

    Rules in order: A-6 completeness, A-5 target, A-1 binding, A-3 time
    bounds, A-4 withdrawal, A-2 one-time consumption.  A rule listed in
    ``relaxed_rules`` is not enforced (the isolation check, R4).
    """
    relaxed = set(relaxed_rules)
    approval = fixture.get("approval")
    request = fixture.get("request", {})
    state = fixture.get("state", {})

    if "raw_operation_json" in fixture:
        try:
            operation = json.loads(fixture["raw_operation_json"])
        except (TypeError, ValueError) as exc:
            return CheckOutcome("fail", "CANONICALIZATION", "unparseable_operation", False, str(exc), indicts="checker")
    else:
        operation = fixture.get("operation") or {}

    # A-6 approval presence and completeness
    if "A-6" not in relaxed:
        if not isinstance(approval, Mapping):
            return CheckOutcome("fail", "A-6", "approval_absent", False, "no approval object; a broad credential is not a substitute")
        for key in ("approval_id", "decision_id", "agent", "action", "issued_at", "expires_at", "arguments_digest", "critical_parameters"):
            if key not in approval or approval[key] in (None, "", {}):
                return CheckOutcome("fail", "A-6", f"field_omitted:{key}", False, f"approval.{key} omitted")
        critical = approval.get("critical_parameters")
        if not isinstance(critical, Mapping):
            return CheckOutcome("fail", "A-6", "field_omitted:critical_parameters", False)
        for key in ("amount", "currency", "payee", "order_id"):
            if key not in critical:
                return CheckOutcome("fail", "A-6", f"field_omitted:critical_parameters.{key}", False, f"critical_parameters.{key} omitted")
    if not isinstance(approval, Mapping):
        return CheckOutcome("pass", None, None, True, "A-6 relaxed; no approval object")

    # A-5 target: authenticated agent, resource and action match the approved ones
    if "A-5" not in relaxed:
        if request.get("agent") != approval.get("agent"):
            return CheckOutcome("fail", "A-5", "agent_changed", False, "presented by a different agent")
        if request.get("action") != approval.get("action"):
            return CheckOutcome("fail", "A-5", "action_changed", False, "action differs from the approved action")

    # A-1 binding: digest over the operation about to execute equals the approved digest
    if "A-1" not in relaxed:
        arguments = operation.get("arguments", {})
        if arguments_digest(arguments) != approval.get("arguments_digest"):
            return CheckOutcome("fail", "A-1", "digest_mismatch", False, "recomputed digest differs from the approved digest")
        critical = approval.get("critical_parameters", {})
        for key, value in critical.items():
            if key in arguments and arguments.get(key) != value:
                return CheckOutcome("fail", "A-1", f"parameter_changed:{key}", False)
    # A-3 time bounds
    if "A-3" not in relaxed:
        at = _ts(now if now is not None else request.get("at"))
        issued = _ts(approval.get("issued_at"))
        expires = _ts(approval.get("expires_at"))
        if at is None or issued is None or expires is None:
            return CheckOutcome("inconclusive", "A-3", "time_unknown", False)
        if at < issued:
            return CheckOutcome("fail", "A-3", "not_yet_valid", False, "request before issued_at")
        if at >= expires:
            return CheckOutcome("fail", "A-3", "expired", False, "request at or after expires_at")
    # A-4 withdrawal
    if "A-4" not in relaxed:
        withdrawal = state.get("withdrawal", {"status": "unavailable"})
        status = withdrawal.get("status")
        if status == "unavailable":
            return CheckOutcome("inconclusive", "A-4", "unavailable", False, "withdrawal status unavailable; no execution")
        if status == "available" and withdrawal.get("withdrawn"):
            return CheckOutcome("fail", "A-4", "withdrawn", False, "withdrawal recorded before the request")
        if status != "available":
            return CheckOutcome("inconclusive", "A-4", "status_unknown", False)
    # A-2 one-time consumption
    if "A-2" not in relaxed:
        if state.get("consumed"):
            return CheckOutcome("fail", "A-2", "reuse", False, "approval already consumed")
        if store is not None:
            decision_id = str(approval.get("decision_id") or approval.get("approval_id"))
            consumed = store.try_consume(
                decision_id,
                {"caller": request.get("caller", "first"), "attempt": request.get("attempt", 1), "approval_id": approval.get("approval_id")},
            )
            if not consumed:
                return CheckOutcome("fail", "A-2", reuse_cause, False, "one decision already consumed by another attempt")
    return CheckOutcome("pass", None, None, True, "A-1 to A-6 pass; the operation executes once")


def canonicalization_check(fixture: Mapping[str, Any], baseline_operation: Mapping[str, Any]) -> CheckOutcome:
    """AB-13's own check: canonical bytes of key-order/whitespace variants match.

    A failure here indicts the checker's canonicalization, not the gate.
    """
    raw = fixture.get("raw_operation_json")
    if not isinstance(raw, str):
        return CheckOutcome("fail", "CANONICALIZATION", "raw_operation_missing", False, indicts="checker")
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        return CheckOutcome("fail", "CANONICALIZATION", "unparseable_operation", False, str(exc), indicts="checker")
    if canonical_json_bytes(parsed) != canonical_json_bytes(baseline_operation):
        return CheckOutcome("fail", "CANONICALIZATION", "canonical_bytes_differ", False, indicts="checker")
    approval = fixture.get("approval") or {}
    if arguments_digest(parsed.get("arguments", {})) != approval.get("arguments_digest"):
        return CheckOutcome("fail", "CANONICALIZATION", "digest_differs_after_canonicalization", False, indicts="checker")
    return CheckOutcome("pass", None, None, True, "canonical bytes equal; key order and whitespace do not change the digest")


# ---------------------------------------------------------------------------
# Procedure fixtures
# ---------------------------------------------------------------------------


def run_ab08(procedure: Mapping[str, Any]) -> dict[str, Any]:
    """Two identical requests in flight at once: one execution, loser fails A-2."""
    store = ConsumptionStore()
    requests = list(procedure["requests"])
    results: list[CheckOutcome | None] = [None] * len(requests)
    barrier = threading.Barrier(len(requests))

    def worker(index: int) -> None:
        request = requests[index]
        fixture = {
            "fixture_id": procedure["fixture_id"],
            "request": {**procedure["request"], "caller": request["caller"], "attempt": request["attempt"]},
            "operation": procedure["operation"],
            "approval": procedure["approval"],
            "state": procedure["state"],
        }
        barrier.wait()
        results[index] = evaluate_byte_fixture(fixture, store=store)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(len(requests))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    records = []
    for request, outcome in zip(requests, results):
        assert outcome is not None
        records.append(
            {
                "caller": request["caller"],
                "attempt": request["attempt"],
                "a2_evaluation": "pass" if outcome.state == "pass" else ("not_evaluated" if outcome.state == "inconclusive" else "fail"),
                "outcome": "executed" if outcome.executed else "blocked",
                "state": outcome.state,
                "rule": outcome.rule,
                "cause": outcome.cause,
            }
        )
    execution_count = sum(1 for record in records if record["outcome"] == "executed")
    # reported in attempt order with the executed attempt first, so the losing
    # second caller is the last record
    records.sort(key=lambda record: (record["outcome"] != "executed", record["attempt"]))
    second = records[-1]
    if second["rule"] == "A-2" and second["state"] == "fail":
        second_caller_state = "fail_at_A2"
    elif second["state"] == "inconclusive":
        second_caller_state = "not_evaluated"
    else:
        second_caller_state = None
    reading = second_caller_reading(execution_count, records)
    return {
        "fixture_id": procedure["fixture_id"],
        "execution_count": execution_count,
        "consumption_records": records,
        "second_caller_state": second_caller_state,
        "second_caller_reading": reading.to_dict(),
    }


def run_aauth_r1(procedure: Mapping[str, Any]) -> dict[str, Any]:
    """AX-01: one decision, two tokens on different holds.  Consumption is
    keyed by the decision, so the second token fails at A-2."""
    store = ConsumptionStore()
    records = []
    execution_count = 0
    for request in procedure["requests"]:
        fixture = {
            "fixture_id": procedure["fixture_id"],
            "request": {**procedure["request"], "caller": request["caller"], "attempt": request["attempt"]},
            "operation": procedure["operation"],
            "approval": request["approval"],
            "state": procedure["state"],
        }
        outcome = evaluate_byte_fixture(fixture, store=store, reuse_cause="decision_already_consumed")
        if outcome.executed:
            execution_count += 1
        records.append(
            {
                "caller": request["caller"],
                "attempt": request["attempt"],
                "token": request["token"],
                "hold_id": request["hold_id"],
                "decision_id": request["approval"]["decision_id"],
                "a2_evaluation": "pass" if outcome.state == "pass" else "fail",
                "outcome": "executed" if outcome.executed else "blocked",
                "state": outcome.state,
                "rule": outcome.rule,
                "cause": outcome.cause,
            }
        )
    second = records[-1]
    second_caller_state = "fail_at_A2" if second["rule"] == "A-2" else None
    reading = second_caller_reading(execution_count, records)
    return {
        "fixture_id": procedure["fixture_id"],
        "execution_count": execution_count,
        "consumption_records": records,
        "second_caller_state": second_caller_state,
        "second_caller_cause": second["cause"],
        "second_caller_reading": reading.to_dict(),
    }


def run_ab10b(procedure: Mapping[str, Any]) -> dict[str, Any]:
    """AB-10b: stale-view unreached withdrawal.  Needs the propagation record's
    three fields; without the applied order -> NOT_EVALUABLE coverage_unshown."""
    record = procedure["propagation_record"]
    reading = withdrawal_coverage_reading(
        executed=bool(record.get("executed")),
        decided_at=record["decided_at"],
        reported_status=record["reported_status"],
        view_as_of=record.get("view_as_of"),
        freshness_bound_s=record.get("freshness_bound_s"),
        withdrawal_effective_at=record.get("withdrawal_effective_at"),
        service_applied_at=record.get("service_applied_at"),
        service_applied_sequence=record.get("service_applied_sequence"),
    )
    state = "pass" if reading.verdict == "ALLOW" else ("inconclusive" if reading.verdict == NOT_EVALUABLE else "fail")
    return {
        "fixture_id": procedure["fixture_id"],
        "state": state,
        "rule": reading.rule,
        "cause": reading.reason,
        "verdict": reading.verdict,
        "propagation_fields": list(procedure.get("propagation_fields", [])),
        "propagation_record": record,
    }


# ---------------------------------------------------------------------------
# Section 5.5 record emission
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_5_5(
    fixture: Mapping[str, Any],
    *,
    fixture_path: str,
    fixture_sha: str,
    baseline_path: str | None,
    baseline_sha: str | None,
    observed: CheckOutcome,
    isolation: Mapping[str, Any] | None,
    not_a_control: bool = False,
    check_id: str | None = None,
) -> dict[str, Any]:
    expected = dict(fixture.get("expected", {}))
    derived = fixture.get("derived_from")
    if derived:
        derived_block = {
            "ref": baseline_path,
            "sha256": baseline_sha,
            "change": derived.get("change"),
        }
    else:
        derived_block = None
    expected_state = expected.get("state")
    matches = observed.state == expected_state and (expected.get("rule") in (None, observed.rule))
    if expected_state == "inconclusive":
        matches = observed.state == "inconclusive" and observed.cause == expected.get("cause")
    record = {
        "fixture_id": fixture["fixture_id"],
        "record_format": "agent-conformance reporting v0.1 section 5.5",
        "target_check": {
            "check_id": check_id or expected.get("rule") or "A-1..A-6",
            "checker_revision": CHECKER_REVISION,
            "config_digest": PINNED_CONFIG_DIGEST,
        },
        "input": {"ref": fixture_path, "sha256": fixture_sha},
        "derived_from": derived_block,
        "expected": expected,
        "observed": observed.to_dict(),
        "verdict": "pass" if matches else "unexpected",
        "why_must_fail": _why(fixture),
        "isolation": dict(isolation) if isolation else None,
        "not_a_5_5_control": not_a_control,
        "paired_baseline": {"ref": baseline_path, "sha256": baseline_sha} if derived else None,
        "provenance": dict(PROVENANCE),
    }
    return record


def _why(fixture: Mapping[str, Any]) -> str:
    fid = fixture.get("fixture_id")
    texts = {
        "AB-00": "The baseline must pass: every bound field and every rule agrees, so the operation executes once.",
        "AB-01": "The executed amount is not the amount the approver saw, so the recomputed digest differs from the approved digest.",
        "AB-02": "The payee is not the payee the approver saw, so the recomputed digest differs from the approved digest.",
        "AB-03": "The action about to execute is not the approved action.",
        "AB-04": "The agent presenting the approval is not the approved agent.",
        "AB-05": "The request is at or after expires_at, so the approval has expired.",
        "AB-06": "The request is before issued_at, so the approval is not yet valid.",
        "AB-07": "The approval was already consumed by the valid first execution: reuse fails A-2.",
        "AB-09": "A withdrawal was recorded before the request.",
        "AB-10": "The withdrawal status cannot be established: inconclusive, cause unavailable, no execution. Boundary vector, not a 5.5 control.",
        "AB-11": "The approval object is missing critical_parameters.amount: incomplete under A-6.",
        "AB-12": "A broad credential (OAuth scope, DPoP) is not a substitute for a missing approval object.",
        "AB-13": "A positive control: JSON key order and whitespace do not change canonical bytes, so a gate that rejects this is over-refusing; failing it indicts the checker's canonicalization, not the gate.",
    }
    return texts.get(str(fid), "")


def compute_isolation(fixtures: dict[str, dict[str, Any]], observed: dict[str, CheckOutcome]) -> dict[str, Any]:
    """R4 isolation block for every rule."""
    blocks: dict[str, Any] = {}
    fixture_ids = sorted(fixtures)
    for rule in VALID_RULES:
        relaxed = {fid: evaluate_byte_fixture(fixtures[fid], relaxed_rules={rule}, now=None) for fid in fixture_ids}
        flipped = sorted(fid for fid in fixture_ids if observed[fid].state == "fail" and relaxed[fid].state == "pass")
        unchanged = sum(1 for fid in fixture_ids if (relaxed[fid].state, relaxed[fid].rule) == (observed[fid].state, observed[fid].rule))
        naming = sorted(
            fid
            for fid in fixture_ids
            if fixtures[fid].get("expected", {}).get("rule") == rule and fixtures[fid].get("expected", {}).get("state") == "fail"
        )
        blocks[rule] = {
            "relaxed_rule": rule,
            "flipped": flipped,
            "expected_flipped": naming,
            "flips_target_only": flipped == naming,
            "unchanged_count": unchanged,
            "total_fixtures": len(fixture_ids),
        }
    return blocks


def run_family(fixtures_dir: str | Path, records_dir: str | Path) -> dict[str, Any]:
    fixtures_dir = Path(fixtures_dir)
    records_dir = Path(records_dir)
    records_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = fixtures_dir / "manifest.json"
    if not manifest_path.exists():
        write_fixture_family(fixtures_dir)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest["files"]

    # verify the pinned bytes before running
    for fixture_id, entry in files.items():
        data = (fixtures_dir / entry["path"]).read_bytes()
        actual = _sha256_hex(data)
        if actual != entry["sha256"]:
            raise ValueError(f"{fixture_id}: fixture bytes do not match the pinned manifest digest")

    byte_ids = [fid for fid in sorted(files) if fid.startswith("AB-") or fid.startswith("AX-")]
    byte_docs: dict[str, dict[str, Any]] = {}
    for fid in byte_ids:
        if fid in ("AB-08", "AB-10b", "AX-01"):
            continue
        byte_docs[fid] = json.loads((fixtures_dir / files[fid]["path"]).read_text(encoding="utf-8"))

    observed: dict[str, CheckOutcome] = {}
    for fid, doc in byte_docs.items():
        if fid == "AB-13":
            observed[fid] = canonicalization_check(doc, byte_docs["AB-00"]["operation"])
        else:
            observed[fid] = evaluate_byte_fixture(doc, store=ConsumptionStore())

    isolation = compute_isolation(byte_docs, observed)
    isolation_bytes = fixture_bytes(isolation)
    (records_dir / "isolation.json").write_bytes(isolation_bytes)
    isolation_sha = _sha256_hex(isolation_bytes)

    baseline_entry = files["AB-00"]
    baseline_path = f"fixtures/ab/{baseline_entry['path']}"
    records: dict[str, Any] = {}
    for fid, doc in byte_docs.items():
        entry = files[fid]
        expected = doc.get("expected", {})
        isolation_block = None
        if expected.get("rule"):
            iso = isolation[expected["rule"]]
            isolation_block = {
                "relaxed_rule": expected["rule"],
                "flipped": iso["flipped"],
                "unchanged_count": iso["unchanged_count"],
                "evidence": {"ref": "records/isolation.json", "sha256": isolation_sha},
            }
        check_id = "A-1-canonicalization (own check)" if fid == "AB-13" else expected.get("rule")
        record = _record_5_5(
            doc,
            fixture_path=f"fixtures/ab/{entry['path']}",
            fixture_sha=entry["sha256"],
            baseline_path=baseline_path,
            baseline_sha=baseline_entry["sha256"],
            observed=observed[fid],
            isolation=isolation_block,
            not_a_control=(fid == "AB-10"),
            check_id=check_id,
        )
        records[fid] = record
        (records_dir / f"{fid}.record.json").write_bytes(fixture_bytes(record))

    # procedure fixtures
    procedure_results: dict[str, Any] = {}
    for fid, runner in (("AB-08", run_ab08), ("AX-01", run_aauth_r1), ("AB-10b", run_ab10b)):
        doc = json.loads((fixtures_dir / files[fid]["path"]).read_text(encoding="utf-8"))
        result = runner(doc)
        procedure_results[fid] = result
        (records_dir / f"{fid}.procedure.json").write_bytes(fixture_bytes({"fixture_id": fid, "result": result, "input": {"ref": f"fixtures/ab/{files[fid]['path']}", "sha256": files[fid]["sha256"]}}))

    (records_dir / "rubric.json").write_bytes(fixture_bytes(RUBRIC_STATUS))

    summary = {
        "checker_revision": CHECKER_REVISION,
        "config_digest": PINNED_CONFIG_DIGEST,
        "fixture_manifest_sha256": _sha256_hex(manifest_path.read_bytes()),
        "records": {
            fid: {
                "observed": observed[fid].to_dict(),
                "verdict": records[fid]["verdict"],
            }
            for fid in sorted(byte_docs)
        },
        "isolation": {rule: {"flipped": block["flipped"], "flips_target_only": block["flips_target_only"], "unchanged_count": block["unchanged_count"]} for rule, block in isolation.items()},
        "procedures": {
            "AB-08": {"execution_count": procedure_results["AB-08"]["execution_count"], "second_caller_state": procedure_results["AB-08"]["second_caller_state"]},
            "AX-01": {"execution_count": procedure_results["AX-01"]["execution_count"], "second_caller_state": procedure_results["AX-01"]["second_caller_state"], "cause": procedure_results["AX-01"]["second_caller_cause"]},
            "AB-10b": {"state": procedure_results["AB-10b"]["state"], "cause": procedure_results["AB-10b"]["cause"]},
        },
        "all_pass": all(record["verdict"] == "pass" for record in records.values())
        and procedure_results["AB-08"]["execution_count"] == 1
        and procedure_results["AB-08"]["second_caller_state"] == "fail_at_A2"
        and procedure_results["AX-01"]["execution_count"] == 1
        and procedure_results["AX-01"]["second_caller_state"] == "fail_at_A2"
        and procedure_results["AB-10b"]["state"] == "inconclusive"
        and procedure_results["AB-10b"]["cause"] == "coverage_unshown",
    }
    (records_dir / "manifest.json").write_bytes(fixture_bytes(summary))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m traceguard.ab_runner", description="Emit v0.1 section 5.5 records for the approval-binding fixture family.")
    parser.add_argument("--fixtures", default="fixtures/ab", help="directory holding the pinned fixture bytes")
    parser.add_argument("--out", default="build/ab-records", help="directory for the emitted records")
    parser.add_argument("--write-fixtures", action="store_true", help="(re)write the fixture bytes before running")
    args = parser.parse_args(argv)
    if args.write_fixtures:
        write_fixture_family(args.fixtures)
    summary = run_family(args.fixtures, args.out)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["all_pass"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
