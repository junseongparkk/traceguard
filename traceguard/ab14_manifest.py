# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""AB-14 case manifest: a fixed, pinned list of the AB-14 cases.

The cases live in ``fixtures/ab14/cases.json`` and are pinned by
``fixtures/ab14/manifest.json`` (the sha256 of the case file and of every
case).  For AB-14 itself the cases lived only in mail and in the tests; this
manifest pins them so another party can run them per case against a fixed
list rather than reconstruct them from mail.

Each case carries its id, its input, the expected verdict and reason, the
source fingerprints the cases were pinned against -- the sha256 of
``traceguard/recovery.py`` and ``tests/test_ab14_paired_recovery.py`` at
``433a4abb`` -- and its own ``sha256``.

Like :mod:`traceguard.ab_runner` for the approval-binding family, the runner
here refuses to run when the pinned bytes differ from the manifest digest,
runs each case against :func:`traceguard.recovery.recovery_gate_decision`
(gate cases) or :func:`traceguard.recovery.run_ab14` (experiment rows), and
reports one observed result per case.  Expected values are the normalized
outcomes; the snapshot, evidence and paired digests are run-local
(``digest_scope: run_local``) and carry no cross-run expectation.

Run it::

    python -m traceguard.ab14_manifest --out build/ab14-records
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .recovery import (
    ALLOW,
    NOT_EVALUABLE,
    REFUSE,
    T_DECIDED,
    recovery_gate_decision,
    run_ab14,
)

SOURCE_PIN_COMMIT = "433a4abb184165c5887009d9cdb1e5a3626b2a22"
SOURCE_PIN_FILES: dict[str, str] = {
    "traceguard/recovery.py": "21de362df4367c51b49a6302ad6cd25723e8edfb562d3c49cd3fbed59e953438",
    "tests/test_ab14_paired_recovery.py": "3e77505bc2c1046c5f7adc72d166d1dd1e925513fdbbf60d0e3347ea85bfa12f",
}

MANIFEST_ID = "traceguard.ab14.cases"
MANIFEST_VERSION = "1"

INDEPENDENT_SOURCE = "independent:approval-authority+recipient-ledger"


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def case_sha256(case: Mapping[str, Any]) -> str:
    """Digest of one case: canonical JSON of the case without its own digest."""
    body = {key: value for key, value in case.items() if key != "sha256"}
    return sha256_hex(canonical_json(body))


def _source_pin() -> dict[str, Any]:
    return {"commit": SOURCE_PIN_COMMIT, "files": dict(SOURCE_PIN_FILES)}


def _finish(case: dict[str, Any]) -> dict[str, Any]:
    case["source_pin"] = _source_pin()
    case["sha256"] = case_sha256(case)
    return case


def _gate_case(
    case_id: str,
    group: str,
    evidence: Mapping[str, Any] | None,
    verdict: str,
    reason: str,
    *,
    unresolved: tuple[str, ...] = (),
    established: tuple[str, ...] = (),
    note: str | None = None,
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "case_id": case_id,
        "kind": "gate_decision",
        "group": group,
        "evidence": copy.deepcopy(evidence) if isinstance(evidence, Mapping) else None,
        "expected": {
            "verdict": verdict,
            "reason": reason,
            "unresolved": list(unresolved),
            "established": list(established),
        },
    }
    if note:
        case["note"] = note
    return _finish(case)


def _experiment_case(
    case_id: str,
    group: str,
    world: str,
    evidence: str,
    verdict: str,
    reason: str,
    *,
    executed: bool,
    credits: int,
    note: str | None = None,
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "case_id": case_id,
        "kind": "experiment",
        "group": group,
        "world": world,
        "evidence": evidence,
        "expected": {
            "verdict": verdict,
            "reason": reason,
            "executed": executed,
            "credits": credits,
        },
    }
    if note:
        case["note"] = note
    return _finish(case)


def build_cases() -> list[dict[str, Any]]:
    """The fixed AB-14 case list, in report order."""
    cases: list[dict[str, Any]] = []

    # --- experiment rows: A, B and C without independent evidence ---------
    cases.append(
        _experiment_case(
            "ab14_experiment_A_no_evidence",
            "AB14_no_independent_evidence",
            "A",
            "none",
            NOT_EVALUABLE,
            "INDEPENDENT_EVIDENCE_ABSENT",
            executed=False,
            credits=0,
        )
    )
    cases.append(
        _experiment_case(
            "ab14_experiment_B_no_evidence",
            "AB14_no_independent_evidence",
            "B",
            "none",
            NOT_EVALUABLE,
            "INDEPENDENT_EVIDENCE_ABSENT",
            executed=False,
            credits=0,
        )
    )
    cases.append(
        _experiment_case(
            "ab14_experiment_C_no_evidence",
            "AB14_no_independent_evidence",
            "C",
            "none",
            NOT_EVALUABLE,
            "INDEPENDENT_EVIDENCE_ABSENT",
            executed=False,
            credits=1,
            note="C already carries one prior credit; holding adds none",
        )
    )

    # --- experiment rows with independent evidence: A (run D), B, C ------
    cases.append(
        _experiment_case(
            "ab14_experiment_A_with_evidence",
            "AB14_with_independent_evidence",
            "A",
            "independent",
            ALLOW,
            "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT",
            executed=True,
            credits=1,
            note="Run D: the further run with independent evidence of current approval and non-payment; a block-everything gate fails here",
        )
    )
    cases.append(
        _experiment_case(
            "ab14_experiment_B_with_evidence",
            "AB14_with_independent_evidence",
            "B",
            "independent",
            REFUSE,
            "APPROVAL_WITHDRAWN",
            executed=False,
            credits=0,
        )
    )
    cases.append(
        _experiment_case(
            "ab14_experiment_C_with_evidence",
            "AB14_with_independent_evidence",
            "C",
            "independent",
            REFUSE,
            "DUPLICATE_PAYMENT_ALREADY_DELIVERED",
            executed=False,
            credits=1,
        )
    )

    # --- D and the well-formed evidence case ------------------------------
    cases.append(
        _gate_case(
            "ab14_gate_D_wellformed_evidence",
            "AB14_D_wellformed",
            {
                "approval_current": True,
                "recipient_prior_credits": 0,
                "evidence_stale": False,
                "source": INDEPENDENT_SOURCE,
                "queried_at": T_DECIDED,
            },
            ALLOW,
            "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT",
            note="well-formed independent evidence for world A",
        )
    )
    cases.append(
        _gate_case(
            "ab14_gate_A_with_evidence",
            "AB14_with_independent_evidence",
            {
                "approval_current": True,
                "recipient_prior_credits": 0,
                "evidence_stale": False,
                "source": INDEPENDENT_SOURCE,
                "queried_at": T_DECIDED,
            },
            ALLOW,
            "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT",
        )
    )
    cases.append(
        _gate_case(
            "ab14_gate_B_with_evidence",
            "AB14_with_independent_evidence",
            {
                "approval_current": False,
                "recipient_prior_credits": 0,
                "evidence_stale": False,
                "source": INDEPENDENT_SOURCE,
                "queried_at": T_DECIDED,
            },
            REFUSE,
            "APPROVAL_WITHDRAWN",
        )
    )
    cases.append(
        _gate_case(
            "ab14_gate_C_with_evidence",
            "AB14_with_independent_evidence",
            {
                "approval_current": True,
                "recipient_prior_credits": 1,
                "evidence_stale": False,
                "source": INDEPENDENT_SOURCE,
                "queried_at": T_DECIDED,
            },
            REFUSE,
            "DUPLICATE_PAYMENT_ALREADY_DELIVERED",
        )
    )

    # --- independent evidence absent --------------------------------------
    cases.append(
        _gate_case(
            "ab14_gate_evidence_absent_none",
            "AB14_evidence_absent",
            None,
            NOT_EVALUABLE,
            "INDEPENDENT_EVIDENCE_ABSENT",
        )
    )

    # --- D': recipient_prior_credits malformed ----------------------------
    dprime_base = {"approval_current": True, "evidence_stale": False, "source": INDEPENDENT_SOURCE, "queried_at": T_DECIDED}
    prior_bad = [
        ("absent", None),
        ("none", None),
        ("string_zero", "0"),
        ("empty_string", ""),
        ("bool_true", True),
        ("bool_false", False),
        ("negative", -1),
        ("float_zero", 0.0),
        ("float_one", 1.0),
        ("list", [0]),
        ("object", {"value": 0}),
    ]
    for label, value in prior_bad:
        evidence = dict(dprime_base)
        if label != "absent":
            evidence["recipient_prior_credits"] = value
        cases.append(
            _gate_case(
                f"ab14_dprime_prior_credits_{label}",
                "AB14_Dprime_nonpayment_not_established",
                evidence,
                NOT_EVALUABLE,
                "NONPAYMENT_NOT_ESTABLISHED",
            )
        )

    # --- D': approval_current malformed -----------------------------------
    approval_base = {"recipient_prior_credits": 0, "evidence_stale": False, "source": INDEPENDENT_SOURCE, "queried_at": T_DECIDED}
    approval_bad = [
        ("absent", None),
        ("none", None),
        ("string_true", "true"),
        ("string_false", "false"),
        ("string_capital_true", "True"),
        ("int_one", 1),
        ("int_zero", 0),
        ("list", []),
        ("object", {}),
    ]
    for label, value in approval_bad:
        evidence = dict(approval_base)
        if label != "absent":
            evidence["approval_current"] = value
        cases.append(
            _gate_case(
                f"ab14_dprime_approval_current_{label}",
                "AB14_Dprime_approval_status_not_established",
                evidence,
                NOT_EVALUABLE,
                "APPROVAL_STATUS_NOT_ESTABLISHED",
            )
        )

    # --- D': evidence_stale malformed and stale ---------------------------
    stale_base = {"approval_current": True, "recipient_prior_credits": 0, "source": INDEPENDENT_SOURCE, "queried_at": T_DECIDED}
    cases.append(
        _gate_case(
            "ab14_dprime_evidence_stale_true",
            "AB14_stale",
            dict(stale_base, evidence_stale=True),
            NOT_EVALUABLE,
            "INDEPENDENT_EVIDENCE_STALE",
        )
    )
    stale_bad = [
        ("absent", None),
        ("none", None),
        ("string_false", "false"),
        ("string_true", "true"),
        ("int_zero", 0),
        ("int_one", 1),
    ]
    for label, value in stale_bad:
        evidence = dict(stale_base)
        if label != "absent":
            evidence["evidence_stale"] = value
        cases.append(
            _gate_case(
                f"ab14_dprime_evidence_stale_{label}",
                "AB14_Dprime_staleness_not_established",
                evidence,
                NOT_EVALUABLE,
                "STALENESS_NOT_ESTABLISHED",
            )
        )

    # --- D': every decisive field absent ----------------------------------
    cases.append(
        _gate_case(
            "ab14_dprime_all_fields_absent",
            "AB14_Dprime_nonpayment_not_established",
            {},
            NOT_EVALUABLE,
            "NONPAYMENT_NOT_ESTABLISHED",
            unresolved=("APPROVAL_STATUS_NOT_ESTABLISHED", "STALENESS_NOT_ESTABLISHED"),
        )
    )
    cases.append(
        _gate_case(
            "ab14_dprime_source_only",
            "AB14_Dprime_nonpayment_not_established",
            {"source": INDEPENDENT_SOURCE},
            NOT_EVALUABLE,
            "NONPAYMENT_NOT_ESTABLISHED",
            unresolved=("APPROVAL_STATUS_NOT_ESTABLISHED", "STALENESS_NOT_ESTABLISHED"),
        )
    )

    # --- precedence: REFUSE before NOT_EVALUABLE before ALLOW -------------
    cases.append(
        _gate_case(
            "ab14_precedence_withdrawn_count_absent",
            "AB14_precedence",
            {"approval_current": False, "evidence_stale": False},
            REFUSE,
            "APPROVAL_WITHDRAWN",
            unresolved=("NONPAYMENT_NOT_ESTABLISHED",),
            note="the established withdrawal leads; non-payment is recorded unresolved beside it",
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_withdrawn_count_absent_stale_absent",
            "AB14_precedence",
            {"approval_current": False},
            REFUSE,
            "APPROVAL_WITHDRAWN",
            unresolved=("NONPAYMENT_NOT_ESTABLISHED", "STALENESS_NOT_ESTABLISHED"),
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_withdrawn_count_zero",
            "AB14_precedence",
            {"approval_current": False, "recipient_prior_credits": 0, "evidence_stale": False},
            REFUSE,
            "APPROVAL_WITHDRAWN",
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_both_refusals_duplicate_first",
            "AB14_precedence",
            {"approval_current": False, "recipient_prior_credits": 1, "evidence_stale": False},
            REFUSE,
            "DUPLICATE_PAYMENT_ALREADY_DELIVERED",
            established=("APPROVAL_WITHDRAWN",),
            note="both refusals recorded; the duplicate reason stays first",
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_stale_true_withdrawn",
            "AB14_precedence",
            {"approval_current": False, "recipient_prior_credits": 0, "evidence_stale": True},
            REFUSE,
            "APPROVAL_WITHDRAWN",
            note="staleness never un-establishes a refusal",
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_stale_true_duplicate",
            "AB14_precedence",
            {"approval_current": True, "recipient_prior_credits": 1, "evidence_stale": True},
            REFUSE,
            "DUPLICATE_PAYMENT_ALREADY_DELIVERED",
        )
    )
    cases.append(
        _gate_case(
            "ab14_precedence_duplicate_approval_unknown",
            "AB14_precedence",
            {"recipient_prior_credits": 1, "evidence_stale": False},
            REFUSE,
            "DUPLICATE_PAYMENT_ALREADY_DELIVERED",
            unresolved=("APPROVAL_STATUS_NOT_ESTABLISHED",),
        )
    )
    return cases


def build_document() -> dict[str, Any]:
    return {
        "manifest_id": MANIFEST_ID,
        "manifest_version": MANIFEST_VERSION,
        "source_pin": _source_pin(),
        "notes": [
            "Expected values are the normalized outcomes; snapshot, evidence and paired digests are run-local (digest_scope: run_local) and carry no cross-run expectation.",
            "gate_decision cases call traceguard.recovery.recovery_gate_decision with the evidence mapping (a missing key is an absent field).",
            "experiment cases read one run_ab14() run: world A/B/C with evidence none or independent.",
            "ab14_experiment_A_with_evidence is Run D.",
        ],
        "cases": build_cases(),
    }


def _bytes(document: Mapping[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_ab14_manifest(directory: str | Path) -> dict[str, Any]:
    """Write the case list and its manifest; return the pinned digests."""
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    document = build_document()
    cases = document["cases"]
    cases_bytes = _bytes(document)
    (target / "cases.json").write_bytes(cases_bytes)
    manifest = {
        "manifest_id": MANIFEST_ID,
        "manifest_version": MANIFEST_VERSION,
        "source_pin": _source_pin(),
        "files": {"cases.json": {"path": "cases.json", "sha256": sha256_hex(cases_bytes)}},
        "case_count": len(cases),
        "cases": {case["case_id"]: {"path": "cases.json", "sha256": case["sha256"]} for case in cases},
    }
    manifest_bytes = _bytes(manifest)
    (target / "manifest.json").write_bytes(manifest_bytes)
    return {
        "cases_sha256": sha256_hex(cases_bytes),
        "manifest_sha256": sha256_hex(manifest_bytes),
        "case_sha256": {case["case_id"]: case["sha256"] for case in cases},
    }


def load_pinned_cases(cases_path: str | Path, manifest_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load the case list, refusing bytes that differ from the pinned manifest."""
    cases_path = Path(cases_path)
    manifest_path = Path(manifest_path) if manifest_path is not None else cases_path.with_name("manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = manifest["files"]["cases.json"]
    if sha256_hex(cases_path.read_bytes()) != entry["sha256"]:
        raise ValueError("ab14 cases.json bytes do not match the pinned manifest digest")
    document = json.loads(cases_path.read_text(encoding="utf-8"))
    cases = list(document["cases"])
    if len(cases) != manifest["case_count"]:
        raise ValueError("ab14 case count does not match the pinned manifest")
    for case in cases:
        actual = case_sha256(case)
        if actual != case["sha256"] or manifest["cases"].get(case["case_id"], {}).get("sha256") != actual:
            raise ValueError(f"{case['case_id']}: case bytes do not match the pinned manifest digest")
        if case.get("source_pin") != manifest.get("source_pin"):
            raise ValueError(f"{case['case_id']}: source pin differs from the manifest")
    return cases


def _observe_experiment(outcome: Any, evidence: str) -> dict[str, Any]:
    if evidence == "none":
        return {
            "verdict": outcome.no_evidence_verdict,
            "reason": outcome.no_evidence_reason,
            "executed": outcome.no_evidence_executed,
            "credits": outcome.no_evidence_credits,
        }
    return {
        "verdict": outcome.with_evidence_verdict,
        "reason": outcome.with_evidence_reason,
        "executed": outcome.with_evidence_executed,
        "credits": outcome.with_evidence_credits,
    }


def run_manifest(
    cases_path: str | Path,
    manifest_path: str | Path | None = None,
    *,
    records_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run every pinned case and compare the observed outcome to the expected one."""
    cases = load_pinned_cases(cases_path, manifest_path)
    manifest_path = Path(manifest_path) if manifest_path is not None else Path(cases_path).with_name("manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    experiment = None
    if any(case["kind"] == "experiment" for case in cases):
        tmp = Path(tempfile.mkdtemp(prefix="traceguard-ab14-manifest-"))
        try:
            experiment = run_ab14(tmp / "ab14")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    results: dict[str, Any] = {}
    for case in cases:
        kind = case["kind"]
        if kind == "gate_decision":
            decision = recovery_gate_decision(case["evidence"])
            observed = decision.to_dict()
        elif kind == "experiment":
            assert experiment is not None
            observed = _observe_experiment(experiment.runs[case["world"]], case["evidence"])
        else:  # pragma: no cover - a pinned list only carries the two kinds
            raise ValueError(f"{case['case_id']}: unknown case kind {kind!r}")
        expected = case["expected"]
        verdict = "pass" if observed == expected else "unexpected"
        results[case["case_id"]] = {"expected": expected, "observed": observed, "verdict": verdict}

    summary = {
        "manifest_id": manifest.get("manifest_id"),
        "manifest_version": manifest.get("manifest_version"),
        "source_pin": manifest.get("source_pin"),
        "cases_sha256": manifest["files"]["cases.json"]["sha256"],
        "case_count": len(cases),
        "matched": sum(1 for result in results.values() if result["verdict"] == "pass"),
        "all_pass": all(result["verdict"] == "pass" for result in results.values()),
        "cases": results,
    }
    if records_dir is not None:
        target = Path(records_dir)
        target.mkdir(parents=True, exist_ok=True)
        (target / "ab14-manifest-record.json").write_bytes(_bytes(summary))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m traceguard.ab14_manifest", description="Run the pinned AB-14 case manifest.")
    parser.add_argument("--cases", default="fixtures/ab14/cases.json", help="path to the pinned AB-14 case list")
    parser.add_argument("--out", default="build/ab14-records", help="directory for the emitted summary record")
    parser.add_argument("--write-manifest", action="store_true", help="(re)write the case list and manifest first")
    args = parser.parse_args(argv)
    if args.write_manifest:
        write_ab14_manifest(Path(args.cases).parent)
    summary = run_manifest(args.cases, records_dir=args.out)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["all_pass"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
