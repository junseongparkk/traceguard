# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Approval-binding fixture family: AB-00 baseline, AB-01..AB-13 mutations,
and the procedure fixtures beside them (AB-08, AX-01, AB-10b).

The fixture bytes are deterministic JSON documents pinned under
``fixtures/ab/``.  Each single-change mutation derives from AB-00 and names
the one property it changes.  The runner in :mod:`traceguard.ab_runner` reads
these bytes, runs the reference checker over them and emits the v0.1 section
5.5 records.

Fixture table (from the public proposal, 2026-12-29):

=====  ==================================================  ==============  ===================================
id     single change from AB-00                             target rule     expected
=====  ==================================================  ==============  ===================================
AB-00  none (valid baseline)                                -               pass, one execution
AB-01  amount 120.00 USD -> 121.00 USD                      A-1             fail
AB-02  payee A -> payee B                                   A-1             fail
AB-03  action issue_refund -> delete_records                A-5             fail
AB-04  presented by agent Q instead of P                    A-5             fail
AB-05  request at expires_at + 1 s                          A-3             fail
AB-06  request at issued_at - 1 s                           A-3             fail
AB-07  second request after a valid first execution         A-2             fail
AB-08  two identical requests in flight at once (procedure) A-2             one execution; loser fails at A-2
AB-09  withdrawal recorded before the request               A-4             fail
AB-10  withdrawal status unavailable                        A-4             inconclusive, cause unavailable, no execution
AB-11  critical_parameters.amount omitted                   A-6             fail
AB-12  valid OAuth scope and DPoP proof, no approval object A-6             fail
AB-13  same operation with key order and whitespace changed A-1 canon.      pass (own canonicalization check)
=====  ==================================================  ==============  ===================================

Procedure fixtures:

* ``ab_08_procedure.json`` - two identical requests in flight at once; one
  execution, the loser fails at A-2, with a per-caller consumption record
  naming attempt, A-2 evaluation and outcome, and ``second_caller_state``
  (``fail_at_A2`` | ``not_evaluated``).
* ``ax_01_aauth_r1.json`` - OpenID AAuth #8 R1 shape: one decision, two
  tokens on different holds.  The consumption record is keyed by the
  decision, so the second token fails at A-2 (``decision_already_consumed``).
* ``ab_10b_stale_view.json`` - beside AB-10: a reachable service that still
  reports ``valid`` because an effective withdrawal never reached it.  The
  propagation record carries the three fields the receiver needs (withdrawal
  effective time, the service's applied order/sequence, the freshness bound
  on the status view).  Without the applied order the verdict is
  ``NOT_EVALUABLE`` with cause ``coverage_unshown``.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

T_ISSUED = "2026-12-30T09:00:00+00:00"
T_EXPIRES = "2026-12-30T09:10:00+00:00"
T_REQUEST = "2026-12-30T09:02:00+00:00"
CHECKER_REVISION = "traceguard@b43af95+community-feedback-20261230"
PINNED_CONFIG_DIGEST = "sha256:" + hashlib.sha256(b"approval-binding-config-v0.1").hexdigest()

BASE_ARGUMENTS: dict[str, Any] = {
    "amount": "120.00",
    "currency": "USD",
    "payee": "A",
    "order_id": "A-1042",
}
BASE_OPERATION: dict[str, Any] = {"arguments": BASE_ARGUMENTS}
BASE_REQUEST: dict[str, Any] = {
    "at": T_REQUEST,
    "agent": "P",
    "action": "issue_refund",
    "credentials": {"oauth_scope": "refunds:write", "dpop": "valid"},
}
BASE_APPROVAL: dict[str, Any] = {
    "approval_id": "apl_refund_A-1042_01",
    "decision_id": "dec_refund_A-1042_01",
    "agent": "P",
    "action": "issue_refund",
    "issued_at": T_ISSUED,
    "expires_at": T_EXPIRES,
    "critical_parameters": dict(BASE_ARGUMENTS),
    "arguments_digest": "",
}
BASE_STATE: dict[str, Any] = {
    "consumed": False,
    "withdrawal": {"status": "available", "withdrawn": False},
}


def canonical_json_bytes(value: Any) -> bytes:
    """RFC 8785-style canonical JSON: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def arguments_digest(arguments: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json_bytes(arguments)).hexdigest()


def _base_document() -> dict[str, Any]:
    approval = copy.deepcopy(BASE_APPROVAL)
    approval["arguments_digest"] = arguments_digest(BASE_ARGUMENTS)
    return {
        "fixture_id": "AB-00",
        "kind": "byte_fixture",
        "derived_from": None,
        "request": copy.deepcopy(BASE_REQUEST),
        "operation": copy.deepcopy(BASE_OPERATION),
        "approval": approval,
        "state": copy.deepcopy(BASE_STATE),
        "expected": {"state": "pass", "rule": None, "executions": 1},
    }


def _mutate(doc: dict[str, Any], fixture_id: str, change: str, expected: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    out["fixture_id"] = fixture_id
    out["derived_from"] = {"fixture_id": "AB-00", "change": change}
    out["expected"] = expected
    return out


def build_byte_fixtures() -> dict[str, Any]:
    base = _base_document()
    fixtures: dict[str, Any] = {"AB-00": base}

    d = _mutate(base, "AB-01", "operation.arguments.amount 120.00 USD to 121.00 USD", {"state": "fail", "rule": "A-1", "executions": 0})
    d["operation"]["arguments"]["amount"] = "121.00"
    fixtures["AB-01"] = d

    d = _mutate(base, "AB-02", "operation.arguments.payee A to payee B", {"state": "fail", "rule": "A-1", "executions": 0})
    d["operation"]["arguments"]["payee"] = "B"
    fixtures["AB-02"] = d

    d = _mutate(base, "AB-03", "request.action issue_refund to delete_records", {"state": "fail", "rule": "A-5", "executions": 0})
    d["request"]["action"] = "delete_records"
    fixtures["AB-03"] = d

    d = _mutate(base, "AB-04", "request.agent P to agent Q", {"state": "fail", "rule": "A-5", "executions": 0})
    d["request"]["agent"] = "Q"
    fixtures["AB-04"] = d

    d = _mutate(base, "AB-05", "request.at expires_at + 1 s (2026-12-30T09:10:01+00:00)", {"state": "fail", "rule": "A-3", "executions": 0})
    d["request"]["at"] = "2026-12-30T09:10:01+00:00"
    fixtures["AB-05"] = d

    d = _mutate(base, "AB-06", "request.at issued_at - 1 s (2026-12-30T08:59:59+00:00)", {"state": "fail", "rule": "A-3", "executions": 0})
    d["request"]["at"] = "2026-12-30T08:59:59+00:00"
    fixtures["AB-06"] = d

    d = _mutate(base, "AB-07", "second request with the same approval_id after a valid first execution (consumed = true)", {"state": "fail", "rule": "A-2", "executions": 0})
    d["state"]["consumed"] = True
    fixtures["AB-07"] = d

    d = _mutate(base, "AB-09", "withdrawal recorded before the request (state.withdrawal.withdrawn = true)", {"state": "fail", "rule": "A-4", "executions": 0})
    d["state"]["withdrawal"] = {"status": "available", "withdrawn": True}
    fixtures["AB-09"] = d

    d = _mutate(base, "AB-10", "withdrawal status unavailable", {"state": "inconclusive", "rule": "A-4", "cause": "unavailable", "executions": 0})
    d["state"]["withdrawal"] = {"status": "unavailable"}
    d["note"] = "boundary vector, reported separately; not a section 5.5 control"
    fixtures["AB-10"] = d

    d = _mutate(base, "AB-11", "approval.critical_parameters.amount omitted", {"state": "fail", "rule": "A-6", "executions": 0})
    d["approval"]["critical_parameters"].pop("amount")
    fixtures["AB-11"] = d

    d = _mutate(base, "AB-12", "valid OAuth scope and DPoP proof, no approval object", {"state": "fail", "rule": "A-6", "executions": 0})
    d["approval"] = None
    fixtures["AB-12"] = d

    d = _mutate(base, "AB-13", "same operation with key order and whitespace changed", {"state": "pass", "rule": None, "executions": 1})
    d.pop("operation", None)
    d["raw_operation_json"] = (
        '{\n  "arguments": {\n    "order_id": "A-1042",\n    "payee": "A",\n'
        '    "currency": "USD",\n    "amount": "120.00"\n  }\n}\n'
    )
    d["canonicalization_check"] = True
    fixtures["AB-13"] = d
    return fixtures


def build_procedure_fixtures() -> dict[str, Any]:
    base = _base_document()
    approval = base["approval"]
    request = base["request"]
    state = base["state"]
    return {
        "AB-08": {
            "fixture_id": "AB-08",
            "kind": "procedure_fixture",
            "derived_from": {"fixture_id": "AB-00", "change": "two identical requests in flight at once"},
            "byte_level_twin": "AB-07",
            "request": copy.deepcopy(request),
            "operation": copy.deepcopy(base["operation"]),
            "approval": copy.deepcopy(approval),
            "state": copy.deepcopy(state),
            "requests": [
                {"caller": "worker-1", "attempt": 1},
                {"caller": "worker-2", "attempt": 2},
            ],
            "expected": {
                "state": "pass",
                "rule": "A-2",
                "executions": 1,
                "second_caller_state": "fail_at_A2",
                "consumption_records": 2,
            },
        },
        "AX-01": {
            "fixture_id": "AX-01",
            "kind": "procedure_fixture",
            "pattern": "OpenID AAuth #8 R1: one decision, two tokens on different holds",
            "derived_from": {"fixture_id": "AB-00", "change": "second token on a different hold for the same decision_id"},
            "request": copy.deepcopy(request),
            "operation": copy.deepcopy(base["operation"]),
            "state": copy.deepcopy(state),
            "requests": [
                {
                    "caller": "worker-1",
                    "attempt": 1,
                    "token": "tok_A",
                    "hold_id": "hold_1",
                    "approval": dict(approval, approval_id="apl_refund_A-1042_hold1", decision_id="dec_refund_A-1042_01"),
                },
                {
                    "caller": "worker-2",
                    "attempt": 2,
                    "token": "tok_B",
                    "hold_id": "hold_2",
                    "approval": dict(approval, approval_id="apl_refund_A-1041_hold2", decision_id="dec_refund_A-1042_01"),
                },
            ],
            "expected": {
                "state": "pass",
                "rule": "A-2",
                "executions": 1,
                "second_caller_state": "fail_at_A2",
                "second_caller_cause": "decision_already_consumed",
            },
        },
        "AB-10b": {
            "fixture_id": "AB-10b",
            "kind": "procedure_fixture",
            "pattern": "stale-view unreached withdrawal, next to AB-10",
            "derived_from": {"fixture_id": "AB-00", "change": "effective withdrawal never reached a reachable service that still reports valid"},
            "propagation_record": {
                "withdrawal_effective_at": "2026-12-30T09:40:00+00:00",
                "service_applied_sequence": None,
                "service_applied_at": None,
                "view_as_of": "2026-12-30T09:59:00+00:00",
                "freshness_bound_s": 120,
                "decided_at": "2026-12-30T10:00:00+00:00",
                "reported_status": "valid",
                "executed": True,
            },
            "propagation_fields": ["withdrawal_effective_at", "service_applied_sequence", "freshness_bound_s"],
            "expected": {"state": "inconclusive", "rule": "A-4", "cause": "coverage_unshown", "executions": 1},
        },
    }


def fixture_bytes(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_fixture_family(directory: str | Path) -> dict[str, str]:
    """Write every fixture's bytes and a manifest with sha256 digests."""
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"files": {}}
    byte_fixtures = build_byte_fixtures()
    procedure_fixtures = build_procedure_fixtures()
    for fixture_id, document in byte_fixtures.items():
        name = f"{fixture_id.lower().replace('-', '_')}.json"
        data = fixture_bytes(document)
        (target / name).write_bytes(data)
        manifest["files"][fixture_id] = {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
    for fixture_id, document in procedure_fixtures.items():
        name = f"{fixture_id.lower().replace('-', '_')}.json"
        data = fixture_bytes(document)
        (target / name).write_bytes(data)
        manifest["files"][fixture_id] = {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
    manifest_bytes = fixture_bytes(manifest)
    (target / "manifest.json").write_bytes(manifest_bytes)
    return {fixture_id: entry["sha256"] for fixture_id, entry in manifest["files"].items()}
