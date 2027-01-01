# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import copy
import json
import unittest
from pathlib import Path

from traceguard.reliance import (
    ALLOW,
    ALLOW_CONDITIONAL,
    ESCALATE,
    NEGATIVE_CASES,
    NOT_EVALUABLE,
    REFUSE,
    STALE,
    VERDICT_VOCABULARY,
    verify_reliance_record,
)
from tests.support import TempDirCase

FIXTURES = Path(__file__).parent / "fixtures" / "reliance"


def _apply_patch(record, patch):
    cursor = record
    parts = patch["path"].split(".")
    for part in parts[:-1]:
        cursor = cursor[part]
    if patch["op"] == "delete":
        cursor.pop(parts[-1], None)
    elif patch["op"] == "set":
        cursor[parts[-1]] = copy.deepcopy(patch["value"])
    else:
        raise AssertionError(f"unknown patch op {patch['op']}")


class RelianceFixtureTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.base = json.loads((FIXTURES / "base_record.json").read_text(encoding="utf-8"))
        self.receipt = json.loads((FIXTURES / "receipt.json").read_text(encoding="utf-8"))
        self.cases = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))

    def _run_case(self, case):
        record = copy.deepcopy(self.base)
        for patch in case.get("patches", []):
            _apply_patch(record, patch)
        rule = {
            "ruleDigest": self.base["ruleDigest"],
            "requiresWriteRecheck": True,
            "supersededAt": None,
        }
        rule.update(case.get("rule_override", {}))
        receipt = dict(self.receipt)
        receipt.update(case.get("receipt_override", {}))
        args = case.get("args", {})
        kwargs = {
            "receipt": receipt,
            "rule": rule,
            "previous_record_hash": args.get("previous_record_hash", self.base["prevHash"]),
            "recomputed_check_result": args.get("recomputed_check_result", "ESTABLISHED"),
        }
        for key in ("participant_valid_from", "participant_valid_until", "now"):
            if key in args:
                kwargs[key] = args[key]
        return verify_reliance_record(record, **kwargs)

    def test_every_fixture_case_matches_its_expected_verdict(self):
        for case in self.cases:
            with self.subTest(case=case["name"]):
                verdict = self._run_case(case)
                self.assertEqual(verdict.state, case["expect_state"], verdict)
                self.assertEqual(verdict.reason, case["expect_reason"], verdict)
                if "expect_arrival_source" in case:
                    self.assertEqual(verdict.arrival_source, case["expect_arrival_source"])

    def test_clean_record_is_the_only_allow(self):
        allows = [c for c in self.cases if c["expect_state"] in (ALLOW, ALLOW_CONDITIONAL)]
        self.assertEqual([c["name"] for c in allows].count("clean_anchored"), 1)
        self.assertEqual(
            [c["name"] for c in allows],
            [
                "clean_anchored",
                "clean_self_signed_with_anchor_deadline",
                "arrival_source_self_reported_is_readable",
                "withdrawal_recorded_after_write_is_not_a_refusal",
            ],
        )

    def test_arrival_source_is_echoed_and_distinguishable(self):
        ingress = self._run_case({"name": "ingress", "patches": [], "expect_state": ALLOW, "expect_reason": "CLEAN"})
        self.assertEqual(ingress.arrival_source, "ingress_log")
        self_reported = self._run_case(
            {"name": "self", "patches": [{"op": "set", "path": "arrival_source", "value": "self_reported"}], "expect_state": ALLOW, "expect_reason": "CLEAN"}
        )
        self.assertEqual(self_reported.arrival_source, "self_reported")
        self.assertNotEqual(ingress.arrival_source, self_reported.arrival_source)

    def test_absent_receipt_arrival_never_reads_as_in_time(self):
        for patch in (
            {"op": "delete", "path": "receiptArrivedAt"},
            {"op": "set", "path": "receiptArrivedAt", "value": None},
        ):
            case = {"name": "absent", "patches": [patch], "expect_state": NOT_EVALUABLE, "expect_reason": "RECEIPT_ARRIVAL_ABSENT"}
            verdict = self._run_case(case)
            self.assertEqual(verdict.state, NOT_EVALUABLE)
            self.assertEqual(verdict.reason, "RECEIPT_ARRIVAL_ABSENT")

    def test_refuse_and_not_evaluable_are_split_by_kind(self):
        refuse_reasons = {
            "PUBLISHED_DIGEST_MISMATCH",
            "CHECK_RESULT_MISMATCH",
            "PREV_HASH_MISMATCH",
            "WITHDRAWAL_BEFORE_WRITE",
            "CHECK_NOT_ESTABLISHED",
            "HOLD_BUT_WRITTEN",
        }
        not_evaluable_reasons = {
            "RECEIPT_ARRIVAL_ABSENT",
            "RECEIPT_AFTER_DECISION",
            "NO_WRITE_RECHECK",
            "NO_WITHDRAWAL_CHECK",
            "WITHDRAWAL_STATUS_UNAVAILABLE",
            "ARRIVAL_SOURCE_ABSENT",
        }
        seen = {c["expect_reason"]: c["expect_state"] for c in self.cases}
        for reason in refuse_reasons:
            self.assertEqual(seen[reason], REFUSE, reason)
        for reason in not_evaluable_reasons:
            self.assertEqual(seen[reason], NOT_EVALUABLE, reason)

    def test_named_negative_cases_are_all_covered_by_fixtures(self):
        seen = {c["expect_reason"]: c["expect_state"] for c in self.cases}
        for reason, state in NEGATIVE_CASES.items():
            self.assertIn(reason, seen, f"missing fixture for {reason}")
            self.assertEqual(seen[reason], state, reason)

    def test_a_known_mismatch_is_never_softened_to_uncertainty(self):
        # a record with both a contradiction and missing arrival time is REFUSE:
        # a known mismatch outranks missing evidence.
        case = {
            "name": "both",
            "patches": [
                {"op": "delete", "path": "receiptArrivedAt"},
                {"op": "set", "path": "publishedDigest", "value": "sha256:" + "1" * 64},
            ],
            "expect_state": REFUSE,
            "expect_reason": "PUBLISHED_DIGEST_MISMATCH",
        }
        verdict = self._run_case(case)
        self.assertEqual(verdict.state, REFUSE)

    def test_missing_evidence_is_never_a_pass(self):
        for case in self.cases:
            if case["expect_reason"] in ("RECEIPT_ARRIVAL_ABSENT", "ARRIVAL_SOURCE_ABSENT", "NO_WRITE_RECHECK", "NO_WITHDRAWAL_CHECK"):
                self.assertEqual(self._run_case(case).state, NOT_EVALUABLE, case["name"])

    def test_rule_superseded_after_decision_escalates_never_auto_allows(self):
        verdict = self._run_case(
            {"name": "sup", "patches": [], "rule_override": {"supersededAt": "2026-12-29T10:03:00+00:00"}, "expect_state": ESCALATE, "expect_reason": "RULE_SUPERSEDED_AFTER_DECISION"}
        )
        self.assertEqual(verdict.state, ESCALATE)

    def test_team_change_is_refused(self):
        verdict = self._run_case(
            {
                "name": "team-change",
                "patches": [
                    {"op": "set", "path": "withdrawal_check.result", "value": "withdrawn"},
                    {"op": "set", "path": "withdrawal_check.verifiedAt", "value": "2026-12-29T10:04:00+00:00"},
                    {"op": "set", "path": "withdrawal_check.source", "value": "review-registry:reviewer-removed"},
                ],
                "expect_state": REFUSE,
                "expect_reason": "WITHDRAWAL_BEFORE_WRITE",
            }
        )
        self.assertEqual(verdict.state, REFUSE)
        self.assertEqual(verdict.reason, "WITHDRAWAL_BEFORE_WRITE")

    def test_six_word_verdict_vocabulary_is_complete(self):
        self.assertEqual(list(VERDICT_VOCABULARY), ["ALLOW", "ALLOW_CONDITIONAL", "NOT EVALUABLE", "STALE", "REFUSE", "ESCALATE"])
        seen = {case["expect_state"] for case in self.cases}
        self.assertEqual(seen, {ALLOW, ALLOW_CONDITIONAL, NOT_EVALUABLE, STALE, REFUSE, ESCALATE})
        # the fields the hai-teams record adds are all exercised by fixture cases
        names = {case["name"] for case in self.cases}
        for name in ("arrival_source_absent", "arrival_source_self_reported_is_readable", "withdrawal_check_absent", "self_signed_without_anchor_deadline", "clean_self_signed_with_anchor_deadline"):
            self.assertIn(name, names)

    def test_stale_rule_is_not_a_contradiction(self):
        verdict = self._run_case(
            {"name": "stale", "patches": [], "rule_override": {"supersededAt": "2026-12-29T09:00:00+00:00"}, "expect_state": STALE, "expect_reason": "RULE_SUPERSEDED_BEFORE_DECISION"}
        )
        self.assertEqual(verdict.state, STALE)
        self.assertNotEqual(verdict.state, REFUSE)


if __name__ == "__main__":
    unittest.main()
