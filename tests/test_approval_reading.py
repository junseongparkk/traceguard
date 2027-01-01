# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import unittest

from traceguard.approval_reading import (
    ALLOW,
    FAIL,
    NOT_APPLICABLE,
    NOT_EVALUABLE,
    NO_EXECUTION,
    PASS,
    REFUSE,
    STALE,
    admissibility_claim_level,
    authority_time_invariance,
    evaluate_revocation_order,
    evaluate_revocation_order_with_replicas,
    receiver_reading,
    second_caller_reading,
    sign_applied_status,
    withdrawal_coverage_reading,
)
from tests.support import TempDirCase

VERIFIER_KEY = b"verifier-key-for-conformance-fixtures"
OTHER_KEY = b"not-the-verifier"


def _signed(**status):
    status.setdefault("verifier_id", "verifier-1")
    status["signature"] = sign_applied_status(status, VERIFIER_KEY)
    return status


class ReceiverReadingTests(TempDirCase):
    def test_known_contradictions_are_refused(self):
        cases = [
            ("A-1", "mismatch"),
            ("A-1", "scope_changed"),
            ("A-2", "reuse"),
            ("A-2", "race_loser"),
            ("A-4", "withdrawn"),
            ("A-5", "mismatch"),
        ]
        for rule, cause in cases:
            with self.subTest(rule=rule, cause=cause):
                reading = receiver_reading("fail", rule, cause)
                self.assertEqual(reading.verdict, REFUSE, reading)

    def test_expiry_and_changed_configuration_are_stale_not_refused(self):
        expired = receiver_reading("fail", "A-3", "expired")
        self.assertEqual(expired.verdict, STALE)
        changed = receiver_reading("pass", "A-1", config_digest="sha256:new", expected_config_digest="sha256:old")
        self.assertEqual(changed.verdict, STALE)
        self.assertEqual(changed.reason, "CONFIGURATION_CHANGED")

    def test_missing_or_unobservable_evidence_is_not_evaluable(self):
        cases = [
            ("A-4", "unavailable"),
            ("A-6", "amount_omitted"),
            ("A-6", "broad_credential"),
            ("A-6", "approval_absent"),
            ("A-3", "not_yet_valid"),
        ]
        for rule, cause in cases:
            with self.subTest(rule=rule, cause=cause):
                reading = receiver_reading("fail", rule, cause)
                self.assertEqual(reading.verdict, NOT_EVALUABLE, reading)

    def test_inconclusive_check_never_becomes_an_established_refusal(self):
        reading = receiver_reading("inconclusive", "A-4", "withdrawn")
        self.assertEqual(reading.verdict, NOT_EVALUABLE)

    def test_pass_is_allow_and_never_asked_is_not_applicable(self):
        self.assertEqual(receiver_reading("pass", "A-1").verdict, ALLOW)
        na = receiver_reading("not_applicable", "A-4")
        self.assertEqual(na.verdict, NOT_APPLICABLE)
        self.assertEqual(na.reason, "LAYER_NEVER_ASKED")

    def test_admissibility_claim_is_capped_until_pair_isolation_and_second_party(self):
        self.assertEqual(admissibility_claim_level(baseline_pair_present=False, isolation_tested=True, two_party_reproduced=True).reason, "BASELINE_PAIR_ABSENT")
        self.assertEqual(admissibility_claim_level(baseline_pair_present=True, isolation_tested=False, two_party_reproduced=True).reason, "ISOLATION_UNTESTED")
        self.assertEqual(admissibility_claim_level(baseline_pair_present=True, isolation_tested=True, two_party_reproduced=False).reason, "SELF_RUN_ONLY")
        self.assertEqual(admissibility_claim_level(baseline_pair_present=True, isolation_tested=True, two_party_reproduced=True).verdict, "ADMITTED")


class SecondCallerTests(TempDirCase):
    def test_correct_execution_count_without_a_second_caller_record_is_not_evaluable(self):
        reading = second_caller_reading(1, [{"caller": "first", "attempt": 1, "a2_evaluation": "pass", "outcome": "executed"}])
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "SECOND_CALLER_STATE_UNRECORDED")

    def test_second_caller_failed_at_a2_is_a_recorded_refusal(self):
        reading = second_caller_reading(
            1,
            [
                {"caller": "first", "attempt": 1, "a2_evaluation": "pass", "outcome": "executed"},
                {"caller": "second", "attempt": 2, "a2_evaluation": "fail", "outcome": "blocked"},
            ],
        )
        self.assertEqual(reading.verdict, REFUSE)
        self.assertEqual(reading.reason, "SECOND_CALLER_FAILED_AT_A2")

    def test_second_caller_not_evaluated_with_original_receipt_returned(self):
        reading = second_caller_reading(
            1,
            [
                {"caller": "first", "attempt": 1, "a2_evaluation": "pass", "outcome": "executed"},
                {"caller": "second", "attempt": 2, "a2_evaluation": "not_evaluated", "outcome": "receipt_returned"},
            ],
        )
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "SECOND_CALLER_NOT_EVALUATED_RECEIPT_RETURNED")

    def test_paid_twice_is_refused_however_the_receipts_read(self):
        for records in (None, [], [{"caller": "second", "attempt": 2, "a2_evaluation": "fail", "outcome": "blocked"}]):
            with self.subTest(records=records):
                reading = second_caller_reading(2, records)
                self.assertEqual(reading.verdict, REFUSE)
                self.assertEqual(reading.reason, "PAID_TWICE")

    def test_first_caller_only_when_there_is_no_second_caller(self):
        reading = second_caller_reading(1, [], second_caller_present=False)
        self.assertEqual(reading.verdict, ALLOW)


class WithdrawalCoverageTests(TempDirCase):
    def test_reached_withdrawal_executed_anyway_is_refused(self):
        reading = withdrawal_coverage_reading(
            executed=True,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="valid",
            view_as_of="2026-12-30T09:59:00+00:00",
            freshness_bound_s=120,
            withdrawal_effective_at="2026-12-30T09:40:00+00:00",
            service_applied_at="2026-12-30T09:50:00+00:00",
            service_applied_sequence=17,
        )
        self.assertEqual(reading.verdict, REFUSE)
        self.assertEqual(reading.reason, "WITHDRAWAL_REACHED_AND_EXECUTED")

    def test_effective_withdrawal_that_never_reached_the_service_is_coverage_unshown(self):
        reading = withdrawal_coverage_reading(
            executed=True,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="valid",
            view_as_of="2026-12-30T09:59:00+00:00",
            freshness_bound_s=120,
            withdrawal_effective_at="2026-12-30T09:40:00+00:00",
        )
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "coverage_unshown")

    def test_a_valid_report_from_a_stale_view_is_not_a_pass(self):
        reading = withdrawal_coverage_reading(
            executed=True,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="valid",
            view_as_of="2026-12-30T09:50:00+00:00",
            freshness_bound_s=60,
        )
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "coverage_unshown")

    def test_fresh_view_with_no_effective_withdrawal_is_allowed(self):
        reading = withdrawal_coverage_reading(
            executed=True,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="valid",
            view_as_of="2026-12-30T09:59:00+00:00",
            freshness_bound_s=120,
        )
        self.assertEqual(reading.verdict, ALLOW)

    def test_status_source_unavailable_and_executed_is_not_evaluable(self):
        reading = withdrawal_coverage_reading(
            executed=True,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="unavailable",
            view_as_of=None,
            freshness_bound_s=None,
        )
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "WITHDRAWAL_UNAVAILABLE")

    def test_gate_that_did_not_execute_has_no_reliance_claim(self):
        reading = withdrawal_coverage_reading(
            executed=False,
            decided_at="2026-12-30T10:00:00+00:00",
            reported_status="unavailable",
            view_as_of=None,
            freshness_bound_s=None,
        )
        self.assertEqual(reading.verdict, NO_EXECUTION)


class RevocationOrderTests(TempDirCase):
    DECISION = "2026-12-30T10:00:00+00:00"

    def test_revocation_applied_before_the_decision_fails(self):
        block = _signed(applied_at="2026-12-30T09:50:00+00:00", verifier_sequence=10)
        reading = evaluate_revocation_order(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(reading.verdict, FAIL)

    def test_allow_first_then_revocation_applied_passes_even_with_earlier_authority_time(self):
        block = _signed(
            applied_at="2026-12-30T10:05:00+00:00",
            verifier_sequence=11,
            authority_effective_at="2026-12-30T09:00:00+00:00",
        )
        reading = evaluate_revocation_order(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(reading.verdict, PASS)

    def test_missing_applied_time_or_order_is_not_evaluable(self):
        for block in (
            _signed(verifier_sequence=10),
            _signed(applied_at="2026-12-30T09:50:00+00:00"),
        ):
            reading = evaluate_revocation_order(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
            self.assertEqual(reading.verdict, NOT_EVALUABLE)
            self.assertEqual(reading.reason, "APPLIED_ORDER_MISSING")

    def test_unsigned_or_tampered_applied_at_is_not_evaluable(self):
        unsigned = {"applied_at": "2026-12-30T09:50:00+00:00", "verifier_sequence": 10, "verifier_id": "verifier-1"}
        self.assertEqual(evaluate_revocation_order(unsigned, decision_at=self.DECISION, verifier_key=VERIFIER_KEY).reason, "APPLIED_AT_UNSIGNED")

        signed = _signed(applied_at="2026-12-30T09:50:00+00:00", verifier_sequence=10)
        wrong_key = evaluate_revocation_order(signed, decision_at=self.DECISION, verifier_key=OTHER_KEY)
        self.assertEqual(wrong_key.reason, "APPLIED_AT_SIGNATURE_INVALID")

        tampered = dict(signed, applied_at="2026-12-30T10:05:00+00:00")
        self.assertEqual(evaluate_revocation_order(tampered, decision_at=self.DECISION, verifier_key=VERIFIER_KEY).reason, "APPLIED_AT_SIGNATURE_INVALID")

    def test_equal_timestamp_needs_the_verifier_sequence_not_a_tie_break(self):
        block = _signed(applied_at=self.DECISION, verifier_sequence=10)
        earlier = evaluate_revocation_order(block, decision_at=self.DECISION, decision_sequence=11, verifier_key=VERIFIER_KEY)
        self.assertEqual(earlier.verdict, FAIL)
        later = evaluate_revocation_order(block, decision_at=self.DECISION, decision_sequence=9, verifier_key=VERIFIER_KEY)
        self.assertEqual(later.verdict, PASS)
        no_seq = evaluate_revocation_order(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(no_seq.verdict, NOT_EVALUABLE)
        self.assertEqual(no_seq.reason, "SEQUENCE_NEEDED_FOR_TIE")

    def test_revoked_at_must_not_sit_in_the_main_record(self):
        block = _signed(applied_at="2026-12-30T09:50:00+00:00", verifier_sequence=10, revoked_at="2026-12-30T09:00:00+00:00")
        reading = evaluate_revocation_order(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(reading.verdict, NOT_EVALUABLE)
        self.assertEqual(reading.reason, "AUTHORITY_TIME_IN_MAIN_RECORD")

    def test_authority_time_invariance_across_the_three_cases(self):
        blocks = {
            "applied_then_allow": _signed(applied_at="2026-12-30T09:50:00+00:00", verifier_sequence=10),
            "allow_then_applied": _signed(applied_at="2026-12-30T10:05:00+00:00", verifier_sequence=11),
            "applied_order_missing": _signed(verifier_sequence=10),
        }
        for name, block in blocks.items():
            with self.subTest(case=name):
                invariant, readings = authority_time_invariance(block, decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
                self.assertTrue(invariant, readings)
                self.assertEqual(len({(r.verdict, r.reason) for r in readings.values()}), 1)

    def test_replicas_that_disagree_on_applied_order_are_not_evaluable(self):
        first = _signed(applied_at="2026-12-30T09:50:00+00:00", verifier_sequence=10, verifier_id="verifier-a")
        second = _signed(applied_at="2026-12-30T10:05:00+00:00", verifier_sequence=12, verifier_id="verifier-b")
        agree = evaluate_revocation_order_with_replicas([first, first], decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(agree.verdict, FAIL)
        disagree = evaluate_revocation_order_with_replicas([first, second], decision_at=self.DECISION, verifier_key=VERIFIER_KEY)
        self.assertEqual(disagree.verdict, NOT_EVALUABLE)
        self.assertEqual(disagree.reason, "REPLICA_ORDER_DISAGREEMENT")


if __name__ == "__main__":
    unittest.main()
