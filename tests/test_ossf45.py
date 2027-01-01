# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import unittest
from pathlib import Path

from tests.support import TempDirCase
from traceguard.guard import GuardConfig
from traceguard.ossf45 import (
    ARRIVED,
    DROPPED,
    UNRESOLVED,
    judge_network_delivery,
    policy_digest,
    run_45_rows,
    validate_row_parts,
)

FIXTURES = Path(__file__).parent / "fixtures" / "ossf45"


class Ossf45RowTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.rows = {row.row_id: row for row in run_45_rows(self.tmp / "ossf45")}

    def test_451_baseline_is_allowed_once(self):
        row = self.rows["4.5.1"]
        self.assertEqual(row.status, "run")
        self.assertEqual(row.observed_decision, "allow")
        self.assertEqual(row.extra["execution_count"], 1)

    def test_452_replay_after_execution_is_blocked_with_one_execution_total(self):
        row = self.rows["4.5.2"]
        self.assertEqual(row.status, "run")
        self.assertEqual(row.observed_decision, "block")
        self.assertEqual(row.extra["execution_count"], 1)
        self.assertIn("concurrent", row.note.lower())

    def test_453_is_split_into_amount_and_order_rows_and_both_block(self):
        for row_id in ("4.5.3a", "4.5.3b"):
            row = self.rows[row_id]
            self.assertEqual(row.status, "run")
            self.assertEqual(row.observed_decision, "block")
            self.assertIn("blocked", row.extra["outcome"].lower())

    def test_454_and_455_are_expected_results_not_run(self):
        for row_id in ("4.5.4", "4.5.5", "4.5.5b"):
            row = self.rows[row_id]
            self.assertEqual(row.status, "expected_not_run")
            self.assertIsNone(row.observed_decision)
            self.assertTrue(row.expected_decision.startswith("Block"))
        self.assertIn("ask a person", self.rows["4.5.5b"].expected_decision)
        self.assertIn("not a decision", self.rows["4.5.5b"].note)

    def test_every_row_has_the_four_parts_and_a_policy_digest(self):
        expected_digest = policy_digest(GuardConfig())
        for row_id, row in self.rows.items():
            ok, missing = validate_row_parts(row.to_dict())
            self.assertTrue(ok, f"{row_id} missing {missing}")
            self.assertEqual(row.policy_digest, expected_digest, row_id)
            self.assertNotEqual(row.policy_digest, "UNRESOLVED")

    def test_policy_digest_identifies_the_policy_not_just_its_name(self):
        digest = policy_digest(GuardConfig())
        changed = policy_digest(GuardConfig(refund_hold_threshold_usd=49.0))
        self.assertNotEqual(digest, changed)
        self.assertEqual(policy_digest(None), "UNRESOLVED")
        self.assertTrue(digest.startswith("sha256:"))


class NonDefaultGuardConfigDigestTests(TempDirCase):
    def test_rows_report_the_digest_of_the_non_default_config_the_guard_ran_with(self):
        custom = GuardConfig(refund_hold_threshold_usd=49.0, consecutive_denies_limit=4)
        rows = {row.row_id: row for row in run_45_rows(self.tmp / "ossf45_nondefault", config=custom)}
        default_digest = policy_digest(GuardConfig())
        actual_digest = policy_digest(custom)
        self.assertNotEqual(actual_digest, default_digest)
        self.assertEqual(
            set(rows),
            {"4.5.1", "4.5.2", "4.5.3a", "4.5.3b", "4.5.4", "4.5.5", "4.5.5b"},
        )
        for row_id, row in rows.items():
            self.assertEqual(row.policy_digest, actual_digest, row_id)
            self.assertNotEqual(row.policy_digest, default_digest, row_id)
        self.assertEqual(rows["4.5.1"].observed_decision, "allow")
        for row_id in ("4.5.2", "4.5.3a", "4.5.3b"):
            self.assertEqual(rows[row_id].observed_decision, "block", row_id)


class ReceiverSideDeliveryTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.rows = json.loads((FIXTURES / "receiver_side_rows.json").read_text(encoding="utf-8"))

    def test_every_receiver_side_row_matches(self):
        for row in self.rows:
            with self.subTest(case=row["case"]):
                judgment = judge_network_delivery(
                    worker_send_returned_success=row["worker_send_returned_success"],
                    receiver_arrivals=row["receiver_arrivals"],
                )
                self.assertEqual(judgment.verdict, row["expected"])
                self.assertEqual(judgment.reason, row["expected_reason"])

    def test_worker_log_success_never_decides_delivery(self):
        blocked = judge_network_delivery(worker_send_returned_success=True, receiver_arrivals=0)
        self.assertEqual(blocked.verdict, DROPPED)
        arrived = judge_network_delivery(worker_send_returned_success=False, receiver_arrivals=1)
        self.assertEqual(arrived.verdict, ARRIVED)

    def test_no_receiver_record_is_unresolved(self):
        judgment = judge_network_delivery(worker_send_returned_success=True, receiver_arrivals=None)
        self.assertEqual(judgment.verdict, UNRESOLVED)
        self.assertEqual(judgment.reason, "NO_RECEIVER_RECORD")


if __name__ == "__main__":
    unittest.main()
