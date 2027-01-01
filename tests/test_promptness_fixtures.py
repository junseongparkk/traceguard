# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import shutil
import unittest
from pathlib import Path

from tests.support import TempDirCase
from traceguard import promptness_fixtures
from traceguard.approval_reading import evaluate_revocation_order
from traceguard.promptness_fixtures import (
    COMMIT_PIN,
    FULL_PROFILE,
    NO_BOUND_PROFILE,
    REVOCATION_ID,
    UNVERSIONED_PROFILE,
    VERIFIER_KEY,
    case_sha256,
    load_pinned_cases,
    pending_binding_problem,
    pending_signature,
    pending_signature_valid,
    promptness_reading,
    promptness_signature_valid,
    reliance_cap,
    signed_pending_observation,
    write_promptness_fixtures,
)

REPO_FIXTURES = Path(__file__).parent.parent / "fixtures" / "promptness"


class PromptnessPinTests(TempDirCase):
    def test_fixture_bytes_are_deterministic_and_match_the_committed_pin(self):
        first = write_promptness_fixtures(self.tmp / "a")
        second = write_promptness_fixtures(self.tmp / "b")
        self.assertEqual(first, second)
        committed = json.loads((REPO_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(first["profile_sha256"], committed["profile"]["sha256"])
        self.assertEqual(first["cases_sha256"], committed["files"]["cases.json"]["sha256"])
        self.assertEqual(first["manifest_sha256"], promptness_fixtures.sha256_hex((REPO_FIXTURES / "manifest.json").read_bytes()))
        self.assertEqual(first["case_sha256"], {case_id: entry["sha256"] for case_id, entry in committed["cases"].items()})
        for name in ("profile.md", "cases.json", "manifest.json"):
            self.assertEqual((REPO_FIXTURES / name).read_bytes(), (self.tmp / "a" / name).read_bytes(), name)

    def test_twenty_one_cases_pinned_with_sha256_and_commit_pin(self):
        cases = load_pinned_cases(REPO_FIXTURES / "cases.json")
        self.assertEqual(len(cases), 21)
        self.assertEqual(
            [case["case_id"] for case in cases],
            [
                "P01_within_bound_30s",
                "P02_at_bound_60s",
                "P03_over_bound_61s",
                "P04_received_at_absent",
                "P05_equal_times_receipt_first",
                "P06_equal_times_application_before_receipt",
                "P07_negative_delay",
                "P08_no_bound_named",
                "P09_bound_under_unversioned_profile",
                "P10_contradicting_delivery_log",
                "P11_pending_at_30s_within_bound",
                "P12_pending_at_61s_over_bound",
                "P13_applied_time_absent_status_unknown",
                "P14_pending_at_bound_60s",
                "P15_pending_61s_revocation_mismatch",
                "P16_pending_61s_status_not_pending",
                "P17_pending_61s_observation_time_missing",
                "P18_pending_61s_verifier_position_missing",
                "P19_pending_61s_other_verifier_clock",
                "P20_pending_61s_observation_unsigned",
                "P21_pending_61s_no_bound_named",
            ],
        )
        manifest = json.loads((REPO_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["commit_pin"], COMMIT_PIN)
        self.assertEqual(manifest["case_count"], 21)
        self.assertEqual(COMMIT_PIN, "433a4abb184165c5887009d9cdb1e5a3626b2a22")
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["sha256"], case_sha256(case))
                self.assertEqual(case["commit_pin"], COMMIT_PIN)
                self.assertEqual(manifest["cases"][case["case_id"]]["sha256"], case["sha256"])
                self.assertIn("ordering", case["expected"])
                self.assertIn("promptness", case["expected"])
                self.assertIn("reliance", case["expected"])

    def test_the_ten_earlier_cases_keep_their_pin_and_carry_no_pending_observation(self):
        cases = {case["case_id"]: case for case in load_pinned_cases(REPO_FIXTURES / "cases.json")}
        for index in range(1, 11):
            case_id = next(name for name in cases if name.startswith(f"P{index:02d}_"))
            with self.subTest(case=case_id):
                self.assertNotIn("pending_observation", cases[case_id])
                self.assertIn("applied_at", cases[case_id]["status_block"])
                self.assertNotIn("revocation_id", cases[case_id]["status_block"])
        for case_id, case in cases.items():
            if case_id.startswith(("P11_", "P12_", "P14_", "P15_", "P16_", "P17_", "P18_", "P19_", "P20_", "P21_")):
                with self.subTest(case=case_id):
                    self.assertIn("pending_observation", case)
                    self.assertNotIn("applied_at", case["status_block"])
                    self.assertEqual(case["status_block"]["revocation_id"], REVOCATION_ID)

    def test_profile_text_names_the_profile_fields_and_readings(self):
        text = (REPO_FIXTURES / "profile.md").read_text(encoding="utf-8")
        for needle in (
            "traceguard.promptness",
            "profile_version",
            "bound_value",
            "bound_unit",
            "bound_inclusive",
            "received_at",
            "received_sequence",
            "applied_at",
            "verifier_sequence",
            "clock_id",
            "promptness_signature",
            "DELAY_WITHIN_BOUND",
            "DELAY_AT_BOUND",
            "DELAY_OVER_BOUND",
            "RECEIPT_TIME_MISSING",
            "DELAY_ZERO_RECEIPT_FIRST",
            "SEQUENCE_BEFORE_RECEIPT",
            "NEGATIVE_DELAY",
            "BOUND_NOT_NAMED",
            "ALLOW_CONDITIONAL",
            "DELIVERY_LOG_CONTRADICTS_RECEIPT",
            "ESCALATE",
            "revocation_id",
            "pending_observation",
            "observed_at",
            "pending_signature",
            "PENDING_WITHIN_BOUND",
            "PENDING_AT_BOUND",
            "PENDING_AFTER_BOUND",
            "APPLIED_TIME_MISSING",
            "PENDING_OBSERVATION_UNSIGNED",
            "PENDING_OBSERVATION_SIGNATURE_INVALID",
            "PENDING_REVOCATION_ID_MISSING",
            "PENDING_REVOCATION_MISMATCH",
            "PENDING_STATUS_NOT_PENDING",
            "PENDING_TIME_MISSING",
            "PENDING_POSITION_MISSING",
            "PENDING_VERIFIER_MISMATCH",
            "PENDING_CLOCK_MISMATCH",
            "PENDING_SEQUENCE_BEFORE_RECEIPT",
            "PENDING_SEQUENCE_CONFLICT",
            "PENDING_CONTRADICTS_APPLIED",
            "pending_elapsed_s",
            "pending/0.1",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_tampered_fixture_bytes_are_refused(self):
        target = self.tmp / "promptness"
        shutil.copytree(REPO_FIXTURES, target)
        cases_path = target / "cases.json"
        cases_path.write_text(cases_path.read_text(encoding="utf-8").replace('"delay_s": 30', '"delay_s": 31', 1), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_pinned_cases(cases_path)

        shutil.rmtree(target)
        shutil.copytree(REPO_FIXTURES, target)
        profile_path = target / "profile.md"
        profile_path.write_text(profile_path.read_text(encoding="utf-8") + "\ntampered\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_pinned_cases(cases_path)


class PromptnessReadingTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.cases = {case["case_id"]: case for case in load_pinned_cases(REPO_FIXTURES / "cases.json")}

    def test_ordering_reading_is_the_existing_signed_block_reading(self):
        for case in self.cases.values():
            with self.subTest(case=case["case_id"]):
                reading = evaluate_revocation_order(
                    case["status_block"],
                    decision_at=case["decision_at"],
                    decision_sequence=case["decision_sequence"],
                    verifier_key=VERIFIER_KEY,
                )
                self.assertEqual({"verdict": reading.verdict, "reason": reading.reason}, case["expected"]["ordering"])
                self.assertNotIn(reading.reason, ("APPLIED_AT_SIGNATURE_INVALID", "APPLIED_AT_UNSIGNED"))

    def test_promptness_signature_covers_received_at_together_with_the_ordering_fields(self):
        for case in self.cases.values():
            block = case["status_block"]
            with self.subTest(case=case["case_id"]):
                self.assertTrue(promptness_signature_valid(block))
                if "received_at" in block:
                    tampered = dict(block, received_at="2026-12-30T09:30:01+00:00")
                    self.assertFalse(promptness_signature_valid(tampered))
                tampered = dict(block, applied_at="2026-12-30T09:31:30+00:00")
                self.assertFalse(promptness_signature_valid(tampered))

    def test_expected_promptness_and_reliance_match_the_profile_readings(self):
        for case in self.cases.values():
            with self.subTest(case=case["case_id"]):
                observation = case.get("pending_observation")
                self.assertEqual(
                    promptness_reading(case["profile"], case["status_block"], observation),
                    case["expected"]["promptness"],
                )
                self.assertEqual(reliance_cap(case["profile"], case["status_block"], case["delivery_log"]), case["expected"]["reliance"])

    def test_the_ten_named_cases_hold_their_properties(self):
        expected = {case_id: case["expected"] for case_id, case in self.cases.items()}

        # 1. within the bound: 30 s of a 60 s inclusive bound
        self.assertEqual(expected["P01_within_bound_30s"]["promptness"], {"verdict": "pass", "reason": "DELAY_WITHIN_BOUND", "delay_s": 30})
        self.assertEqual(expected["P01_within_bound_30s"]["ordering"]["verdict"], "FAIL")

        # 2. at the bound: 60 s, the bound inclusive
        self.assertEqual(self.cases["P02_at_bound_60s"]["profile"]["bound_inclusive"], True)
        self.assertEqual(expected["P02_at_bound_60s"]["promptness"], {"verdict": "pass", "reason": "DELAY_AT_BOUND", "delay_s": 60})

        # 3. over the bound: 61 s fails, while the ordering reading stays PASS
        self.assertEqual(expected["P03_over_bound_61s"]["promptness"], {"verdict": "fail", "reason": "DELAY_OVER_BOUND", "delay_s": 61})
        self.assertEqual(expected["P03_over_bound_61s"]["ordering"], {"verdict": "PASS", "reason": "ALLOW_BEFORE_REVOCATION_APPLIED"})

        # 4. received_at absent: inconclusive, delay NOT_EVALUABLE, never zero
        self.assertNotIn("received_at", self.cases["P04_received_at_absent"]["status_block"])
        self.assertEqual(expected["P04_received_at_absent"]["promptness"], {"verdict": "inconclusive", "reason": "RECEIPT_TIME_MISSING", "delay_s": None})

        # 5. equal times, sequence placing receipt first: delay 0, pass
        self.assertEqual(expected["P05_equal_times_receipt_first"]["promptness"], {"verdict": "pass", "reason": "DELAY_ZERO_RECEIPT_FIRST", "delay_s": 0})

        # 6. equal times, sequence placing application before receipt: inconclusive
        self.assertEqual(
            expected["P06_equal_times_application_before_receipt"]["promptness"],
            {"verdict": "inconclusive", "reason": "SEQUENCE_BEFORE_RECEIPT", "delay_s": None},
        )

        # 7. negative delay: inconclusive, never zero and never pass
        self.assertEqual(expected["P07_negative_delay"]["promptness"], {"verdict": "inconclusive", "reason": "NEGATIVE_DELAY", "delay_s": -30})

        # 8. no bound named: no pass, at most ALLOW_CONDITIONAL on a bound being supplied
        self.assertEqual(self.cases["P08_no_bound_named"]["profile"], NO_BOUND_PROFILE)
        self.assertEqual(expected["P08_no_bound_named"]["promptness"], {"verdict": "inconclusive", "reason": "BOUND_NOT_NAMED", "delay_s": 30})
        self.assertEqual(expected["P08_no_bound_named"]["reliance"]["verdict"], "ALLOW_CONDITIONAL")

        # 9. bound under an unversioned profile: capped at ALLOW_CONDITIONAL until the version is pinned
        self.assertEqual(self.cases["P09_bound_under_unversioned_profile"]["profile"], UNVERSIONED_PROFILE)
        self.assertNotIn("profile_version", self.cases["P09_bound_under_unversioned_profile"]["profile"])
        self.assertEqual(expected["P09_bound_under_unversioned_profile"]["reliance"]["verdict"], "ALLOW_CONDITIONAL")
        self.assertEqual(expected["P09_bound_under_unversioned_profile"]["reliance"]["reason"], "PROFILE_VERSION_UNPINNED")

        # 10. contradicting delivery log: reliance escalated, promptness layer unchanged
        self.assertEqual(self.cases["P10_contradicting_delivery_log"]["profile"], FULL_PROFILE)
        self.assertEqual(expected["P10_contradicting_delivery_log"]["promptness"], {"verdict": "pass", "reason": "DELAY_WITHIN_BOUND", "delay_s": 30})
        self.assertEqual(expected["P10_contradicting_delivery_log"]["promptness"], expected["P01_within_bound_30s"]["promptness"])
        self.assertEqual(
            expected["P10_contradicting_delivery_log"]["reliance"],
            {"verdict": "ESCALATE", "reason": "DELIVERY_LOG_CONTRADICTS_RECEIPT"},
        )

    def _resign(self, observation):
        observation = dict(observation)
        observation["pending_signature"] = pending_signature(observation)
        return observation

    def test_pending_cases_hold_their_properties(self):
        expected = {case_id: case["expected"] for case_id, case in self.cases.items()}

        # 11. still pending after 30 s: inconclusive, neither a pass nor a miss
        self.assertEqual(
            expected["P11_pending_at_30s_within_bound"]["promptness"],
            {"verdict": "inconclusive", "reason": "PENDING_WITHIN_BOUND", "delay_s": None, "pending_elapsed_s": 30},
        )

        # 12. still pending after 61 s: the promptness claim fails; ordering stays NOT_EVALUABLE
        p12 = self.cases["P12_pending_at_61s_over_bound"]
        self.assertEqual(p12["status_block"]["received_at"], "2026-12-30T10:00:00+00:00")
        self.assertEqual(p12["pending_observation"]["observed_at"], "2026-12-30T10:01:01+00:00")
        self.assertEqual(
            expected["P12_pending_at_61s_over_bound"]["promptness"],
            {"verdict": "fail", "reason": "PENDING_AFTER_BOUND", "delay_s": None, "pending_elapsed_s": 61},
        )
        self.assertEqual(
            expected["P12_pending_at_61s_over_bound"]["ordering"],
            {"verdict": "NOT_EVALUABLE", "reason": "APPLIED_ORDER_MISSING"},
        )

        # 13. applied time absent and application status unknown: inconclusive, never zero, never a pass
        self.assertIsNone(self.cases["P13_applied_time_absent_status_unknown"]["pending_observation"])
        self.assertEqual(
            expected["P13_applied_time_absent_status_unknown"]["promptness"],
            {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None},
        )

        # 14. still pending at the inclusive 60 s bound: the deadline is not yet missed
        self.assertEqual(
            expected["P14_pending_at_bound_60s"]["promptness"],
            {"verdict": "inconclusive", "reason": "PENDING_AT_BOUND", "delay_s": None, "pending_elapsed_s": 60},
        )

        # 15-20. binding dropped at 61 s: inconclusive with its own reason, never fail and never pass
        binding_negatives = {
            "P15_pending_61s_revocation_mismatch": "PENDING_REVOCATION_MISMATCH",
            "P16_pending_61s_status_not_pending": "PENDING_STATUS_NOT_PENDING",
            "P17_pending_61s_observation_time_missing": "PENDING_TIME_MISSING",
            "P18_pending_61s_verifier_position_missing": "PENDING_POSITION_MISSING",
            "P19_pending_61s_other_verifier_clock": "PENDING_CLOCK_MISMATCH",
            "P20_pending_61s_observation_unsigned": "PENDING_OBSERVATION_UNSIGNED",
        }
        for case_id, reason in binding_negatives.items():
            with self.subTest(case=case_id):
                self.assertEqual(
                    expected[case_id]["promptness"],
                    {"verdict": "inconclusive", "reason": reason, "delay_s": None},
                )

        # 21. pending at 61 s under no named bound: no pass, at most ALLOW_CONDITIONAL
        self.assertEqual(
            expected["P21_pending_61s_no_bound_named"]["promptness"],
            {"verdict": "inconclusive", "reason": "BOUND_NOT_NAMED", "delay_s": None, "pending_elapsed_s": 61},
        )
        self.assertEqual(expected["P21_pending_61s_no_bound_named"]["reliance"]["verdict"], "ALLOW_CONDITIONAL")

        # every pending case (P11-P21) leaves the ordering reading NOT_EVALUABLE,
        # reads promptness inconclusive or fail, and never reads a pass via pending
        for case_id, case in self.cases.items():
            if "pending_observation" not in case:
                continue
            with self.subTest(pending=case_id):
                self.assertEqual(
                    case["expected"]["ordering"],
                    {"verdict": "NOT_EVALUABLE", "reason": "APPLIED_ORDER_MISSING"},
                )
                self.assertNotEqual(case["expected"]["promptness"]["verdict"], "pass")

    def test_pending_observation_signature_covers_revocation_status_time_position_and_clock(self):
        for case in self.cases.values():
            observation = case.get("pending_observation")
            if observation is None:
                continue
            case_id = case["case_id"]
            if case_id == "P20_pending_61s_observation_unsigned":
                self.assertNotIn("pending_signature", observation)
                self.assertFalse(pending_signature_valid(observation))
                continue
            with self.subTest(case=case_id):
                self.assertTrue(pending_signature_valid(observation))
                other_status = "unknown" if observation.get("status") == "pending" else "pending"
                other_time = (
                    "2026-12-30T10:00:31+00:00"
                    if observation.get("observed_at") == "2026-12-30T10:00:30+00:00"
                    else "2026-12-30T10:00:30+00:00"
                )
                other_sequence = 13 if observation.get("verifier_sequence") != 13 else 14
                other_revocation = (
                    "revocation-999" if observation.get("revocation_id") != "revocation-999" else "revocation-998"
                )
                for field, value in (
                    ("revocation_id", other_revocation),
                    ("status", other_status),
                    ("observed_at", other_time),
                    ("verifier_sequence", other_sequence),
                    ("verifier_id", "verifier-2"),
                    ("clock_id", "verifier-clock-9"),
                ):
                    tampered = dict(observation, **{field: value})
                    self.assertFalse(pending_signature_valid(tampered), field)

    def test_dropping_any_binding_link_at_61s_falls_to_inconclusive(self):
        case = self.cases["P12_pending_at_61s_over_bound"]
        profile = case["profile"]
        block = case["status_block"]
        base = case["pending_observation"]
        self.assertEqual(promptness_reading(profile, block, base)["verdict"], "fail")

        def without(key):
            observation = dict(base)
            observation.pop(key)
            return self._resign(observation)

        block_without_position = dict(block)
        block_without_position.pop("received_sequence")
        block_without_position["promptness_signature"] = promptness_fixtures.promptness_signature(block_without_position)
        block_without_revocation = dict(block)
        block_without_revocation.pop("revocation_id")
        block_without_revocation["promptness_signature"] = promptness_fixtures.promptness_signature(block_without_revocation)

        unsigned = dict(base)
        unsigned.pop("pending_signature")
        invalid = dict(base, observed_at="2026-12-30T10:00:30+00:00")

        negatives = [
            ("revocation_id absent from the observation", block, without("revocation_id"), "PENDING_REVOCATION_ID_MISSING"),
            ("revocation_id absent from the block", block_without_revocation, base, "PENDING_REVOCATION_ID_MISSING"),
            ("another revocation", block, self._resign(dict(base, revocation_id="revocation-002")), "PENDING_REVOCATION_MISMATCH"),
            ("status not pending", block, self._resign(dict(base, status="unknown")), "PENDING_STATUS_NOT_PENDING"),
            ("status absent", block, without("status"), "PENDING_STATUS_NOT_PENDING"),
            ("observation time absent", block, without("observed_at"), "PENDING_TIME_MISSING"),
            ("observation time unparseable", block, self._resign(dict(base, observed_at="not-a-time")), "PENDING_TIME_MISSING"),
            ("verifier position absent", block, without("verifier_sequence"), "PENDING_POSITION_MISSING"),
            ("verifier position not an int", block, self._resign(dict(base, verifier_sequence="12")), "PENDING_POSITION_MISSING"),
            ("verifier position not a bool", block, self._resign(dict(base, verifier_sequence=True)), "PENDING_POSITION_MISSING"),
            ("block receipt position absent", block_without_position, base, "PENDING_POSITION_MISSING"),
            ("verifier position equal to receipt", block, self._resign(dict(base, verifier_sequence=10)), "PENDING_SEQUENCE_CONFLICT"),
            ("verifier position before receipt", block, self._resign(dict(base, verifier_sequence=9)), "PENDING_SEQUENCE_BEFORE_RECEIPT"),
            ("another verifier id", block, self._resign(dict(base, verifier_id="verifier-2")), "PENDING_VERIFIER_MISMATCH"),
            ("another verifier clock", block, self._resign(dict(base, clock_id="verifier-clock-2")), "PENDING_CLOCK_MISMATCH"),
            ("observation unsigned", block, unsigned, "PENDING_OBSERVATION_UNSIGNED"),
            ("observation signature invalid", block, invalid, "PENDING_OBSERVATION_SIGNATURE_INVALID"),
        ]
        for label, variant_block, observation, reason in negatives:
            with self.subTest(case=label):
                self.assertIsNotNone(pending_binding_problem(variant_block, observation))
                self.assertEqual(
                    promptness_reading(profile, variant_block, observation),
                    {"verdict": "inconclusive", "reason": reason, "delay_s": None},
                )

    def test_pending_edges_read_conservatively(self):
        case = self.cases["P12_pending_at_61s_over_bound"]
        profile = case["profile"]
        block = case["status_block"]
        base = case["pending_observation"]

        # bound exclusive at the bound: still pending at 60 s is already over the bound
        exclusive = dict(profile, bound_inclusive=False)
        at_bound = self.cases["P14_pending_at_bound_60s"]
        self.assertEqual(
            promptness_reading(exclusive, at_bound["status_block"], at_bound["pending_observation"]),
            {"verdict": "fail", "reason": "PENDING_AFTER_BOUND", "delay_s": None, "pending_elapsed_s": 60},
        )

        # received_at absent: there is no elapsed time to compute from
        no_receipt = dict(block)
        no_receipt.pop("received_at")
        no_receipt["promptness_signature"] = promptness_fixtures.promptness_signature(no_receipt)
        self.assertEqual(
            promptness_reading(profile, no_receipt, base),
            {"verdict": "inconclusive", "reason": "RECEIPT_TIME_MISSING", "delay_s": None},
        )

        # observation before receipt time: inconclusive, never zero and never pass
        before = self._resign(dict(base, observed_at="2026-12-30T09:59:59+00:00"))
        self.assertEqual(
            promptness_reading(profile, block, before),
            {"verdict": "inconclusive", "reason": "NEGATIVE_DELAY", "delay_s": None, "pending_elapsed_s": -1},
        )

        # no pending observation at all: the applied time is missing, not a pass
        self.assertEqual(
            promptness_reading(profile, block, None),
            {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None},
        )

        # a pending observation before applied_at is consistent and not read: P03 stays fail 61 s
        p03 = self.cases["P03_over_bound_61s"]
        p03_block = dict(p03["status_block"], revocation_id=REVOCATION_ID)
        p03_block["promptness_signature"] = promptness_fixtures.promptness_signature(p03_block)
        earlier = signed_pending_observation(observed_at="2026-12-30T09:30:10+00:00", revocation_id=REVOCATION_ID)
        self.assertEqual(
            promptness_reading(p03["profile"], p03_block, earlier),
            {"verdict": "fail", "reason": "DELAY_OVER_BOUND", "delay_s": 61},
        )
        # ...but a valid pending observation recorded after applied_at contradicts the applied record
        later = signed_pending_observation(observed_at="2026-12-30T09:31:30+00:00", revocation_id=REVOCATION_ID, verifier_sequence=12)
        self.assertEqual(
            promptness_reading(p03["profile"], p03_block, later),
            {"verdict": "inconclusive", "reason": "PENDING_CONTRADICTS_APPLIED", "delay_s": None},
        )

    def test_promptness_is_never_reported_in_the_ordering_vocabulary(self):
        for case in self.cases.values():
            with self.subTest(case=case["case_id"]):
                self.assertIn(case["expected"]["promptness"]["verdict"], ("pass", "fail", "inconclusive"))
                self.assertNotIn(case["expected"]["promptness"]["verdict"], ("ALLOW", "REFUSE"))

    def test_unpinned_profile_edges_read_not_evaluable(self):
        case = self.cases["P01_within_bound_30s"]
        unnamed = dict(case["profile"])
        unnamed.pop("profile_id")
        self.assertEqual(promptness_reading(unnamed, case["status_block"])["reason"], "PROFILE_UNNAMED")
        self.assertEqual(reliance_cap(unnamed, case["status_block"])["verdict"], "NOT_EVALUABLE")
        # a bound without bound_inclusive is not read as inclusive
        exclusive = dict(case["profile"], bound_inclusive=False)
        at_bound = self.cases["P02_at_bound_60s"]
        self.assertEqual(promptness_reading(exclusive, at_bound["status_block"])["verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
