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
    UNVERSIONED_PROFILE,
    VERIFIER_KEY,
    case_sha256,
    load_pinned_cases,
    promptness_reading,
    promptness_signature_valid,
    reliance_cap,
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

    def test_ten_cases_pinned_with_sha256_and_commit_pin(self):
        cases = load_pinned_cases(REPO_FIXTURES / "cases.json")
        self.assertEqual(len(cases), 10)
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
            ],
        )
        manifest = json.loads((REPO_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["commit_pin"], COMMIT_PIN)
        self.assertEqual(COMMIT_PIN, "433a4abb184165c5887009d9cdb1e5a3626b2a22")
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["sha256"], case_sha256(case))
                self.assertEqual(case["commit_pin"], COMMIT_PIN)
                self.assertEqual(manifest["cases"][case["case_id"]]["sha256"], case["sha256"])
                self.assertIn("ordering", case["expected"])
                self.assertIn("promptness", case["expected"])
                self.assertIn("reliance", case["expected"])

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
                self.assertEqual(promptness_reading(case["profile"], case["status_block"]), case["expected"]["promptness"])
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
