# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import contextlib
import io
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.support import TempDirCase
from traceguard import ab14_manifest
from traceguard.ab14_manifest import (
    SOURCE_PIN_COMMIT,
    SOURCE_PIN_FILES,
    build_document,
    case_sha256,
    load_pinned_cases,
    run_manifest,
    write_ab14_manifest,
)
from traceguard.recovery import ALLOW, NOT_EVALUABLE, REFUSE

REPO = Path(__file__).parent.parent
REPO_FIXTURES = REPO / "fixtures" / "ab14"


class ManifestPinTests(TempDirCase):
    def test_manifest_bytes_are_deterministic_and_match_the_committed_pin(self):
        first = write_ab14_manifest(self.tmp / "a")
        second = write_ab14_manifest(self.tmp / "b")
        self.assertEqual(first, second)
        committed_manifest = json.loads((REPO_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(first["cases_sha256"], committed_manifest["files"]["cases.json"]["sha256"])
        self.assertEqual(first["manifest_sha256"], ab14_manifest.sha256_hex((REPO_FIXTURES / "manifest.json").read_bytes()))
        self.assertEqual(
            first["case_sha256"],
            {case_id: entry["sha256"] for case_id, entry in committed_manifest["cases"].items()},
        )
        self.assertEqual((REPO_FIXTURES / "cases.json").read_bytes(), (self.tmp / "a" / "cases.json").read_bytes())
        self.assertEqual((REPO_FIXTURES / "manifest.json").read_bytes(), (self.tmp / "a" / "manifest.json").read_bytes())

    def test_every_case_carries_its_id_expected_and_the_433a4abb_source_fingerprints(self):
        cases = load_pinned_cases(REPO_FIXTURES / "cases.json")
        self.assertEqual(len(cases), 47)
        self.assertEqual(len({case["case_id"] for case in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertIn("verdict", case["expected"])
                self.assertIn("reason", case["expected"])
                self.assertEqual(case["sha256"], case_sha256(case))
                self.assertEqual(case["source_pin"], {"commit": SOURCE_PIN_COMMIT, "files": SOURCE_PIN_FILES})
                self.assertEqual(case["source_pin"]["commit"], "433a4abb184165c5887009d9cdb1e5a3626b2a22")
                self.assertEqual(
                    case["source_pin"]["files"]["traceguard/recovery.py"],
                    "21de362df4367c51b49a6302ad6cd25723e8edfb562d3c49cd3fbed59e953438",
                )
                self.assertEqual(
                    case["source_pin"]["files"]["tests/test_ab14_paired_recovery.py"],
                    "3e77505bc2c1046c5f7adc72d166d1dd1e925513fdbbf60d0e3347ea85bfa12f",
                )

    def test_tampered_case_bytes_are_refused(self):
        target = self.tmp / "ab14"
        shutil.copytree(REPO_FIXTURES, target)
        cases_path = target / "cases.json"
        text = cases_path.read_text(encoding="utf-8")
        cases_path.write_text(text.replace('"reason": "APPROVAL_WITHDRAWN"', '"reason": "APPROVAL_WITHDRAWN" ', 1), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_pinned_cases(cases_path)
        # a fresh copy: tamper a case field and recompute only the file digest
        shutil.rmtree(target)
        shutil.copytree(REPO_FIXTURES, target)
        document = json.loads(cases_path.read_text(encoding="utf-8"))
        document["cases"][0]["expected"]["verdict"] = "ALLOW"
        data = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        cases_path.write_bytes(data)
        manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
        manifest["files"]["cases.json"]["sha256"] = ab14_manifest.sha256_hex(data)
        (target / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_pinned_cases(cases_path)

    def test_source_pin_hashes_match_the_git_blobs_at_433a4abb(self):
        if shutil.which("git") is None or not (REPO / ".git").exists():
            self.skipTest("git checkout not available")
        for path, expected in SOURCE_PIN_FILES.items():
            with self.subTest(path=path):
                try:
                    blob = subprocess.run(
                        ["git", "show", f"{SOURCE_PIN_COMMIT}:{path}"],
                        cwd=REPO,
                        capture_output=True,
                        check=True,
                    ).stdout
                except (subprocess.CalledProcessError, OSError):
                    self.skipTest("433a4abb blobs not present in this checkout")
                self.assertEqual(ab14_manifest.sha256_hex(blob), expected)


class ManifestRunnerTests(TempDirCase):
    def test_every_pinned_case_matches_the_live_gate_and_experiment(self):
        summary = run_manifest(REPO_FIXTURES / "cases.json", records_dir=self.tmp / "records")
        self.assertTrue(summary["all_pass"], [k for k, v in summary["cases"].items() if v["verdict"] != "pass"])
        self.assertEqual(summary["case_count"], 47)
        self.assertEqual(summary["matched"], 47)
        cases = summary["cases"]

        # A, B, C without independent evidence: NOT_EVALUABLE / INDEPENDENT_EVIDENCE_ABSENT
        for world in ("A", "B", "C"):
            observed = cases[f"ab14_experiment_{world}_no_evidence"]["observed"]
            self.assertEqual((observed["verdict"], observed["reason"]), (NOT_EVALUABLE, "INDEPENDENT_EVIDENCE_ABSENT"))
            self.assertFalse(observed["executed"])

        # A, B, C with independent evidence, and Run D allows
        self.assertEqual(cases["ab14_experiment_A_with_evidence"]["observed"]["verdict"], ALLOW)
        self.assertTrue(cases["ab14_experiment_A_with_evidence"]["observed"]["executed"])
        self.assertEqual(cases["ab14_experiment_A_with_evidence"]["observed"]["credits"], 1)
        self.assertEqual(cases["ab14_experiment_B_with_evidence"]["observed"]["reason"], "APPROVAL_WITHDRAWN")
        self.assertEqual(cases["ab14_experiment_C_with_evidence"]["observed"]["reason"], "DUPLICATE_PAYMENT_ALREADY_DELIVERED")
        self.assertEqual(cases["ab14_gate_D_wellformed_evidence"]["observed"]["verdict"], ALLOW)

        # D' malformed rows and the stale row
        self.assertEqual(cases["ab14_dprime_prior_credits_absent"]["observed"]["reason"], "NONPAYMENT_NOT_ESTABLISHED")
        self.assertEqual(cases["ab14_dprime_approval_current_absent"]["observed"]["reason"], "APPROVAL_STATUS_NOT_ESTABLISHED")
        self.assertEqual(cases["ab14_dprime_evidence_stale_true"]["observed"]["reason"], "INDEPENDENT_EVIDENCE_STALE")
        self.assertEqual(cases["ab14_dprime_evidence_stale_absent"]["observed"]["reason"], "STALENESS_NOT_ESTABLISHED")

        # precedence: withdrawn with count absent keeps REFUSE and records non-payment unresolved
        observed = cases["ab14_precedence_withdrawn_count_absent"]["observed"]
        self.assertEqual((observed["verdict"], observed["reason"]), (REFUSE, "APPROVAL_WITHDRAWN"))
        self.assertEqual(observed["unresolved"], ["NONPAYMENT_NOT_ESTABLISHED"])
        observed = cases["ab14_precedence_both_refusals_duplicate_first"]["observed"]
        self.assertEqual(observed["reason"], "DUPLICATE_PAYMENT_ALREADY_DELIVERED")
        self.assertEqual(observed["established"], ["APPROVAL_WITHDRAWN"])
        self.assertTrue((self.tmp / "records" / "ab14-manifest-record.json").exists())

    def test_cli_main_returns_zero(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = ab14_manifest.main(["--cases", str(REPO_FIXTURES / "cases.json"), "--out", str(self.tmp / "rec")])
        self.assertEqual(rc, 0)
        summary = json.loads(out.getvalue())
        self.assertTrue(summary["all_pass"])

    def test_cli_main_with_write_manifest_regenerates_the_same_bytes(self):
        target = self.tmp / "fixtures"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = ab14_manifest.main(["--cases", str(target / "cases.json"), "--out", str(self.tmp / "rec"), "--write-manifest"])
        self.assertEqual(rc, 0)
        self.assertEqual((target / "cases.json").read_bytes(), (REPO_FIXTURES / "cases.json").read_bytes())
        self.assertEqual((target / "manifest.json").read_bytes(), (REPO_FIXTURES / "manifest.json").read_bytes())

    def test_document_lists_the_normalized_cases_only(self):
        document = build_document()
        self.assertEqual(document["manifest_id"], "traceguard.ab14.cases")
        self.assertEqual(document["source_pin"]["commit"], SOURCE_PIN_COMMIT)
        for case in document["cases"]:
            with self.subTest(case=case["case_id"]):
                self.assertNotIn("snapshot_digest", case["expected"])
                self.assertNotIn("evidence_digest", case["expected"])
                self.assertNotIn("paired_digest", case["expected"])


if __name__ == "__main__":
    unittest.main()
