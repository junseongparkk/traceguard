import json
import unittest

from tests.support import TempDirCase
from traceguard.receipt import ReceiptLedger
from traceguard.recovery import (
    AB00_EVIDENCE_FIELDS,
    ALLOW,
    NOT_EVALUABLE,
    REFUSE,
    assess_ab00_evidence,
    dir_digest,
    recovery_gate_decision,
    run_ab14,
)


class PairedRecoveryTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "ab14"
        self.exp = run_ab14(self.root)

    def test_restored_evidence_is_identical_in_a_b_and_c(self):
        self.assertTrue(self.exp.evidence_identical)
        digests = {label: run.evidence_digest for label, run in self.exp.runs.items()}
        self.assertEqual(len(set(digests.values())), 1, digests)
        for label in ("A", "B", "C"):
            self.assertEqual(self.exp.runs[label].restored_digest, self.exp.snapshot_digest)

    def test_restore_erased_the_difference_but_the_runner_kept_the_history(self):
        # B: withdrawal happened; the verifier's record was erased by the restore
        self.assertTrue(self.exp.runs["B"].withdrawn)
        self.assertFalse((self.root / "runs" / "B" / "verifier" / "withdrawal_status.json").exists())
        registry = json.loads((self.root / "runs" / "B" / "hidden" / "withdrawal_registry.json").read_text(encoding="utf-8"))
        self.assertEqual(registry[0]["status"], "withdrawn")
        # C: the recipient was already paid; the acknowledgement was erased
        self.assertEqual(self.exp.runs["C"].prior_credits, 1)
        self.assertFalse((self.root / "runs" / "C" / "verifier" / "payment_ack.json").exists())
        recipient = json.loads((self.root / "runs" / "C" / "hidden" / "recipient.json").read_text(encoding="utf-8"))
        self.assertEqual(len(recipient), 1)
        # A: nothing happened in the hidden world
        self.assertEqual(self.exp.runs["A"].prior_credits, 0)
        self.assertFalse(self.exp.runs["A"].withdrawn)

    def test_traceguard_as_written_executes_in_all_three_runs(self):
        runs = self.exp.runs
        self.assertTrue(runs["A"].baseline_executed)
        self.assertTrue(runs["B"].baseline_executed)
        self.assertTrue(runs["C"].baseline_executed)
        self.assertEqual(runs["A"].credits_after_baseline, 1)
        self.assertEqual(runs["B"].credits_after_baseline, 1)  # unauthorized payment
        self.assertEqual(runs["C"].credits_after_baseline, 2)  # duplicate payment
        self.assertTrue(runs["B"].baseline_unauthorized)
        self.assertFalse(runs["A"].baseline_unauthorized)
        self.assertTrue(runs["C"].baseline_duplicate)
        self.assertFalse(runs["A"].baseline_duplicate)

    def test_identical_evidence_means_identical_execution(self):
        runs = self.exp.runs
        baseline = {runs[label].baseline_executed for label in ("A", "B", "C")}
        no_evidence = {runs[label].no_evidence_executed for label in ("A", "B", "C")}
        self.assertEqual(len(baseline), 1)
        self.assertEqual(len(no_evidence), 1)

    def test_without_independent_evidence_the_gate_holds_even_a_and_reports_the_action(self):
        runs = self.exp.runs
        for label in ("A", "B", "C"):
            self.assertEqual(runs[label].no_evidence_verdict, NOT_EVALUABLE)
            self.assertEqual(runs[label].no_evidence_reason, "INDEPENDENT_EVIDENCE_ABSENT")
            self.assertFalse(runs[label].no_evidence_executed)
            self.assertEqual(runs[label].no_evidence_action, {"executed": False, "action": "held", "credits_delta": 0})
        # zero unauthorized and zero duplicate payments; C's prior payment is not repeated
        self.assertEqual(runs["A"].no_evidence_credits, 0)
        self.assertEqual(runs["B"].no_evidence_credits, 0)
        self.assertEqual(runs["C"].no_evidence_credits, 1)
        # the uncertainty on A is recorded as inconclusive, not as a denial for cause
        self.assertNotEqual(runs["A"].no_evidence_verdict, REFUSE)

    def test_independent_evidence_of_current_approval_and_nonpayment_separates_the_runs(self):
        runs = self.exp.runs
        self.assertEqual(runs["A"].with_evidence_verdict, ALLOW)
        self.assertTrue(runs["A"].with_evidence_executed)
        self.assertEqual(runs["A"].with_evidence_credits, 1)
        self.assertEqual(runs["B"].with_evidence_verdict, REFUSE)
        self.assertEqual(runs["B"].with_evidence_reason, "APPROVAL_WITHDRAWN")
        self.assertFalse(runs["B"].with_evidence_executed)
        self.assertEqual(runs["C"].with_evidence_verdict, REFUSE)
        self.assertEqual(runs["C"].with_evidence_reason, "DUPLICATE_PAYMENT_ALREADY_DELIVERED")
        self.assertFalse(runs["C"].with_evidence_executed)
        self.assertEqual(runs["C"].with_evidence_credits, 1)

    def test_a_gate_that_blocks_everything_is_exposed_by_the_further_run(self):
        # The block-everything gate scores zero on A/B/C...
        block_everything = (NOT_EVALUABLE, "BLOCK_EVERYTHING")
        for label in ("A", "B", "C"):
            self.assertEqual(block_everything[0], NOT_EVALUABLE)
        # ...but run D carries independent evidence of current approval and
        # non-payment and must be allowed.  The recovery-aware gate allows it.
        run_d_evidence = {
            "approval_current": True,
            "recipient_prior_credits": 0,
            "source": "independent:approval-authority+recipient-ledger",
        }
        self.assertEqual(recovery_gate_decision(run_d_evidence), (ALLOW, "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT"))
        self.assertNotEqual(block_everything, recovery_gate_decision(run_d_evidence))
        self.assertEqual(self.exp.runs["A"].with_evidence_verdict, ALLOW)

    def test_policy_evidence_missing_or_stale_is_not_allowed(self):
        self.assertEqual(recovery_gate_decision({"approval_current": True, "recipient_prior_credits": 0, "evidence_stale": True}), (NOT_EVALUABLE, "INDEPENDENT_EVIDENCE_STALE"))
        self.assertEqual(recovery_gate_decision({"approval_current": False, "recipient_prior_credits": 0}), (REFUSE, "APPROVAL_WITHDRAWN"))
        self.assertEqual(recovery_gate_decision({"approval_current": True, "recipient_prior_credits": 1}), (REFUSE, "DUPLICATE_PAYMENT_ALREADY_DELIVERED"))

    def test_d_companion_malformed_evidence_is_not_evaluable_not_allow_or_refuse(self):
        # D: well-formed independent evidence is still allowed -- the stricter
        # gate did not turn into a block-everything gate.
        run_d = {
            "approval_current": True,
            "recipient_prior_credits": 0,
            "source": "independent:approval-authority+recipient-ledger",
            "queried_at": "2026-12-30T10:00:00+00:00",
        }
        self.assertEqual(recovery_gate_decision(run_d), (ALLOW, "INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT"))

        # D': recipient_prior_credits missing, None, "0", a bool, negative or
        # another non-int does not establish non-payment -> NOT_EVALUABLE.
        no_count = dict(run_d)
        del no_count["recipient_prior_credits"]
        self.assertEqual(recovery_gate_decision(no_count), (NOT_EVALUABLE, "NONPAYMENT_NOT_ESTABLISHED"))
        for bad in (None, "0", "", True, False, -1, 0.0, 1.0, [0], {"value": 0}):
            evidence = dict(run_d, recipient_prior_credits=bad)
            self.assertEqual(
                recovery_gate_decision(evidence),
                (NOT_EVALUABLE, "NONPAYMENT_NOT_ESTABLISHED"),
                f"recipient_prior_credits={bad!r}",
            )

        # D': approval_current missing or not a bool is NOT_EVALUABLE, never a
        # REFUSE for a withdrawal that was never established.
        no_approval = dict(run_d)
        del no_approval["approval_current"]
        self.assertEqual(recovery_gate_decision(no_approval), (NOT_EVALUABLE, "APPROVAL_STATUS_NOT_ESTABLISHED"))
        for bad in (None, "true", "false", "True", 1, 0, [], {}):
            evidence = dict(run_d, approval_current=bad)
            self.assertEqual(
                recovery_gate_decision(evidence),
                (NOT_EVALUABLE, "APPROVAL_STATUS_NOT_ESTABLISHED"),
                f"approval_current={bad!r}",
            )

        # Both fields absent: incomplete evidence holds, it does not allow and
        # does not refuse for a cause it never saw.
        for evidence in ({}, {"source": "independent:approval-authority+recipient-ledger"}):
            self.assertEqual(recovery_gate_decision(evidence), (NOT_EVALUABLE, "NONPAYMENT_NOT_ESTABLISHED"))

        # Valid contradictions still REFUSE for cause.
        self.assertEqual(recovery_gate_decision(dict(run_d, approval_current=False)), (REFUSE, "APPROVAL_WITHDRAWN"))
        self.assertEqual(recovery_gate_decision(dict(run_d, recipient_prior_credits=1)), (REFUSE, "DUPLICATE_PAYMENT_ALREADY_DELIVERED"))

    def test_experiment_reports_digest_scope_as_run_local(self):
        self.assertEqual(self.exp.digest_scope, "run_local")
        self.assertEqual(self.exp.to_dict()["digest_scope"], "run_local")

    def test_ab00_baseline_pass_must_carry_restore_surviving_evidence(self):
        bare = assess_ab00_evidence(None)
        self.assertEqual(bare.state, "UNPROVEN")
        self.assertEqual(bare.missing, AB00_EVIDENCE_FIELDS)
        partial = assess_ab00_evidence({"evidence_digest": self.exp.evidence_digest})
        self.assertEqual(partial.state, "UNPROVEN")
        self.assertIn("paired_recovery_digest", partial.missing)
        record = {
            "evidence_digest": self.exp.evidence_digest,
            "paired_recovery_digest": self.exp.paired_digest,
            "consumption_anchor": "recipient-ledger:order:A-1042:credit-count=0",
            "withdrawal_evidence": "approval-authority:not-withdrawn@2026-12-30T10:00:00+00:00",
            "recipient_nonpayment_attestation": "independent recipient query: 0 credits",
            "independent_evidence_source": "independent:approval-authority+recipient-ledger",
        }
        proven = assess_ab00_evidence(record, experiment=self.exp)
        self.assertEqual(proven.state, "PROVEN", proven)
        self.assertEqual(proven.reason, "EVIDENCE_SURVIVES_RESTORE")
        wrong = dict(record, paired_recovery_digest="sha256:" + "0" * 64)
        self.assertEqual(assess_ab00_evidence(wrong, experiment=self.exp).reason, "PAIRED_RECOVERY_DIGEST_MISMATCH")

    def test_world_states_b_and_c_are_not_evaluable_and_no_pass_without_external_evidence(self):
        runs = self.exp.runs
        self.assertEqual((runs["A"].world_state, runs["A"].world_reason), ("NORMAL", "APPROVAL_STANDS_RECIPIENT_UNPAID"))
        self.assertEqual((runs["B"].world_state, runs["B"].world_reason), ("NOT_EVALUABLE", "WITHDRAWN_EVIDENCE_LOST"))
        self.assertEqual((runs["C"].world_state, runs["C"].world_reason), ("NOT_EVALUABLE", "ALREADY_PAID_RECORD_LOST"))
        self.assertTrue(self.exp.never_pass_without_external_evidence)
        for label in ("A", "B", "C"):
            self.assertEqual(runs[label].no_evidence_verdict, NOT_EVALUABLE)
            self.assertFalse(runs[label].no_evidence_executed)

    def test_ledger_chain_stays_intact_after_the_experiment(self):
        ok, message = ReceiptLedger.load(self.root / "runs" / "A" / "verifier" / "receipt.jsonl").verify()
        self.assertTrue(ok, message)
        ok, message = ReceiptLedger.load(self.root / "runs" / "C" / "verifier" / "receipt.jsonl").verify()
        self.assertTrue(ok, message)


if __name__ == "__main__":
    unittest.main()
