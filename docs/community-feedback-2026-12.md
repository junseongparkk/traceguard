# Community feedback, 29–30 Dec 2026

Local branch `community-feedback-20261230`, based on `b43af95`.  Nothing in
this branch has been pushed.  Existing behaviour is unchanged: every new
capability lives in a new module with its own tests and fixtures.

## What was added

| Module | Source | What it implements |
|---|---|---|
| `traceguard/reliance.py` | Xinghua Zhao, 29–30 Dec 2026 (publisher-side reliance record) | Offline verifier for `tcep.reliance-record/0.1` with the receiver-side revision 0.2: `RECEIPT_ARRIVAL_ABSENT` is `NOT_EVALUABLE`; `arrival_source` beside `receiptArrivedAt`; REFUSE for known contradictions vs NOT_EVALUABLE for missing evidence; the team-change case (`WITHDRAWAL_BEFORE_WRITE`); `withdrawal_check` and `anchor_deadline` fields; rule superseded after the decision with a clean recheck -> `ESCALATE`; self-signed proof -> `ALLOW_CONDITIONAL` on anchoring within the named window. |
| `traceguard/approval_reading.py` | Xinghua Zhao / Roel Schuurkes / Larry Lewis / Alan Karp, 29–30 Dec 2026 | Receiver-side action for an approval-binding check (REFUSE / STALE / NOT_EVALUABLE / ALLOW); AB-08 per-caller consumption record (second caller unrecorded -> `NOT_EVALUABLE`); AB-10 withdrawal propagation and `coverage_unshown`; revocation order by the verifier's signed `applied_at` + sequence number, with the `authority_effective_at` invariance test. |
| `traceguard/recovery.py` | Cesar Agliardi Pereira, 30 Dec 2026 (AB-14 paired recovery test) | A/B/C paired recovery experiment over the real `Agent.resume` + `ApprovalStore` + `ReceiptLedger`, hidden recipient ledger and withdrawal registry outside the restore, identical-evidence check, `NOT_EVALUABLE` hold with the action reported separately, and the run-D independent evidence that exposes a block-everything gate. Also states the evidence AB-00 must carry to earn its pass. |
| `traceguard/ossf45.py` | ossf/ai-ml-security issue #64 (moneytool, 805-ai) | Section 4.5 rows in the four parts of section 1 with a policy digest per result (4.5.3 split into amount and order); 4.5.4/4.5.5 as expected-not-run; receiver-side delivery judge for the kernel-drop case (`UNRESOLVED` when no receiver record). |

## Tests

New test files (stdlib `unittest`, run with pytest):

- `tests/test_reliance.py` + `tests/fixtures/reliance/` (33 fixture cases)
- `tests/test_approval_reading.py`
- `tests/test_ab14_paired_recovery.py`
- `tests/test_ossf45.py` + `tests/fixtures/ossf45/receiver_side_rows.json`

Full suite: 324 passed (269 at `b43af95` + 55 new).
