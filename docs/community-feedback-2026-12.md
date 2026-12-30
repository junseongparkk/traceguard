# Community feedback, 29–30 Dec 2026

Local branch `community-feedback-20261230`, based on `b43af95`.  It is
local-only: four commits ahead of `main`, not pushed yet (push waits for the
maintainer's approval), and `main` stays at `b43af95`.  Existing behaviour is
unchanged: every new capability lives in a new module with its own tests and
fixtures.

## What was added

| Module | Source | What it implements |
|---|---|---|
| `traceguard/reliance.py` | Xinghua Zhao, 29–30 Dec 2026 (publisher-side reliance record) | Offline verifier for `tcep.reliance-record/0.1` with the receiver-side revision 0.2: `RECEIPT_ARRIVAL_ABSENT` is `NOT_EVALUABLE`; `arrival_source` beside `receiptArrivedAt`; `withdrawal_check {result, verifiedAt, source}`; `anchor_deadline`; REFUSE for known contradictions vs NOT_EVALUABLE for missing evidence; the team-change case (`WITHDRAWAL_BEFORE_WRITE`); rule superseded after the decision with a clean recheck -> `ESCALATE`; self-signed proof -> `ALLOW_CONDITIONAL` on anchoring within the named window. Six-word verdict vocabulary: `ALLOW`, `ALLOW_CONDITIONAL`, `NOT EVALUABLE`, `STALE`, `REFUSE`, `ESCALATE`. |
| `traceguard/approval_reading.py` | Xinghua Zhao / Roel Schuurkes / Larry Lewis / Alan Karp, 29–30 Dec 2026 | Receiver-side action for an approval-binding check (REFUSE / STALE / NOT_EVALUABLE / ALLOW); AB-08 per-caller consumption record with `second_caller_state` (`fail_at_A2` \| `not_evaluated`); AB-10 withdrawal propagation and `coverage_unshown`; revocation order by the verifier's signed `applied_at` + sequence number, with the `authority_effective_at` invariance test. |
| `traceguard/recovery.py` | Cesar Agliardi Pereira — ALAYA-999 Research Project, Brazil, 30 Dec 2026 (AB-14 paired recovery test) | A/B/C paired recovery experiment over the real `Agent.resume` + `ApprovalStore` + `ReceiptLedger`: A normal, B withdrawn with evidence lost (`NOT_EVALUABLE`), C already paid with record lost (`NOT_EVALUABLE`); hidden recipient ledger and withdrawal registry outside the restore; identical-evidence check; without external evidence never PASS (hold, action reported separately); run D independent evidence exposes a block-everything gate. Also states the evidence AB-00 must carry to earn its pass. `recovery_gate_decision` validates its two decisive fields instead of defaulting them (see below); experiment records carry `digest_scope: run_local`. |
| `traceguard/ossf45.py` | ossf/ai-ml-security issue #64 (moneytool, 805-ai) | Section 4.5 rows in the four parts of section 1 with a policy digest per result (4.5.3 split into amount and order); 4.5.4/4.5.5 as expected-not-run; receiver-side delivery judge for the kernel-drop case (`UNRESOLVED` when no receiver record). |
| `traceguard/ab_fixtures.py` + `fixtures/ab/` | approval-binding fixture family (public proposal, 29 Dec 2026) | Pinned deterministic fixture bytes: AB-00 baseline, AB-01..AB-13 single-change mutations, plus procedure fixtures AB-08 (two identical requests in flight), AX-01 (AAuth R1: one decision, two tokens on different holds) and AB-10b (stale-view unreached withdrawal with the three propagation fields). `manifest.json` carries every sha256. |
| `traceguard/ab_runner.py` | same | Reference checker + v0.1 section 5.5 record emitter: `python -m traceguard.ab_runner --out build/ab-records`. Emits one section 5.5 record per fixture (target_check, input sha256, derived_from change, expected, observed, verdict, isolation block, paired baseline, provenance), the isolation.json block (R4), rubric.json (R4/R7 marked `proposed_additional_corpus_admission_criteria`, not v0.1 requirements), and the three procedure results. AB-13 has its own canonicalization check; failing it indicts the checker, not the gate. |

## AB-14 digest scope and evidence validation (30 Dec 2026)

- **`digest_scope: run_local`** — `AB14Experiment` reports `digest_scope`
  (`"run_local"`, `DIGEST_SCOPE`) in `to_dict()`.  The hashed snapshot is the
  verifier directory as setup left it, and two per-run inputs reach its
  bytes: (1) the **setup clock** — the approval `created_at`, every receipt
  ledger `ts` and the checkpoint `started_at` record the wall-clock moment
  of the run instead of the fixed scenario times; (2) a **random `trace_id`**
  — `Agent._drive` calls `sentry_sdk.new_trace()` and stores the id in
  `state.trace_id` (`traceguard/agent.py:251-254`), and the checkpoint
  `checkpoints/<run_id>.json` inside the verifier directory stores it, so
  the snapshot differs between runs even with the clock pinned.  A second
  run in a fresh root therefore yields different `snapshot_digest` /
  `evidence_digest` / `paired_digest` values even with identical inputs;
  reproducing a digest across runs requires pinning the setup clock and the
  `trace_id` (or excluding those timestamp fields and `trace_id` from the
  hashed tree).  The A/B/C evidence identity and `paired_digest` are valid
  within one run only.
- **Recovery gate field validation** (Roel Schuurkes's AB-14 finding,
  `traceguard/recovery.py` `recovery_gate_decision`) — the two decisive
  fields are required and type-checked, not defaulted:
  `recipient_prior_credits` must be a non-negative `int` and not a `bool`
  (missing, `None`, `"0"`, `True`/`False`, negative or other types →
  `NOT_EVALUABLE / NONPAYMENT_NOT_ESTABLISHED`); `approval_current` must be a
  `bool` (missing or another type → `NOT_EVALUABLE /
  APPROVAL_STATUS_NOT_ESTABLISHED`, never `REFUSE APPROVAL_WITHDRAWN`).  A
  known withdrawal (`False`) or a positive prior credit count still
  `REFUSE`s for cause.  Companion run D′ tests in
  `tests/test_ab14_paired_recovery.py` cover the missing, `None`, `"0"`,
  bool, negative and other wrong-type cases.

## Tests

New test files (stdlib `unittest`, run with pytest):

- `tests/test_reliance.py` + `tests/fixtures/reliance/` (33 fixture cases)
- `tests/test_approval_reading.py` (25 tests)
- `tests/test_ab14_paired_recovery.py` (13 tests, including the run D′ malformed-evidence cases)
- `tests/test_ab_family.py` + `fixtures/ab/` (13 tests)
- `tests/test_ossf45.py` + `tests/fixtures/ossf45/receiver_side_rows.json` (10 tests)

Full suite: 342 passed (269 at `b43af95` + 73 new).
