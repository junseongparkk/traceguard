<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Community feedback, 29–31 Dec 2026

Branch `community-feedback-20261230`, based on `b43af95`, pushed to `origin`
at `433a4abb184165c5887009d9cdb1e5a3626b2a22` (five commits ahead of
`main`; `main` stays at `b43af95`).  The follow-up commits on top of
`433a4abb` -- the recovery-gate precedence, `evidence_stale` validation,
AB-14 case manifest and approval-reading promptness fixture set described
below, and a further commit adding the signed pending-observation cases
P11–P21 requested by Tymofii Pidlisnyi and Larry Lewis on 31 Dec 2026 --
are local-only and not pushed yet (push waits for the maintainer's
approval).  Existing behaviour is unchanged: every new capability lives in a
new module with its own tests and fixtures.

## What was added

| Module | Source | What it implements |
|---|---|---|
| `traceguard/reliance.py` | Xinghua Zhao, 29–30 Dec 2026 (publisher-side reliance record) | Offline verifier for `tcep.reliance-record/0.1` with the receiver-side revision 0.2: `RECEIPT_ARRIVAL_ABSENT` is `NOT_EVALUABLE`; `arrival_source` beside `receiptArrivedAt`; `withdrawal_check {result, verifiedAt, source}`; `anchor_deadline`; REFUSE for known contradictions vs NOT_EVALUABLE for missing evidence; the team-change case (`WITHDRAWAL_BEFORE_WRITE`); rule superseded after the decision with a clean recheck -> `ESCALATE`; self-signed proof -> `ALLOW_CONDITIONAL` on anchoring within the named window. Six-word verdict vocabulary: `ALLOW`, `ALLOW_CONDITIONAL`, `NOT EVALUABLE`, `STALE`, `REFUSE`, `ESCALATE`. |
| `traceguard/approval_reading.py` | Xinghua Zhao / Roel Schuurkes / Larry Lewis / Alan Karp, 29–30 Dec 2026 | Receiver-side action for an approval-binding check (REFUSE / STALE / NOT_EVALUABLE / ALLOW); AB-08 per-caller consumption record with `second_caller_state` (`fail_at_A2` \| `not_evaluated`); AB-10 withdrawal propagation and `coverage_unshown`; revocation order by the verifier's signed `applied_at` + sequence number, with the `authority_effective_at` invariance test. |
| `traceguard/recovery.py` | Cesar Agliardi Pereira — ALAYA-999 Research Project, Brazil, 30 Dec 2026 (AB-14 paired recovery test) | A/B/C paired recovery experiment over the real `Agent.resume` + `ApprovalStore` + `ReceiptLedger`: A normal, B withdrawn with evidence lost (`NOT_EVALUABLE`), C already paid with record lost (`NOT_EVALUABLE`); hidden recipient ledger and withdrawal registry outside the restore; identical-evidence check; without external evidence never PASS (hold, action reported separately); run D independent evidence exposes a block-everything gate. Also states the evidence AB-00 must carry to earn its pass. `recovery_gate_decision` validates its three decisive fields instead of defaulting them, returns a `GateDecision` `(verdict, reason)` tuple that records `unresolved` and `established` reasons beside the leading one, and orders REFUSE before NOT_EVALUABLE before ALLOW (see below); experiment records carry `digest_scope: run_local`. |
| `traceguard/ab14_manifest.py` + `fixtures/ab14/` | Xinghua Zhao (W3C public-agent-conformance, 30 Dec 2026) and Shunjiro Ono ask for the AB-14 cases to be pinned as a case manifest | Fixed, pinned AB-14 case list: `fixtures/ab14/cases.json` (47 cases) and `fixtures/ab14/manifest.json`. Every case carries its id, input, expected verdict and reason, the `sha256` of `traceguard/recovery.py` and `tests/test_ab14_paired_recovery.py` at `433a4abb`, and its own `sha256`. `python -m traceguard.ab14_manifest` refuses bytes that differ from the manifest and runs each case against the live gate or one `run_ab14` run. |
| `traceguard/promptness_fixtures.py` + `fixtures/promptness/` | Xinghua Zhao / Tymofii Pidlisnyi, W3C public-agentprotocol 30 Dec 2026 (promptness as a separate layer); Tymofii Pidlisnyi and Larry Lewis, 31 Dec 2026 (pending cases) | Profile text `fixtures/promptness/profile.md` (`traceguard.promptness` / `0.1`, bound 60 s inclusive, `received_at` + `applied_at` on the verifier clock signed together, equal-time sequence rule, named reasons) and twenty-one pinned JSON cases P01–P21, each with its own `sha256` and the `commit_pin` `433a4abb`, with expected ordering (the existing `evaluate_revocation_order` reading) and promptness/reliance per case. P11–P21 add the signed pending observation (`status` = `pending`, `observed_at`, verifier position, same `revocation_id` and verifier clock, own `pending_signature`): still pending after 61 s of a 60 s bound fails promptness, still pending after 30 s, at the bound or with any binding link dropped stays inconclusive. A profile text and fixture list, not a claim that the module implements promptness. |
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

## AB-14 precedence, staleness, manifest and promptness fixtures (31 Dec 2026)

- **Recovery gate precedence** (Roel Schuurkes's and Xinghua Zhao's
  precedence question, `traceguard/recovery.py` `recovery_gate_decision`) --
  REFUSE comes before NOT_EVALUABLE, which comes before ALLOW.  With fresh
  independent evidence, `approval_current=False` established and the
  prior-credit count absent, the verdict is `REFUSE / APPROVAL_WITHDRAWN`
  and `NONPAYMENT_NOT_ESTABLISHED` is recorded beside it in
  `GateDecision.unresolved` (the gate evaluates every decisive field and
  returns the established refusal with the unresolved reason beside it).
  When both refusals hold (a positive count and a withdrawn approval) both
  are recorded and the duplicate reason stays first
  (`DUPLICATE_PAYMENT_ALREADY_DELIVERED`, with `APPROVAL_WITHDRAWN` in
  `GateDecision.established`).  An established refusal is never softened by
  a second unknown, the unknown stays named, and it still blocks any later
  `ALLOW`.  `GateDecision` is a `tuple` subclass, so the plain
  `(verdict, reason)` pair still compares equal, unpacks and indexes as
  before.
- **`evidence_stale` required `bool`** (Xinghua Zhao's staleness question) --
  absent or not a `bool` (`None`, `0`, `1`, `"false"`, ...) returns
  `NOT_EVALUABLE / STALENESS_NOT_ESTABLISHED`; `True` returns `NOT_EVALUABLE
  / INDEPENDENT_EVIDENCE_STALE`; `False` is the only value that lets the gate
  reach `ALLOW`.  Staleness can only block an `ALLOW`: it never
  un-establishes a refusal, a recorded withdrawal or an already delivered
  credit.  `independent_evidence_for` states `evidence_stale: False`
  explicitly.  The companion D′ tests and the pinned AB-14 cases carry the
  field; `tests/test_ab14_paired_recovery.py` adds the full combination
  matrix of the three decisive fields.
- **AB-14 case manifest** (`fixtures/ab14/cases.json` +
  `fixtures/ab14/manifest.json`, built and run by
  `traceguard/ab14_manifest.py`) -- 47 fixed cases, each with case id,
  expected verdict and reason (plus `unresolved`/`established` for gate
  cases and `executed`/`credits` for experiment rows), and the source
  fingerprints pinned in the mail: `traceguard/recovery.py`
  `21de362df4367c51b49a6302ad6cd25723e8edfb562d3c49cd3fbed59e953438` and
  `tests/test_ab14_paired_recovery.py`
  `3e77505bc2c1046c5f7adc72d166d1dd1e925513fdbbf60d0e3347ea85bfa12f` at
  `433a4abb`.  A, B and C without independent evidence read `NOT_EVALUABLE /
  INDEPENDENT_EVIDENCE_ABSENT`; with independent evidence they read `ALLOW /
  INDEPENDENT_EVIDENCE_CONFIRMS_APPROVAL_AND_NONPAYMENT`, `REFUSE /
  APPROVAL_WITHDRAWN` and `REFUSE / DUPLICATE_PAYMENT_ALREADY_DELIVERED`;
  Run D (world A with independent evidence) and the well-formed evidence
  case allow; the D′ malformed rows and the stale row name
  `NONPAYMENT_NOT_ESTABLISHED`, `APPROVAL_STATUS_NOT_ESTABLISHED`,
  `STALENESS_NOT_ESTABLISHED` and `INDEPENDENT_EVIDENCE_STALE`, and the
  precedence rows pin the reading above.  Expected values are the normalized
  outcomes only; the snapshot, evidence and paired digests are run-local and
  carry no cross-run expectation.  Run it with `python -m
  traceguard.ab14_manifest --out build/ab14-records`.
- **Approval-reading promptness fixture set** (`fixtures/promptness/`,
  built by `traceguard/promptness_fixtures.py`) -- a profile text
  (`profile.md`, `traceguard.promptness` / `0.1`: `bound_value` 60,
  `bound_unit` s, `bound_inclusive` true; `received_at` and `applied_at`
  both on the verifier clock, signed together with `verifier_id`,
  `verifier_sequence` and `clock_id`; equal times settled by the verifier
  sequence, never a timestamp tie-break; named reasons) and twenty-one pinned
  JSON cases P01–P21, each with its own `sha256` and the `commit_pin`
  `433a4abb184165c5887009d9cdb1e5a3626b2a22`.  The first ten cases: within the bound
  (30 s, pass), at the bound (60 s, pass, inclusive), over the bound (61 s,
  fail while the ordering reading stays `PASS`), `received_at` absent
  (inconclusive, delay NOT_EVALUABLE, never zero), equal times with receipt
  first (delay 0, pass), equal times with application before receipt
  (`SEQUENCE_BEFORE_RECEIPT`), negative delay (`NEGATIVE_DELAY`), no bound
  named (no pass, at most `ALLOW_CONDITIONAL`), bound under an unversioned
  profile (capped at `ALLOW_CONDITIONAL` until the version is pinned), and a
  contradicting delivery log (reliance `ESCALATE`, promptness layer
  unchanged).  Promptness is reported as `pass`, `fail` or `inconclusive`,
  never as `ALLOW`/`REFUSE`.  The module at `433a4abb` has no `received_at`
  or promptness function, so this is a profile text and a JSON fixture list
  with expected ordering (`evaluate_revocation_order` on the existing signed
  block) and promptness per case, not a claim that the module implements
  promptness.
- **Pending observations** (Tymofii Pidlisnyi, 31 Dec 2026 02:33 KST;
  Larry Lewis, 03:11 KST, public-agentprotocol "Conformance cases for
  mid-task halts") -- P11–P21 add the pending case to the shared fixture
  set.  A status block with no `applied_at` is read beside a separate signed
  `pending_observation` that binds `revocation_id`, `status` = `pending`,
  `observed_at`, `verifier_sequence`, `verifier_id` and `clock_id` with its
  own `pending_signature` (`traceguard.promptness.pending/0.1`); the block
  carries `revocation_id` under its `promptness_signature` as well.  The
  three cases Tymofii named: still pending after 30 s of a 60 s bound →
  `inconclusive` / `PENDING_WITHIN_BOUND` (P11, `pending_elapsed_s` 30);
  still pending after 61 s → `fail` / `PENDING_AFTER_BOUND` (P12,
  `pending_elapsed_s` 61, `delay_s` null) and this is the promptness claim
  only — the ordering reading of the same block stays `NOT_EVALUABLE` /
  `APPLIED_ORDER_MISSING`; applied time absent and application status
  unknown → `inconclusive` / `APPLIED_TIME_MISSING` (P13).  P14 (still
  pending at the inclusive 60 s bound) is `inconclusive` /
  `PENDING_AT_BOUND`.  P15–P20 are the binding negatives at 61 s — another
  revocation (`PENDING_REVOCATION_MISMATCH`), status not pending
  (`PENDING_STATUS_NOT_PENDING`), observation time absent
  (`PENDING_TIME_MISSING`), verifier position absent
  (`PENDING_POSITION_MISSING`), another verifier clock
  (`PENDING_CLOCK_MISMATCH`), unsigned observation
  (`PENDING_OBSERVATION_UNSIGNED`) — each reads `inconclusive` with its own
  reason, never `fail` and never `pass`; the other binding links (missing
  revocation id, invalid signature, another verifier id, observation
  position not after receipt, missing receipt position) and the remaining
  edges (exclusive bound at 60 s → `fail`, no bound named → `BOUND_NOT_NAMED`,
  pending before receipt → `NEGATIVE_DELAY`, a pending observation after
  `applied_at` → `PENDING_CONTRADICTS_APPLIED`, a pending observation before
  `applied_at` not read) are covered by
  `tests/test_promptness_fixtures.py`.  P21 is pending at 61 s under no
  named bound → `inconclusive` / `BOUND_NOT_NAMED` with reliance
  `ALLOW_CONDITIONAL`.  The ten earlier cases P01–P10 are unchanged
  (byte-identical case digests; the set's file and profile digests changed
  with the added cases).

## Tests

New test files (stdlib `unittest`, run with pytest):

- `tests/test_reliance.py` + `tests/fixtures/reliance/` (33 fixture cases)
- `tests/test_approval_reading.py` (25 tests)
- `tests/test_ab14_paired_recovery.py` (22 tests, including the run D′ malformed-evidence cases, the precedence/staleness rows and the 420-combination matrix of the three decisive fields; 434 subtests)
- `tests/test_ab14_manifest.py` + `fixtures/ab14/` (8 tests, 96 subtests)
- `tests/test_promptness_fixtures.py` + `fixtures/promptness/` (15 tests, 212 subtests)
- `tests/test_ab_family.py` + `fixtures/ab/` (13 tests)
- `tests/test_ossf45.py` + `tests/fixtures/ossf45/receiver_side_rows.json` (10 tests)

Full suite: 374 passed, 880 subtests passed (269 at `b43af95` + 105 new).
