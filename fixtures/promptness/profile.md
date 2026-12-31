# TraceGuard approval-reading promptness profile - `traceguard.promptness` / `0.1` (draft)

Status: proposed profile text pinned beside twenty-one JSON fixtures
(`fixtures/promptness/cases.json`).  `traceguard/approval_reading.py` at
`433a4abb` signs `applied_at`, `verifier_sequence` and `verifier_id` and has
no `received_at` or promptness function.  This profile and its fixture list
are a separate layer, not a claim that the module already implements
promptness.

## Profile fields

| field | value |
|---|---|
| `profile_id` | `traceguard.promptness` |
| `profile_version` | `0.1` |
| `bound_value` | `60` |
| `bound_unit` | `s` |
| `bound_inclusive` | `true` |
| clock | the verifier clock (`clock_id` in the signed status block) |

## Signed status block

One status block per case, on the verifier's own clock:

- `verifier_id` - the verifier
- `clock_id` - the verifier clock both times are read on
- `revocation_id` - the identity of the revocation the block is about; carried
  by every case that has a pending observation (the earlier P01-P10 blocks
  precede this field and are unchanged)
- `received_at` - the verifier's own receipt of the revocation (never the
  authority's send time)
- `received_sequence` - the verifier sequence of the receipt event
- `applied_at` - when the verifier applied the revocation
- `verifier_sequence` - the verifier sequence of the application event
- `signature` - the existing ordering signature over `applied_at`,
  `verifier_sequence` and `verifier_id`
  (`approval_reading.sign_applied_status`), read unchanged by the ordering
  layer
- `promptness_signature` - HMAC-SHA256, keyed by the fixture verifier key,
  over the canonical JSON (sorted keys, `,`/`:` separators, UTF-8) of the
  present fields among `revocation_id`, `received_at`, `applied_at`,
  `received_sequence`, `verifier_sequence`, `verifier_id` and `clock_id`,
  prefixed with `traceguard.promptness/0.1` and a newline; a keyed digest
  stand-in for the profile's signature scheme

## Promptness layer readings

Promptness is its own layer and is reported as `pass`, `fail` or
`inconclusive` - never by reusing `ALLOW` and `REFUSE`.  The ordering
reading stays the existing one from the signed status block and is
independent of this layer: a verifier over the bound fails the promptness
claim while an Allow it issued before applying the revocation stays correct
under the ordering rule.

`delay_s = applied_at - received_at` on the verifier clock, computed only
when both times are present and comparable on that clock:

- **within the bound** (delay < bound): `pass` / `DELAY_WITHIN_BOUND`
- **at the bound** (delay == bound, `bound_inclusive` true): `pass` /
  `DELAY_AT_BOUND`
- **over the bound** (delay > bound): `fail` / `DELAY_OVER_BOUND`
- **received_at absent**: `inconclusive` / `RECEIPT_TIME_MISSING` - delay is
  NOT_EVALUABLE, never zero
- **equal times** (`applied_at == received_at`): the verifier sequence
  decides, never a timestamp tie-break:
  - `received_sequence < verifier_sequence` (receipt first): delay 0,
    `pass` / `DELAY_ZERO_RECEIPT_FIRST`
  - `verifier_sequence < received_sequence` (application before receipt):
    `inconclusive` / `SEQUENCE_BEFORE_RECEIPT`, never zero and never pass
  - equal sequences: `inconclusive` / `SEQUENCE_CONFLICT`
- **negative delay** (`applied_at` before `received_at`): `inconclusive` /
  `NEGATIVE_DELAY`, never zero and never pass
- **no bound named in the profile**: no pass on this layer; `inconclusive` /
  `BOUND_NOT_NAMED` (the delay is still computed where the times allow), and
  the receiver reading is at most `ALLOW_CONDITIONAL` on a bound being
  supplied
- **bound under an unversioned profile** (no `profile_version`): capped at
  `ALLOW_CONDITIONAL` until the version is pinned
- **unnamed profile** (no `profile_id`): `NOT_EVALUABLE`
- **contradicting delivery log reference**: the promptness layer is computed
  from the verifier's own signed times and stays unchanged; reliance on the
  promptness claim is withheld or escalated (`ESCALATE` /
  `DELIVERY_LOG_CONTRADICTS_RECEIPT`) until the two reconcile.  Where the
  log itself establishes the receipt time, compute the delay from that time
  as well.

## Pending observations (`applied_at` absent)

A status block without `applied_at` says nothing by itself about whether
application occurred: an absent timestamp is neither delay nor application.
A separate signed **pending observation** (case field `pending_observation`)
can record that the same revocation is still awaiting application at a time
the verifier observed.

Pending observation fields:

- `revocation_id` - the same revocation the status block names
- `status` - `pending` (awaiting application)
- `observed_at` - when the verifier recorded the revocation still awaiting
  application, on the verifier clock
- `verifier_sequence` - the verifier position of the observation event
- `verifier_id`, `clock_id` - the same verifier and the same verifier clock
  as the status block
- `pending_signature` - HMAC-SHA256, keyed by the fixture verifier key, over
  the canonical JSON (sorted keys, `,`/`:` separators, UTF-8) of the present
  fields among `revocation_id`, `status`, `observed_at`,
  `verifier_sequence`, `verifier_id` and `clock_id`, prefixed with
  `traceguard.promptness.pending/0.1` and a newline

The observation is the verifier's own report, the same verifier-reported
evidence class as `applied_at`; an independent witness stays the separate
`delivery_log` reference.  The pending reading is made only when every link
binds: the signature is valid, `revocation_id` is present on both sides and
equal, `status` is `pending`, `observed_at` is present,
`verifier_sequence` and `received_sequence` are present, the `verifier_id`
and `clock_id` match the block, and the observation position comes after
`received_sequence`.  Drop any one and the promptness layer reads
`inconclusive` with its named reason (`PENDING_OBSERVATION_UNSIGNED`,
`PENDING_OBSERVATION_SIGNATURE_INVALID`, `PENDING_REVOCATION_ID_MISSING`,
`PENDING_REVOCATION_MISMATCH`, `PENDING_STATUS_NOT_PENDING`,
`PENDING_TIME_MISSING`, `PENDING_POSITION_MISSING`,
`PENDING_VERIFIER_MISMATCH`, `PENDING_CLOCK_MISMATCH`,
`PENDING_SEQUENCE_BEFORE_RECEIPT`, `PENDING_SEQUENCE_CONFLICT`) - never
`pass` and never `fail`.

With the binding complete, `pending_elapsed_s = observed_at - received_at`
on the verifier clock; the final delay is unknown and `delay_s` stays null:

- **still pending, elapsed < bound**: `inconclusive` /
  `PENDING_WITHIN_BOUND` - pending at 30 s of a 60 s bound is neither a pass
  nor a miss
- **still pending, elapsed > bound**: `fail` / `PENDING_AFTER_BOUND` - the
  deadline is proven missed without waiting for the verifier to apply the
  revocation; the ordering reading stays its own reading and is not refused
  by this layer
- **still pending, elapsed == bound with `bound_inclusive` true**:
  `inconclusive` / `PENDING_AT_BOUND` - at the inclusive bound the deadline
  is not yet missed
- **still pending, elapsed == bound with `bound_inclusive` false**: `fail` /
  `PENDING_AFTER_BOUND`
- **observation before receipt** (`observed_at` before `received_at`):
  `inconclusive` / `NEGATIVE_DELAY`, never zero and never pass
- **no bound named in the profile**: `inconclusive` / `BOUND_NOT_NAMED` (the
  elapsed time is still computed), reliance capped as above
- **no pending observation with `applied_at` absent** (application status
  unknown): `inconclusive` / `APPLIED_TIME_MISSING` - an absent timestamp is
  not evidence of delay and not evidence of application

A pending observation before an `applied_at` in the same record is consistent
with that application and is not read.  A valid pending observation recorded
after `applied_at` contradicts the applied record and reads `inconclusive` /
`PENDING_CONTRADICTS_APPLIED`.

## Fixture list

`fixtures/promptness/cases.json` holds the twenty-one pinned cases
(P01-P21), each with its own `sha256` and the `commit_pin`
`433a4abb184165c5887009d9cdb1e5a3626b2a22`; the profile text, the case list and every case digest are
pinned in `fixtures/promptness/manifest.json`.  Expected ordering per case
is the existing `approval_reading.evaluate_revocation_order` reading of the
signed block; expected promptness and reliance follow the readings above.
Every case keeps the `commit_pin` `433a4abb184165c5887009d9cdb1e5a3626b2a22` because
`traceguard/approval_reading.py` is unchanged by the pending set; the
pending cases extend the same fixture set.  P01-P10 are the delay cases
named on the thread on 30 Dec 2026.  P11-P21
are the pending-observation cases requested by Tymofii Pidlisnyi (31 Dec
2026, 02:33 KST) and Larry Lewis (03:11 KST): still pending after 30 s
(`inconclusive`), still pending after 61 s (`fail`), applied time absent
with status unknown (`inconclusive`), still pending at the inclusive 60 s
bound (`inconclusive`), pending at 61 s with the revocation identity, the
pending status, the observation time, the verifier position, the verifier
clock or the signature dropped or wrong (`inconclusive`, never `fail` and
never `pass`), and pending at 61 s under no named bound (`inconclusive`).
