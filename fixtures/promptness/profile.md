# TraceGuard approval-reading promptness profile - `traceguard.promptness` / `0.1` (draft)

Status: proposed profile text pinned beside ten JSON fixtures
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
  present fields among `received_at`, `applied_at`, `received_sequence`,
  `verifier_sequence`, `verifier_id` and `clock_id`, prefixed with
  `traceguard.promptness/0.1` and a newline; a keyed digest stand-in for
  the profile's signature scheme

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

## Fixture list

`fixtures/promptness/cases.json` holds the ten pinned cases (P01-P10), each
with its own `sha256` and the `commit_pin` `433a4abb184165c5887009d9cdb1e5a3626b2a22`; the profile text,
the case list and every case digest are pinned in
`fixtures/promptness/manifest.json`.  Expected ordering per case is the
existing `approval_reading.evaluate_revocation_order` reading of the signed
block; expected promptness and reliance follow the readings above.
