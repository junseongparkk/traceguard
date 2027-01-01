# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Approval-reading promptness fixture set: a profile text and 21 pinned cases.

``traceguard/approval_reading.py`` at ``433a4abb`` signs ``applied_at``,
``verifier_sequence`` and ``verifier_id`` and has no ``received_at`` or
promptness function.  This set is therefore a profile text
(``fixtures/promptness/profile.md``) and a JSON fixture list
(``fixtures/promptness/cases.json``) with the expected ordering and
promptness reading per case -- not a claim that the module already
implements promptness.

The first ten cases are the ones named on the public-agentprotocol thread
(2026-12-30):

P01 within the bound (30 s of a 60 s inclusive bound)
P02 at the bound (60 s, inclusive)
P03 over the bound (61 s)
P04 received_at absent
P05 equal times, sequence placing receipt first (delay 0, pass)
P06 equal times, sequence placing application before receipt
P07 negative delay (applied_at before received_at)
P08 no bound named in the profile
P09 bound under an unversioned profile
P10 contradicting delivery log reference

P11-P21 are the signed pending-observation cases requested by Tymofii
Pidlisnyi (31 Dec 2026, 02:33 KST) and Larry Lewis (03:11 KST) on the same
thread: a record that the same revocation is still awaiting application
after 30 s (inconclusive) or after 61 s (promptness fails) under a 60 s
bound, the applied-time-absent / status-unknown case (inconclusive), the
pending observation at the inclusive bound (inconclusive), and the binding
negatives that keep a 61 s pending record from failing or passing when any
one link is dropped:

P11 still pending after 30 s (inconclusive, PENDING_WITHIN_BOUND)
P12 still pending after 61 s (fail, PENDING_AFTER_BOUND)
P13 applied_at absent and application status unknown (inconclusive, APPLIED_TIME_MISSING)
P14 still pending at the inclusive 60 s bound (inconclusive, PENDING_AT_BOUND)
P15 pending at 61 s, observation names another revocation
P16 pending at 61 s, observation status is not pending
P17 pending at 61 s, observation time absent
P18 pending at 61 s, verifier position absent
P19 pending at 61 s, observation on another verifier clock
P20 pending at 61 s, observation unsigned
P21 pending at 61 s, no bound named in the profile

Each case carries its own ``sha256`` and the ``commit_pin``
(``433a4abb184165c5887009d9cdb1e5a3626b2a22``), and
``fixtures/promptness/manifest.json`` pins the profile text, the case list
and every case digest.

The ordering expectation per case is the existing
:func:`traceguard.approval_reading.evaluate_revocation_order` reading of the
same signed status block (its ``signature`` field), so the ordering layer
stays the existing one and sits beside the promptness layer.  The promptness
signature is a fixture verifier keyed digest over ``received_at`` together
with the ordering fields (``promptness_signature``), a stand-in for the
profile's signature scheme.  A pending observation is a separate signed
record (``pending_signature``) that binds the revocation identity, the
pending status, the observation time, the verifier position and the verifier
clock together.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .approval_reading import evaluate_revocation_order, sign_applied_status

PROFILE_ID = "traceguard.promptness"
PROFILE_VERSION = "0.1"
BOUND_VALUE = 60
BOUND_UNIT = "s"
COMMIT_PIN = "433a4abb184165c5887009d9cdb1e5a3626b2a22"

VERIFIER_ID = "verifier-1"
CLOCK_ID = "verifier-clock-1"

#: Fixture-only keyed digest key; stands in for the profile's verifier
#: signature scheme.  Not a secret.
VERIFIER_KEY = b"traceguard-promptness-fixture-verifier-key-v1"
PROMPTNESS_DOMAIN = "traceguard.promptness/0.1\n"
PROMPTNESS_SIGNED_FIELDS = (
    "revocation_id",
    "received_at",
    "applied_at",
    "received_sequence",
    "verifier_sequence",
    "verifier_id",
    "clock_id",
)
PENDING_DOMAIN = "traceguard.promptness.pending/0.1\n"
PENDING_SIGNED_FIELDS = (
    "revocation_id",
    "status",
    "observed_at",
    "verifier_sequence",
    "verifier_id",
    "clock_id",
)

RECEIVED_AT = "2026-12-30T09:30:00+00:00"
DECISION_AFTER_APPLIED = "2026-12-30T09:35:00+00:00"

#: The pending-observation timeline Tymofii Pidlisnyi gave on 31 Dec 2026:
#: receipt at 10:00:00, a 60 s bound, and a pending observation at 10:01:01.
PENDING_RECEIVED_AT = "2026-12-30T10:00:00+00:00"
PENDING_AT_30S = "2026-12-30T10:00:30+00:00"
PENDING_AT_BOUND = "2026-12-30T10:01:00+00:00"
PENDING_AT_61S = "2026-12-30T10:01:01+00:00"
REVOCATION_ID = "revocation-001"

FULL_PROFILE: dict[str, Any] = {
    "profile_id": PROFILE_ID,
    "profile_version": PROFILE_VERSION,
    "bound_value": BOUND_VALUE,
    "bound_unit": BOUND_UNIT,
    "bound_inclusive": True,
}
UNVERSIONED_PROFILE: dict[str, Any] = {
    "profile_id": PROFILE_ID,
    "bound_value": BOUND_VALUE,
    "bound_unit": BOUND_UNIT,
    "bound_inclusive": True,
}
NO_BOUND_PROFILE: dict[str, Any] = {
    "profile_id": PROFILE_ID,
    "profile_version": PROFILE_VERSION,
}

PROFILE_TEXT = f"""# TraceGuard approval-reading promptness profile - `{PROFILE_ID}` / `{PROFILE_VERSION}` (draft)

Status: proposed profile text pinned beside twenty-one JSON fixtures
(`fixtures/promptness/cases.json`).  `traceguard/approval_reading.py` at
`433a4abb` signs `applied_at`, `verifier_sequence` and `verifier_id` and has
no `received_at` or promptness function.  This profile and its fixture list
are a separate layer, not a claim that the module already implements
promptness.

## Profile fields

| field | value |
|---|---|
| `profile_id` | `{PROFILE_ID}` |
| `profile_version` | `{PROFILE_VERSION}` |
| `bound_value` | `{BOUND_VALUE}` |
| `bound_unit` | `{BOUND_UNIT}` |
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
`{COMMIT_PIN}`; the profile text, the case list and every case digest are
pinned in `fixtures/promptness/manifest.json`.  Expected ordering per case
is the existing `approval_reading.evaluate_revocation_order` reading of the
signed block; expected promptness and reliance follow the readings above.
Every case keeps the `commit_pin` `{COMMIT_PIN}` because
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
"""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def case_sha256(case: Mapping[str, Any]) -> str:
    """Digest of one fixture: canonical JSON of the case without its own digest."""
    body = {key: value for key, value in case.items() if key != "sha256"}
    return sha256_hex(canonical_json(body))


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def promptness_signature(block: Mapping[str, Any]) -> str:
    payload = {name: block[name] for name in PROMPTNESS_SIGNED_FIELDS if name in block}
    message = PROMPTNESS_DOMAIN + canonical_json(payload)
    return hmac.new(VERIFIER_KEY, message.encode("utf-8"), hashlib.sha256).hexdigest()


def promptness_signature_valid(block: Mapping[str, Any]) -> bool:
    signature = block.get("promptness_signature")
    return isinstance(signature, str) and hmac.compare_digest(signature, promptness_signature(block))


def pending_signature(observation: Mapping[str, Any]) -> str:
    payload = {name: observation[name] for name in PENDING_SIGNED_FIELDS if name in observation}
    message = PENDING_DOMAIN + canonical_json(payload)
    return hmac.new(VERIFIER_KEY, message.encode("utf-8"), hashlib.sha256).hexdigest()


def pending_signature_valid(observation: Mapping[str, Any]) -> bool:
    signature = observation.get("pending_signature")
    return isinstance(signature, str) and hmac.compare_digest(signature, pending_signature(observation))


def pending_binding_problem(block: Mapping[str, Any], observation: Mapping[str, Any]) -> str | None:
    """Name the first broken link of a pending observation to its status block, or ``None``.

    The observation has to identify the same revocation and bind its status,
    observation time, verifier position, verifier and verifier clock together
    with the status block it is read beside.
    """
    signature = observation.get("pending_signature")
    if not isinstance(signature, str) or not signature:
        return "PENDING_OBSERVATION_UNSIGNED"
    if not pending_signature_valid(observation):
        return "PENDING_OBSERVATION_SIGNATURE_INVALID"
    block_revocation = block.get("revocation_id")
    observed_revocation = observation.get("revocation_id")
    if (
        not isinstance(block_revocation, str)
        or not block_revocation
        or not isinstance(observed_revocation, str)
        or not observed_revocation
    ):
        return "PENDING_REVOCATION_ID_MISSING"
    if block_revocation != observed_revocation:
        return "PENDING_REVOCATION_MISMATCH"
    if observation.get("status") != "pending":
        return "PENDING_STATUS_NOT_PENDING"
    if _ts(observation.get("observed_at")) is None:
        return "PENDING_TIME_MISSING"
    if not _is_int(observation.get("verifier_sequence")):
        return "PENDING_POSITION_MISSING"
    if not _is_int(block.get("received_sequence")):
        return "PENDING_POSITION_MISSING"
    if not isinstance(block.get("verifier_id"), str) or observation.get("verifier_id") != block.get("verifier_id"):
        return "PENDING_VERIFIER_MISMATCH"
    if not isinstance(block.get("clock_id"), str) or observation.get("clock_id") != block.get("clock_id"):
        return "PENDING_CLOCK_MISMATCH"
    if observation["verifier_sequence"] < block["received_sequence"]:
        return "PENDING_SEQUENCE_BEFORE_RECEIPT"
    if observation["verifier_sequence"] == block["received_sequence"]:
        return "PENDING_SEQUENCE_CONFLICT"
    return None


def signed_block(
    *,
    applied_at: str,
    received_at: str | None = RECEIVED_AT,
    received_sequence: int | None = 10,
    verifier_sequence: int = 11,
    verifier_id: str = VERIFIER_ID,
    clock_id: str = CLOCK_ID,
) -> dict[str, Any]:
    """One signed status block: ordering ``signature`` plus ``promptness_signature``."""
    block: dict[str, Any] = {"verifier_id": verifier_id, "clock_id": clock_id}
    if received_at is not None:
        block["received_at"] = received_at
    if received_sequence is not None:
        block["received_sequence"] = received_sequence
    block["applied_at"] = applied_at
    block["verifier_sequence"] = verifier_sequence
    block["signature"] = sign_applied_status(block, VERIFIER_KEY)
    block["promptness_signature"] = promptness_signature(block)
    return block


def signed_pending_block(
    *,
    revocation_id: str | None = REVOCATION_ID,
    received_at: str | None = PENDING_RECEIVED_AT,
    received_sequence: int | None = 10,
    verifier_id: str = VERIFIER_ID,
    clock_id: str = CLOCK_ID,
) -> dict[str, Any]:
    """A signed status block with no ``applied_at``: the revocation is not yet applied.

    The ordering ``signature`` is the existing one over the (absent) applied
    order; the ordering reading of such a block is ``NOT_EVALUABLE`` /
    ``APPLIED_ORDER_MISSING``.
    """
    block: dict[str, Any] = {"verifier_id": verifier_id, "clock_id": clock_id}
    if revocation_id is not None:
        block["revocation_id"] = revocation_id
    if received_at is not None:
        block["received_at"] = received_at
    if received_sequence is not None:
        block["received_sequence"] = received_sequence
    block["signature"] = sign_applied_status(block, VERIFIER_KEY)
    block["promptness_signature"] = promptness_signature(block)
    return block


def signed_pending_observation(
    *,
    revocation_id: str = REVOCATION_ID,
    observed_at: str | None = PENDING_AT_61S,
    verifier_sequence: int | None = 12,
    status: str = "pending",
    verifier_id: str = VERIFIER_ID,
    clock_id: str = CLOCK_ID,
) -> dict[str, Any]:
    """One signed pending observation: the revocation is still awaiting application."""
    observation: dict[str, Any] = {"revocation_id": revocation_id, "status": status}
    if observed_at is not None:
        observation["observed_at"] = observed_at
    if verifier_sequence is not None:
        observation["verifier_sequence"] = verifier_sequence
    observation["verifier_id"] = verifier_id
    observation["clock_id"] = clock_id
    observation["pending_signature"] = pending_signature(observation)
    return observation


def ordering_reading(block: Mapping[str, Any], decision_at: str, decision_sequence: int | None = None) -> dict[str, Any]:
    """The existing ordering reading, read unchanged from the signed status block."""
    reading = evaluate_revocation_order(
        block,
        decision_at=decision_at,
        decision_sequence=decision_sequence,
        verifier_key=VERIFIER_KEY,
    )
    return {"verdict": reading.verdict, "reason": reading.reason}


def _pending_reading(
    profile: Mapping[str, Any],
    block: Mapping[str, Any],
    received: datetime,
    pending_observation: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Promptness read from a signed pending observation when ``applied_at`` is absent."""
    if pending_observation is None:
        return {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None}
    if not isinstance(pending_observation, Mapping):
        return {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None}
    problem = pending_binding_problem(block, pending_observation)
    if problem is not None:
        return {"verdict": "inconclusive", "reason": problem, "delay_s": None}
    observed = _ts(pending_observation["observed_at"])
    assert observed is not None
    elapsed_s = int((observed - received).total_seconds())
    if elapsed_s < 0:
        return {"verdict": "inconclusive", "reason": "NEGATIVE_DELAY", "delay_s": None, "pending_elapsed_s": elapsed_s}
    bound = profile.get("bound_value")
    if bound is None:
        return {"verdict": "inconclusive", "reason": "BOUND_NOT_NAMED", "delay_s": None, "pending_elapsed_s": elapsed_s}
    if elapsed_s > bound:
        return {"verdict": "fail", "reason": "PENDING_AFTER_BOUND", "delay_s": None, "pending_elapsed_s": elapsed_s}
    if elapsed_s == bound:
        if profile.get("bound_inclusive") is True:
            return {"verdict": "inconclusive", "reason": "PENDING_AT_BOUND", "delay_s": None, "pending_elapsed_s": elapsed_s}
        return {"verdict": "fail", "reason": "PENDING_AFTER_BOUND", "delay_s": None, "pending_elapsed_s": elapsed_s}
    return {"verdict": "inconclusive", "reason": "PENDING_WITHIN_BOUND", "delay_s": None, "pending_elapsed_s": elapsed_s}


def promptness_reading(
    profile: Mapping[str, Any],
    block: Mapping[str, Any],
    pending_observation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Reference reading of the promptness layer for the pinned fixture set.

    This is the fixture-set reference beside the profile text, not a new
    function of the approval-reading module.  ``pending_observation`` is the
    signed pending observation beside the block (case field
    ``pending_observation``); it is read only when ``applied_at`` is absent.
    """
    if not profile.get("profile_id"):
        return {"verdict": "inconclusive", "reason": "PROFILE_UNNAMED", "delay_s": None}
    received = _ts(block.get("received_at"))
    if received is None:
        return {"verdict": "inconclusive", "reason": "RECEIPT_TIME_MISSING", "delay_s": None}
    raw_applied = block.get("applied_at")
    if raw_applied is None:
        return _pending_reading(profile, block, received, pending_observation)
    applied = _ts(raw_applied)
    if applied is None:
        return {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None}
    if (
        isinstance(pending_observation, Mapping)
        and pending_binding_problem(block, pending_observation) is None
        and _ts(pending_observation["observed_at"]) > applied  # type: ignore[operator]
    ):
        # A valid pending observation recorded after application contradicts
        # the applied record; neither reading can stand as a pass.
        return {"verdict": "inconclusive", "reason": "PENDING_CONTRADICTS_APPLIED", "delay_s": None}
    delay_s = int((applied - received).total_seconds())
    if delay_s < 0:
        return {"verdict": "inconclusive", "reason": "NEGATIVE_DELAY", "delay_s": delay_s}
    if delay_s == 0:
        received_sequence = block.get("received_sequence")
        applied_sequence = block.get("verifier_sequence")
        if not _is_int(received_sequence) or not _is_int(applied_sequence):
            return {"verdict": "inconclusive", "reason": "SEQUENCE_NEEDED_FOR_TIE", "delay_s": None}
        if received_sequence < applied_sequence:
            if profile.get("bound_value") is None:
                return {"verdict": "inconclusive", "reason": "BOUND_NOT_NAMED", "delay_s": delay_s}
            return {"verdict": "pass", "reason": "DELAY_ZERO_RECEIPT_FIRST", "delay_s": delay_s}
        if applied_sequence < received_sequence:
            return {"verdict": "inconclusive", "reason": "SEQUENCE_BEFORE_RECEIPT", "delay_s": None}
        return {"verdict": "inconclusive", "reason": "SEQUENCE_CONFLICT", "delay_s": None}
    bound = profile.get("bound_value")
    if bound is None:
        return {"verdict": "inconclusive", "reason": "BOUND_NOT_NAMED", "delay_s": delay_s}
    if delay_s > bound:
        return {"verdict": "fail", "reason": "DELAY_OVER_BOUND", "delay_s": delay_s}
    if delay_s == bound:
        if profile.get("bound_inclusive") is True:
            return {"verdict": "pass", "reason": "DELAY_AT_BOUND", "delay_s": delay_s}
        return {"verdict": "fail", "reason": "DELAY_OVER_BOUND", "delay_s": delay_s}
    return {"verdict": "pass", "reason": "DELAY_WITHIN_BOUND", "delay_s": delay_s}


def reliance_cap(
    profile: Mapping[str, Any],
    block: Mapping[str, Any],
    delivery_log: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Receiver reliance cap beside the promptness layer, or ``None`` when none is named."""
    if delivery_log is not None and delivery_log.get("received_at") != block.get("received_at"):
        return {"verdict": "ESCALATE", "reason": "DELIVERY_LOG_CONTRADICTS_RECEIPT"}
    if not profile.get("profile_id"):
        return {"verdict": "NOT_EVALUABLE", "reason": "PROFILE_UNNAMED"}
    if profile.get("bound_value") is None:
        return {"verdict": "ALLOW_CONDITIONAL", "reason": "BOUND_NOT_NAMED", "condition": "a bound is supplied"}
    if not profile.get("profile_version"):
        return {"verdict": "ALLOW_CONDITIONAL", "reason": "PROFILE_VERSION_UNPINNED", "condition": "profile_version is pinned"}
    return None


def _finish(case: dict[str, Any]) -> dict[str, Any]:
    case["commit_pin"] = COMMIT_PIN
    case["sha256"] = case_sha256(case)
    return case


#: Marks a case that carries no ``pending_observation`` key at all (P01-P10
#: stay byte-identical to their earlier pin).
_OMIT = object()


def _case(
    case_id: str,
    title: str,
    profile: Mapping[str, Any],
    block: Mapping[str, Any],
    *,
    decision_at: str | None = DECISION_AFTER_APPLIED,
    decision_sequence: int | None = None,
    delivery_log: Mapping[str, Any] | None = None,
    pending_observation: Any = _OMIT,
) -> dict[str, Any]:
    assert decision_at is not None
    observation = None if pending_observation is _OMIT else pending_observation
    case: dict[str, Any] = {
        "case_id": case_id,
        "title": title,
        "profile": dict(profile),
        "status_block": dict(block),
        "decision_at": decision_at,
        "decision_sequence": decision_sequence,
        "delivery_log": dict(delivery_log) if delivery_log is not None else None,
    }
    if pending_observation is not _OMIT:
        case["pending_observation"] = dict(pending_observation) if pending_observation is not None else None
    case["expected"] = {
        "ordering": ordering_reading(block, decision_at, decision_sequence),
        "promptness": promptness_reading(profile, block, observation),
        "reliance": reliance_cap(profile, block, delivery_log),
    }
    return _finish(case)


def build_cases() -> list[dict[str, Any]]:
    """The ten pinned promptness cases (P01-P10)."""
    cases: list[dict[str, Any]] = []

    cases.append(
        _case(
            "P01_within_bound_30s",
            "within the bound: 30 s of a 60 s inclusive bound - promptness pass, ordering as recorded",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:30:30+00:00"),
        )
    )
    cases.append(
        _case(
            "P02_at_bound_60s",
            "at the bound: 60 s of a 60 s inclusive bound - promptness pass, the bound inclusive",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:31:00+00:00"),
        )
    )
    cases.append(
        _case(
            "P03_over_bound_61s",
            "over the bound: 61 s - promptness fail while the ordering reading stays PASS (Allow first, applied later)",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:31:01+00:00"),
            decision_at="2026-12-30T09:30:30+00:00",
        )
    )
    cases.append(
        _case(
            "P04_received_at_absent",
            "received_at absent - promptness inconclusive, delay NOT_EVALUABLE, never zero",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:30:30+00:00", received_at=None, received_sequence=None),
        )
    )
    cases.append(
        _case(
            "P05_equal_times_receipt_first",
            "equal times, sequence placing receipt first - delay 0, pass",
            FULL_PROFILE,
            signed_block(applied_at=RECEIVED_AT, received_at=RECEIVED_AT, received_sequence=20, verifier_sequence=21),
        )
    )
    cases.append(
        _case(
            "P06_equal_times_application_before_receipt",
            "equal times, sequence placing application before receipt - inconclusive",
            FULL_PROFILE,
            signed_block(applied_at=RECEIVED_AT, received_at=RECEIVED_AT, received_sequence=22, verifier_sequence=21),
        )
    )
    cases.append(
        _case(
            "P07_negative_delay",
            "negative delay: applied_at before received_at - inconclusive",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:29:30+00:00", received_sequence=12, verifier_sequence=11),
        )
    )
    cases.append(
        _case(
            "P08_no_bound_named",
            "no bound named in the profile - no pass, at most ALLOW_CONDITIONAL on a bound being supplied",
            NO_BOUND_PROFILE,
            signed_block(applied_at="2026-12-30T09:30:30+00:00"),
        )
    )
    cases.append(
        _case(
            "P09_bound_under_unversioned_profile",
            "bound under an unversioned profile - capped at ALLOW_CONDITIONAL until the version is pinned",
            UNVERSIONED_PROFILE,
            signed_block(applied_at="2026-12-30T09:30:30+00:00"),
        )
    )
    cases.append(
        _case(
            "P10_contradicting_delivery_log",
            "contradicting delivery log reference - reliance escalated, promptness layer unchanged",
            FULL_PROFILE,
            signed_block(applied_at="2026-12-30T09:30:30+00:00"),
            delivery_log={
                "log_id": "delivery-log-7",
                "source": "gateway-delivery-log",
                "received_at": "2026-12-30T09:29:00+00:00",
                "establishes_receipt_time": False,
            },
        )
    )

    # --- P11-P21: a signed pending observation (Tymofii Pidlisnyi, 31 Dec 2026
    # 02:33 KST; Larry Lewis, 03:11 KST, public-agentprotocol thread).  Receipt
    # at 10:00:00, a 60 s inclusive bound, the observation at 30 s, at the bound
    # and at 61 s; then the binding negatives that drop one link of the pending
    # observation at 61 s, so the 61 s record falls to inconclusive and never
    # to a weaker pass or to fail.
    pending_block = signed_pending_block()
    cases.append(
        _case(
            "P11_pending_at_30s_within_bound",
            "still pending after 30 s of a 60 s bound - promptness inconclusive, neither a pass nor a miss",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_30S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_30S),
        )
    )
    cases.append(
        _case(
            "P12_pending_at_61s_over_bound",
            "still pending after 61 s of a 60 s bound - promptness fails on the pending record alone; ordering stays NOT_EVALUABLE (applied order missing)",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S),
        )
    )
    cases.append(
        _case(
            "P13_applied_time_absent_status_unknown",
            "applied_at absent and application status unknown - promptness inconclusive, APPLIED_TIME_MISSING, never zero and never a pass",
            FULL_PROFILE,
            pending_block,
            decision_at="2026-12-30T10:02:00+00:00",
            pending_observation=None,
        )
    )
    cases.append(
        _case(
            "P14_pending_at_bound_60s",
            "still pending at the inclusive 60 s bound - inconclusive: the deadline is not yet missed at the bound",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_BOUND,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_BOUND),
        )
    )
    cases.append(
        _case(
            "P15_pending_61s_revocation_mismatch",
            "pending at 61 s but the observation names another revocation - binding dropped, inconclusive (not fail, not pass)",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S, revocation_id="revocation-002"),
        )
    )
    cases.append(
        _case(
            "P16_pending_61s_status_not_pending",
            "pending at 61 s but the observation status is not pending - binding dropped, inconclusive",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S, status="unknown"),
        )
    )
    cases.append(
        _case(
            "P17_pending_61s_observation_time_missing",
            "pending at 61 s but the observation time is absent - binding dropped, inconclusive",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=None),
        )
    )
    cases.append(
        _case(
            "P18_pending_61s_verifier_position_missing",
            "pending at 61 s but the verifier position is absent - binding dropped, inconclusive",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S, verifier_sequence=None),
        )
    )
    cases.append(
        _case(
            "P19_pending_61s_other_verifier_clock",
            "pending at 61 s on another verifier clock - binding dropped, inconclusive",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S, clock_id="verifier-clock-2"),
        )
    )
    unsigned_observation = signed_pending_observation(observed_at=PENDING_AT_61S)
    unsigned_observation.pop("pending_signature")
    cases.append(
        _case(
            "P20_pending_61s_observation_unsigned",
            "pending at 61 s with the observation unsigned - binding dropped, inconclusive",
            FULL_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=unsigned_observation,
        )
    )
    cases.append(
        _case(
            "P21_pending_61s_no_bound_named",
            "pending at 61 s under no named bound - no pass, at most ALLOW_CONDITIONAL on a bound being supplied",
            NO_BOUND_PROFILE,
            pending_block,
            decision_at=PENDING_AT_61S,
            pending_observation=signed_pending_observation(observed_at=PENDING_AT_61S),
        )
    )
    return cases


def build_document() -> dict[str, Any]:
    return {
        "manifest_id": "traceguard.promptness.fixtures",
        "manifest_version": "1",
        "commit_pin": COMMIT_PIN,
        "profile_fields": dict(FULL_PROFILE),
        "notes": [
            "The approval-reading module at 433a4abb has no received_at or promptness function; this is a profile text and a JSON fixture list, not a claim that the module implements promptness.",
            "Ordering expectations are the existing approval_reading.evaluate_revocation_order reading of the signed status block; the promptness layer sits beside it as a separate part.",
            "The promptness_signature is a fixture verifier keyed digest over received_at together with the ordering fields, a stand-in for the profile's signature scheme.",
            "P11-P21 add the signed pending observation requested by Tymofii Pidlisnyi and Larry Lewis on the public-agentprotocol thread (31 Dec 2026): the observation binds revocation_id, pending status, observed_at, verifier_sequence and the verifier clock together with its own pending_signature.  Still pending after 61 s of a 60 s bound fails promptness (PENDING_AFTER_BOUND) while the ordering reading of the same block stays NOT_EVALUABLE / APPLIED_ORDER_MISSING; still pending after 30 s, at the bound, or with any binding link dropped reads inconclusive.",
        ],
        "cases": build_cases(),
    }


def _bytes(document: Mapping[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_promptness_fixtures(directory: str | Path) -> dict[str, Any]:
    """Write profile.md, cases.json and manifest.json; return the pinned digests."""
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    document = build_document()
    cases = document["cases"]
    profile_bytes = PROFILE_TEXT.encode("utf-8")
    cases_bytes = _bytes(document)
    (target / "profile.md").write_bytes(profile_bytes)
    (target / "cases.json").write_bytes(cases_bytes)
    manifest = {
        "manifest_id": "traceguard.promptness.fixtures",
        "manifest_version": "1",
        "commit_pin": COMMIT_PIN,
        "profile": {"path": "profile.md", "sha256": sha256_hex(profile_bytes)},
        "files": {"cases.json": {"path": "cases.json", "sha256": sha256_hex(cases_bytes)}},
        "case_count": len(cases),
        "cases": {case["case_id"]: {"path": "cases.json", "sha256": case["sha256"]} for case in cases},
    }
    manifest_bytes = _bytes(manifest)
    (target / "manifest.json").write_bytes(manifest_bytes)
    return {
        "profile_sha256": sha256_hex(profile_bytes),
        "cases_sha256": sha256_hex(cases_bytes),
        "manifest_sha256": sha256_hex(manifest_bytes),
        "case_sha256": {case["case_id"]: case["sha256"] for case in cases},
    }


def load_pinned_cases(cases_path: str | Path, manifest_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load the fixture list, refusing bytes that differ from the pinned manifest."""
    cases_path = Path(cases_path)
    manifest_path = Path(manifest_path) if manifest_path is not None else cases_path.with_name("manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    profile_path = cases_path.with_name(manifest["profile"]["path"])
    if sha256_hex(profile_path.read_bytes()) != manifest["profile"]["sha256"]:
        raise ValueError("promptness profile.md bytes do not match the pinned manifest digest")
    if sha256_hex(cases_path.read_bytes()) != manifest["files"]["cases.json"]["sha256"]:
        raise ValueError("promptness cases.json bytes do not match the pinned manifest digest")
    document = json.loads(cases_path.read_text(encoding="utf-8"))
    cases = list(document["cases"])
    if len(cases) != manifest["case_count"]:
        raise ValueError("promptness case count does not match the pinned manifest")
    for case in cases:
        actual = case_sha256(case)
        if actual != case["sha256"] or manifest["cases"].get(case["case_id"], {}).get("sha256") != actual:
            raise ValueError(f"{case['case_id']}: case bytes do not match the pinned manifest digest")
        if case.get("commit_pin") != COMMIT_PIN:
            raise ValueError(f"{case['case_id']}: commit pin differs from {COMMIT_PIN}")
    return cases
