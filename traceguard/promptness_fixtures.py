"""Approval-reading promptness fixture set: a profile text and 10 pinned cases.

``traceguard/approval_reading.py`` at ``433a4abb`` signs ``applied_at``,
``verifier_sequence`` and ``verifier_id`` and has no ``received_at`` or
promptness function.  This set is therefore a profile text
(``fixtures/promptness/profile.md``) and a JSON fixture list
(``fixtures/promptness/cases.json``) with the expected ordering and
promptness reading per case -- not a claim that the module already
implements promptness.

The ten cases are the ones named on the public-agentprotocol thread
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
profile's signature scheme.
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
    "received_at",
    "applied_at",
    "received_sequence",
    "verifier_sequence",
    "verifier_id",
    "clock_id",
)

RECEIVED_AT = "2026-12-30T09:30:00+00:00"
DECISION_AFTER_APPLIED = "2026-12-30T09:35:00+00:00"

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

Status: proposed profile text pinned beside ten JSON fixtures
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
with its own `sha256` and the `commit_pin` `{COMMIT_PIN}`; the profile text,
the case list and every case digest are pinned in
`fixtures/promptness/manifest.json`.  Expected ordering per case is the
existing `approval_reading.evaluate_revocation_order` reading of the signed
block; expected promptness and reliance follow the readings above.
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


def ordering_reading(block: Mapping[str, Any], decision_at: str, decision_sequence: int | None = None) -> dict[str, Any]:
    """The existing ordering reading, read unchanged from the signed status block."""
    reading = evaluate_revocation_order(
        block,
        decision_at=decision_at,
        decision_sequence=decision_sequence,
        verifier_key=VERIFIER_KEY,
    )
    return {"verdict": reading.verdict, "reason": reading.reason}


def promptness_reading(profile: Mapping[str, Any], block: Mapping[str, Any]) -> dict[str, Any]:
    """Reference reading of the promptness layer for the pinned fixture set.

    This is the fixture-set reference beside the profile text, not a new
    function of the approval-reading module.
    """
    if not profile.get("profile_id"):
        return {"verdict": "inconclusive", "reason": "PROFILE_UNNAMED", "delay_s": None}
    received = _ts(block.get("received_at"))
    applied = _ts(block.get("applied_at"))
    if received is None:
        return {"verdict": "inconclusive", "reason": "RECEIPT_TIME_MISSING", "delay_s": None}
    if applied is None:
        return {"verdict": "inconclusive", "reason": "APPLIED_TIME_MISSING", "delay_s": None}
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


def _case(
    case_id: str,
    title: str,
    profile: Mapping[str, Any],
    block: Mapping[str, Any],
    *,
    decision_at: str | None = DECISION_AFTER_APPLIED,
    decision_sequence: int | None = None,
    delivery_log: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    assert decision_at is not None
    return _finish(
        {
            "case_id": case_id,
            "title": title,
            "profile": dict(profile),
            "status_block": dict(block),
            "decision_at": decision_at,
            "decision_sequence": decision_sequence,
            "delivery_log": dict(delivery_log) if delivery_log is not None else None,
            "expected": {
                "ordering": ordering_reading(block, decision_at, decision_sequence),
                "promptness": promptness_reading(profile, block),
                "reliance": reliance_cap(profile, block, delivery_log),
            },
        }
    )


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
