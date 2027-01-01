<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Changelog

Human-readable summary of each release. Versions follow Semantic Versioning.

## 0.2.1 - 2027-01-01

- First release published by the `release` workflow: the GitHub Release carries
  a Sigstore-signed SLSA v1.0 Build Level 2 provenance bundle
  (`traceguard_agent-0.2.1.sigstore.json`) and a `SHA256SUMS` manifest next to
  the wheel and the sdist.
- No library or CLI changes since 0.2.0.

## 0.2.0 — 2027-01-01

- Distribution renamed to `traceguard-agent` (the PyPI name `traceguard`
  belongs to an unrelated project); the import package remains `traceguard`
  and the command remains `traceguard`.
- Added conformance modules and pinned fixtures from public community review:
  `reliance` (reliance-record verifier), `approval_reading` (approval-binding
  checks and consumption records), `recovery` (AB-14 paired recovery gate),
  `ab_fixtures` / `ab_runner` (AB-00..AB-13 reference checker), `ab14_manifest`
  (47-case manifest), `promptness_fixtures` (P01–P21) and `ossf45` (OSSF
  AI/ML security section 4.5 rows).
- README figures updated to the measured suite: 375 tests, 880 subtests, 97.5%
  line coverage (3,718 statements, 93 missed).
- Global README links so the PyPI description renders correctly; install
  instructions for `pip install traceguard-agent` and `traceguard demo`.
- Packaging: PEP 639 license expression, `THIRD_PARTY_NOTICES.md`,
  `MANIFEST.in`.
- Added a GitHub Actions workflow (`tests.yml`) that runs the suite on
  Python 3.10 and 3.12 with coverage, ruff and bandit; `OpenAICompatibleModel`
  now rejects a `base_url` that is not an `http://` or `https://` URL.

## 0.1.0 — 2026-12-27

- First public source release: `OpsGuard`, a tool-calling agent with a
  deterministic runtime guard (hold / deny / error span / loop breaker / token
  and cost budget), approval queue with argument digests, hash-chained receipt
  ledger, offline Sentry envelope capture, HTML replay viewer and a live
  Sentry transport.
- 269 unittest tests.
