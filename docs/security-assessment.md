<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Security self-assessment

| Item | Value |
| --- | --- |
| Repository | `junseongparkk/traceguard` |
| Assessed release | `v0.2.1` (package version `0.2.1`) |
| Assessment date | 2027-01-01 |
| Assessed by | Junseong Park, project maintainer (self-assessment) |
| Standard | OpenSSF Open Source Project Security Baseline, catalog version `v2026-08-28`, maturity levels 1 and 2 |
| Supporting scan | local `pvtr` v0.23.2 with the `openssf/github-repo` 0.34.2 plugin, 2027-01-01: Level 1 24/24 Passed |

This is a self-assessment by the maintainer. It has not been reviewed by an
independent third party. The machine-readable declaration is in
[security-insights.yml](https://github.com/junseongparkk/traceguard/blob/main/security-insights.yml).

## Scope and system description

TraceGuard is a Python library and command line tool. Its main component,
`OpsGuard`, is a tool-calling agent for a synthetic online store, with a
deterministic runtime guard in front of every tool call. The repository also
contains an offline replay viewer for Sentry envelopes, a stdio MCP wrapper
(`mcp/`), conformance fixtures and tests.

### Actors

- **Operator**: runs the agent, reviews a held tool call and approves or
  declines it, and verifies a receipt ledger.
- **Agent**: the loop in `traceguard/agent.py` that asks a model for the next
  tool call and records spans.
- **Model**: either the scripted offline `ReplayModel` or an OpenAI-compatible
  endpoint over HTTPS.
- **Tools**: five local tools in `traceguard/tools.py` (`lookup_order`,
  `list_open_orders`, `issue_refund`, `send_email` and `fetch_url` for the
  support ticket page) acting on the in-memory demo store.
- **Guard**: `traceguard/guard.py`, which decides allow, hold or deny before a
  tool runs.
- **Sentry**: optional live transport for Agent Tracing spans. The default
  capture is offline and never leaves the process.

### Actions

1. The operator starts a run with a task; the agent builds a model request.
2. The model proposes a tool call (name and arguments).
3. The guard evaluates the call: it holds a refund above $50, denies a
   side-effecting call whose arguments were copied from a fetched page, an
   email outside the allowlist, a refund above the order total, or a duplicate
   call, and it stops a looping model or a run over its token budget.
4. A held call goes to the approval queue. The approval binds the exact tool
   name and arguments through a SHA-256 digest.
5. Allowed calls run and every decision is appended to a hash-chained receipt
   ledger. Spans carry `traceguard.decision`, `traceguard.rule`,
   `traceguard.approval.id` and `error.type` where they apply.
6. The replay viewer renders captured envelopes as an HTML report.

### Attack surface

- **Fetched text**: a support ticket page can carry instructions. The guard
  treats tool arguments copied from fetched text as untrusted (taint
  substring check) and denies side-effecting calls.
- **Model output**: tool arguments come from the model; the guard rules and the
  approval digest limit what an incorrect or manipulated call can do.
- **Approval queue**: JSON on disk; a decision is only valid for the exact
  digest it approved.
- **Receipt ledger**: a local SHA-256 hash chain. It is tamper-evident, not
  tamper-proof; anyone who can rewrite the whole file can rebuild the chain.
- **Replay HTML**: rendering escapes captured input before inserting it into
  the report.
- **Live transport**: sends spans over HTTPS to the configured Sentry DSN.
  Input and output content capture is on by default and can be turned off with
  `--no-capture-inputs` and `--no-capture-outputs`.
- **Model endpoint**: `OpenAICompatibleModel` accepts only `http://` or
  `https://` base URLs.
- **MCP wrapper**: a local stdio server in `mcp/` that exposes four existing
  TraceGuard functions as MCP tools.
- **Supply chain**: Python dependencies (`sentry-sdk`, plus `mcp` for the
  wrapper), GitHub Actions used by the workflows, PyPI trusted publishing and
  GitHub releases.

More detail is in
[docs/architecture.md](https://github.com/junseongparkk/traceguard/blob/main/docs/architecture.md)
and
[docs/limitations.md](https://github.com/junseongparkk/traceguard/blob/main/docs/limitations.md).

## Security functions and practices

- **Deterministic guard**: hold above a refund threshold, deny on taint, email
  allowlist, refund limit and duplicate calls, loop breaker and token budget.
  The guard is a deterministic heuristic layer, not a classifier.
- **Approval binding**: an approval records the SHA-256 digest of the tool name
  and arguments, so changed arguments cannot reuse an approval.
- **Receipt ledger**: hash-chained JSONL with a verifier
  (`python -m traceguard verify <receipt.jsonl>`).
- **Offline capture by default**: the demo needs no account or network.
- **Privacy switches**: content capture can be disabled for live runs; tests
  check that the switches remove the content attributes.
- **Continuous integration**: `tests.yml` runs 375 unittest tests, coverage,
  ruff and bandit on Python 3.10 and 3.12 for pushes and pull requests. The
  same 375 tests pass on the `v0.2.1` tag in the `release` workflow.
- **Secret scanning**: GitHub secret scanning and push protection are enabled.
- **Release pipeline**: `release.yml` builds from the tagged commit, attests
  the distributions with SLSA v1.0 Build Level 2 provenance through
  `actions/attest`, and attaches the `.sigstore.json` bundle and
  `SHA256SUMS`. PyPI uploads use Trusted Publishing (OIDC) in
  `publish-pypi.yml`.
- **Dependencies**: Dependabot updates pip manifests and GitHub Actions weekly
  (`.github/dependabot.yml`), and review follows
  [GOVERNANCE.md](https://github.com/junseongparkk/traceguard/blob/main/GOVERNANCE.md#dependency-management).

## OSPS Baseline v2026-08-28 assessment

The table lists the maturity level 1 and 2 requirements that apply to this
repository. Status is the maintainer's assessment at the date above.

### Level 1

| Requirement | Status | Evidence |
| --- | --- | --- |
| AC-01.01 MFA for sensitive actions | Met | Enforced by GitHub for the repository account. |
| AC-02.01 Least privilege for new collaborators | Met | Single owner; repository access starts at read. See GOVERNANCE.md. |
| AC-03.01 No direct commits to the primary branch | Met | `main` ruleset requires a pull request. |
| AC-03.02 Primary branch deletion prevented | Met | `main` ruleset blocks deletion. |
| BR-01.01 Untrusted input sanitized in CI | Met | Workflow inputs are passed through `env:`. |
| BR-01.03 Untrusted code keeps no privileged credentials | Met | No `pull_request_target` or `workflow_run`; `permissions` is declared per workflow. |
| BR-03.01 Official channels use HTTPS | Met | Repository and documentation links use HTTPS. |
| BR-03.02 Distribution channels are authenticated HTTPS | Met | GitHub releases and PyPI. |
| BR-07.01 No secrets stored in the repository | Met | Secret scanning and push protection enabled; `tools` declares `type: secret`. |
| DO-01.01 User guide for basic functionality | Met | README Installation, Quickstart and CLI sections; `project.documentation.detailed-guide`. |
| DO-02.01 Defect reporting instructions | Met | CONTRIBUTING.md, GitHub Issues and SECURITY.md. |
| GV-02.01 Public discussion channel | Met | GitHub Issues is enabled. |
| GV-03.01 Contribution process documented | Met | CONTRIBUTING.md. |
| LE-02.01 Source license is OSI approved | Met | MIT. |
| LE-02.02 Release assets carry an OSI approved license | Met | MIT; `license-files` in `pyproject.toml`. |
| LE-03.01 License in a well known location | Met | `LICENSE` and `LICENSES/MIT.txt`. |
| LE-03.02 License included in releases | Met | GitHub release archives include `LICENSE`; the wheel and sdist carry it. |
| QA-01.01 Public repository | Met | The repository is public. |
| QA-01.02 Public change history | Met | Full history on GitHub. |
| QA-02.01 Dependency list | Met | `pyproject.toml` and `requirements.txt`. |
| QA-04.01 Project repositories listed | Met | `project.repositories` in security-insights.yml. |
| QA-05.01 No generated executables committed | Met | Build outputs are ignored; none are committed. |
| QA-05.02 No unreviewable binaries | Met | Only PNG screenshots are binary. |
| VM-02.01 Security contact published | Met | SECURITY.md email and private vulnerability reporting; contact in security-insights.yml. |

### Level 2

| Requirement | Status | Evidence |
| --- | --- | --- |
| AC-04.01 CI workflow permissions are least privilege | Met | Every workflow declares `permissions`; default is read only. |
| BR-02.01 Unique version per release | Met | `v0.2.1` matches `pyproject.toml` 0.2.1. |
| BR-04.01 Release changelog | Met | CHANGELOG.md with a 0.2.1 section. |
| BR-05.01 Standardized dependency tooling | Met | pip metadata in `pyproject.toml`; pinned `requirements.txt`. |
| BR-06.01 Signed release or manifest | Met | The `v0.2.1` GitHub Release publishes a Sigstore-signed SLSA v1.0 Build Level 2 provenance bundle (`traceguard_agent-0.2.1.sigstore.json`) and `SHA256SUMS` next to the wheel and the sdist; `gh attestation verify` passes for both. `v0.2.0` was published before `release.yml` existed and has no attestation. |
| DO-06.01 Dependency management policy | Met | GOVERNANCE.md dependency management section; `.github/dependabot.yml`. |
| DO-07.01 Build from source instructions | Met | README Build from source section. |
| GV-01.01 Members with sensitive access listed | Met | `project.administrators` and `repository.core-team` in security-insights.yml. |
| GV-01.02 Roles and responsibilities | Met | GOVERNANCE.md. |
| GV-03.02 Requirements for acceptable contributions | Met | CONTRIBUTING.md pull request rules; `repository.documentation.review-policy`. |
| LE-01.01 Contribution permission asserted | Met | Inbound contributions are licensed under MIT as stated in CONTRIBUTING.md, under the GitHub Terms of Service. |
| QA-03.01 Required status checks | Met | `main` ruleset requires `test (3.10)` and `test (3.12)`. |
| QA-06.01 Automated tests before acceptance | Met | `tests.yml` runs on pull requests and the required checks gate the merge. |
| SA-01.01 Design documentation | Met, review requested | `docs/architecture.md` describes actors, actions, guard state, envelope capture and replay. |
| SA-02.01 External interface documentation | Met, review requested | README CLI and configuration sections; `docs/architecture.md`. |
| SA-03.01 Security assessment | Met, review requested | This document. |
| VM-01.01 Vulnerability disclosure policy and response time | Met | SECURITY.md: acknowledgement within 14 days and coordinated disclosure. |
| VM-03.01 Private vulnerability reporting | Met | GitHub private vulnerability reporting and email in SECURITY.md. |
| VM-04.01 Public disclosure of found vulnerabilities | Met, process in place | GitHub Security Advisories is the disclosure channel. No advisories have been published because no vulnerability has been reported to date. |

## Known gaps and open items

- **Dependency graph**: GitHub dependency graph data was not available to the
  supporting scan. Dependencies are declared with pip metadata and pinned in
  `requirements.txt`, and Dependabot keeps them updated.
- **Threat modeling**: no separate formal threat model document exists. The
  attack surface and the limits of each control are described above and in
  `docs/limitations.md`.
- **Independent review**: the design document, interface documentation and
  this assessment are self-described and have not been reviewed by an outside
  party. External review is requested in the OSPS Baseline evaluation.
- **No bug bounty**: vulnerability reports are handled privately and without
  payment.

## Review

This assessment is reviewed by the maintainer at each release, and whenever a
change alters the attack surface, the guard rules, the release pipeline or the
repository settings. The next review is due at the next release.
