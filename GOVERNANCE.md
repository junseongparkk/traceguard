<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Governance

TraceGuard is a small open-source project with a single maintainer. This
document describes who is responsible for what and how changes are made today.
The machine-readable roles and contacts are in
[security-insights.yml](https://github.com/junseongparkk/traceguard/blob/main/security-insights.yml).

## Maintainer

- **Junseong Park** ([@junseongparkk](https://github.com/junseongparkk)) is the
  project maintainer and the repository administrator.

There are no other maintainers, reviewers or committers at this time. The
maintainer is listed as the administrator and as the core team in
`security-insights.yml`.

## Responsibilities

The maintainer is responsible for:

- reviewing and merging pull requests on the `main` branch;
- triaging issues and answering questions in the issue tracker;
- handling private vulnerability reports as described in
  [SECURITY.md](https://github.com/junseongparkk/traceguard/blob/main/SECURITY.md);
- preparing releases and their provenance through the `release` workflow;
- keeping dependencies and GitHub Actions up to date (see
  [Dependency management](#dependency-management));
- the repository settings, including the `main` branch ruleset and secret
  scanning.

## Decision making

- Ideas and problem reports are discussed in the public issue tracker. Small
  fixes can go straight to a pull request.
- The maintainer makes the decision on whether a change is accepted, based on
  the discussion in the issue or pull request.
- Changes to the default branch land through a pull request. The `main` branch
  ruleset blocks direct pushes and branch deletion, and requires the
  `test (3.10)` and `test (3.12)` status checks to pass.
- A pull request needs no approving review from a second person because there
  is only one maintainer.
  [CONTRIBUTING.md](https://github.com/junseongparkk/traceguard/blob/main/CONTRIBUTING.md)
  describes what a change must include.

## Access

- Repository access follows least privilege. New collaborators, if any are
  added, start with read access and are listed in `security-insights.yml`
  (`project.administrators` and `repository.core-team`) when they receive a
  maintainer role.
- Repository settings are changed only by the repository administrator through
  GitHub.

## Dependency management

- The only runtime dependency is `sentry-sdk`, declared in `pyproject.toml`
  (`>=3.1,<4`) and pinned in `requirements.txt` for reproducible local and CI
  runs. The MCP wrapper in `mcp/` declares `traceguard-agent` and `mcp` in
  `mcp/pyproject.toml`.
- Dependabot checks the pip manifests in `/` and `/mcp` and the GitHub Actions
  workflows in `/` every week (`.github/dependabot.yml`). Update pull requests
  are reviewed with the same test, lint and static-analysis checks as any other
  change.
- A new runtime dependency is discussed in an issue before it is added. Release
  artifacts are built only by the tagged `release` workflow from this
  repository.

## Security reports

Vulnerability reports are handled privately as described in
[SECURITY.md](https://github.com/junseongparkk/traceguard/blob/main/SECURITY.md).
The current self-assessment is
[docs/security-assessment.md](https://github.com/junseongparkk/traceguard/blob/main/docs/security-assessment.md).

## Updating this document

Changes to governance are made by pull request that updates this file and, when
a role or contact changes, `security-insights.yml` in the same change.
