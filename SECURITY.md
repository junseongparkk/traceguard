<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Security Policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private
vulnerability reporting: open the repository's **Security** tab
(<https://github.com/junseongparkk/traceguard/security>) and choose
**Report a vulnerability**.

You can also reach the maintainer by email at
<junseongparkcom@gmail.com>.

Do not open a public issue for a security problem, and do not include real
customer data, API keys or Sentry DSNs in a report.

Please include: the version or commit, the Python version, a description of
the problem, the steps or input needed to reproduce it, and any suggested fix.

## What to expect

- An acknowledgement within 14 days of the report.
- A fix, or a written explanation of the decision, coordinated with the
  reporter before any public disclosure.

## Supported versions

The latest release on the `main` branch is supported.

## Scope and known limitations

TraceGuard is a deterministic guard layer, not a classifier: the taint check is
a substring match against fetched text, and the receipt ledger is
tamper-evident (a local SHA-256 hash chain), not tamper-proof. These and other
limits are described in
[docs/limitations.md](https://github.com/junseongparkk/traceguard/blob/main/docs/limitations.md).
Reports that show a way around the guard rules, the approval digest binding,
the loop breaker or the receipt chain are in scope; reports that only restate a
documented limitation are not.
