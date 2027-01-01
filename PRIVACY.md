<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Privacy

TraceGuard is a local Python package and command-line tool. The project runs
no server and collects no telemetry, accounts or analytics.

## Default (offline) mode

`traceguard demo`, `python run_demo.py` and the other commands write files only
to the local output directory (`runs/demo/` by default): Sentry span envelopes
(JSONL), the hash-chained receipt ledger (JSONL) and HTML reports. Nothing is
sent over the network. The demo store, customers and orders are synthetic.

## Live Sentry mode (opt-in)

`--live-sentry` sends the same spans to the Sentry project whose DSN you set in
`SENTRY_DSN`. That transmission is your decision and is governed by your
agreement with Sentry. Prompt, response, tool-argument and tool-result text is
attached to spans by default, so pass `--no-capture-inputs
--no-capture-outputs` (or `Tracing(..., capture_inputs=False,
capture_outputs=False)`) to keep that content off the wire; only model, token,
conversation, decision and error metadata is then sent. Decision attributes
(`traceguard.rule`, `traceguard.reason`, `error.type`) carry rule names,
argument paths and general statements only — never argument values.

## Data written locally

- `receipt.jsonl` records guard decisions, tool intents and executions with a
  SHA-256 digest of the tool arguments, not the argument values.
- A held call's arguments are kept in the local approval queue so a person can
  review what they are approving.
- Captured envelopes are the SDK's own payloads; with the content flags off
  they carry no prompt, response or tool text.
- TraceGuard itself uploads nothing and shares no data with the project
  maintainers.

## Applicable law

The project is maintained from the Republic of Korea and is designed to comply
with the Personal Information Protection Act (PIPA) and, where an operator is
subject to it, the EU General Data Protection Regulation (GDPR). Operators
control all data their runs produce; the software collects no personal data on
the maintainer's behalf. Do not use live mode with real customer data unless
you have a lawful basis and your own configuration meets your compliance
requirements.

## Contact

Questions about privacy: open an issue at
<https://github.com/junseongparkk/traceguard/issues>.
