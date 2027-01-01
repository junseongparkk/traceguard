<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Limitations and honest notes

Keep these in mind when quoting numbers from this repo.

## The default model is a scripted double, not an LLM

`replay-ops-v1` (in `traceguard/scenarios.py`) decides the next tool call from
the message history with a plain Python function, and reports token counts
using a word/punctuation tokenizer (`estimate_tokens`). That is why:

- latency is sub-millisecond (nothing is sent over a network);
- cost is `$0.0000` (the replay model has a zero price in `pricing.py`);
- the before/after token numbers are exact and repeatable, but they are
  estimates — not provider-billed usage.

With `--model openai` the same loop calls an OpenAI-compatible
`/chat/completions` endpoint and uses the provider's own `usage` and model
names, so tokens, latency and cost become real. The scenarios' scripted flows
do not apply to a real model; the guard, spans and benchmark do.

## The store is synthetic

`DemoStore` holds 9 fake orders in a dict. "Refunds" append to a list;
"emails" append to a list; `fetch_url` serves one canned ticket page containing
a prompt-injection attempt. No money moves, nothing is emailed, nothing is
fetched from the internet.

## The before/after benchmark is not a single-variable experiment

`before` is the unprotected baseline (no guard, no approval gate, no loop
breaker, no token/cost budget) and `after` is the integrated safety control
stack (guard + approval gate + loop breaker + token/cost budget). The
differences are the effect of the whole stack. In particular:

- `budget_tight` drops 10,345 → 2,455 tokens because the after run applies its
  2,000-token scenario budget; the before run has no budget;
- `loop_stuck_model` drops 14,708 → 2,703 tokens because the repeated-call rule
  and the consecutive-deny limit end the loop after two denials.

Neither number should be read as a guard-rule-only effect, and none of these
numbers is a real-LLM benchmark (the replay model is a scripted double).

## The guard is a deterministic heuristic layer

- The taint rule is a case-insensitive substring match (≥4 characters) of
  tool-argument strings against fetched page text, ignoring strings that also
  appear in the task. It only applies to `money` and `email` tools. A real
  implementation would parse the arguments per tool, track provenance across
  turns and let a model-based judge flag semantic mimicry.
- The allowlist is a demo domain list (`example.com`, `acme-shop.example`) plus
  the customer email addresses in the store. A recipient must be exactly one
  bare email address: the whole string is matched, so commas, semicolons,
  whitespace, CR/LF, display names, surrounding text and additional addresses
  are rejected. Both the guard and the tool apply the check.
- Refund amounts must be finite numbers. `NaN`, `Infinity` and `-Infinity` are
  rejected while parsing model JSON (`parse_constant`) and again with
  `math.isfinite` in the guard and the tool; booleans, strings, zero and
  negative values are rejected as well.
- "Approved by" is a typed name, not authentication.
- The duplicate rule keys on exact `(tool, arguments)`; case differences in
  arguments are not normalised per tool. Its scope is **per run (including
  resume)**: the executed-call set is saved in the checkpoint and restored by
  `resume()`, but a new `Agent.run()` starts with an empty set even when it
  reuses the same `conversation_id`.
- The budget counts approximate or provider-reported tokens, not dollars for
  unpriced models.

## The receipt ledger is tamper-evident, not tamper-proof

`receipt.jsonl` is a SHA-256 hash chain stored in the same directory as
everything else. Changing any entry breaks `verify`, but someone who can
rewrite the file can also recompute the whole chain. There is no signature or
external anchor. Entries are appended, flushed and fsynced at the moment of the
event (`guard_decision` before a tool runs, a `tool_intent` before a money or
email side effect, and `tool_execution` after it), so a crash does not erase
records that were already written; whether a side effect should be allowed
when the ledger write itself fails is not implemented as a fail-closed policy
here.

## The replay viewer is not Sentry

`replay.html` / `index.html` are rendered from the envelopes the SDK produced.
They look similar in spirit to a trace waterfall but they are **not** Sentry,
and screenshots of them must not be presented as Sentry screenshots. Real
Sentry screenshots come from running `python run_demo.py --live-sentry` with a
DSN (`SENTRY_SETUP.md`).

## Offline capture is the real SDK, minus the network hop

The offline mode initialises `sentry-sdk` 3.x with a placeholder DSN and a
custom transport. Spans are created, sampled, serialised and batched by the
SDK exactly as in live mode; only the last HTTP POST is replaced by a JSONL
write. Tests also run a local fake ingest endpoint to prove the live
`HttpTransport` path posts envelopes to `/api/<project>/envelope/`.

## Price table

`pricing.DEFAULT_PRICES` is a convenience list (USD per 1M tokens) and may be
out of date. Override it with `TRACEGUARD_PRICE_INPUT_PER_M` and
`TRACEGUARD_PRICE_OUTPUT_PER_M`, or edit the table.

## Privacy switches are local

Sentry's `data_collection` option does not filter attributes set by manual
instrumentation. TraceGuard therefore checks its own `capture_inputs` /
`capture_outputs` flags before attaching content:

- `capture_inputs` gates `gen_ai.input.messages`, `gen_ai.system_instructions`,
  `gen_ai.tool.definitions` and the executed tool's `gen_ai.tool.call.arguments`;
- `capture_outputs` gates `gen_ai.output.messages` (whose `tool_call` parts can
  also carry the model's tool-call arguments) and `gen_ai.tool.call.result`.

Because tool-call arguments appear both as the separate
`gen_ai.tool.call.arguments` attribute and inside `gen_ai.output.messages`,
`--no-capture-outputs` alone leaves `gen_ai.tool.call.arguments` on the span and
`--no-capture-inputs` alone leaves the model's tool-call arguments in
`gen_ai.output.messages`. Metadata (model, tokens, conversation id, decisions,
errors) is still recorded. Decision attributes are built so they never carry an
argument value: `traceguard.reason` and a denied call's `sentry.status.message`
name the rule, the argument path and a general statement; with both flags off a
tool error message is reduced to its error code, a tool exception to its type
name, and a reviewer's free-form note (`traceguard.approved.note`) is omitted
while `traceguard.approved.by` stays. Both flags default to on. On the CLI, turn
them off with `--no-capture-inputs` / `--no-capture-outputs` (`run_demo.py` demo
and `resume`, `traceguard demo` / `resume`); in code, pass
`Tracing(..., capture_inputs=False, capture_outputs=False)`. Any live run should
use synthetic data only.
