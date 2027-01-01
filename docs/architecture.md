<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Architecture

```
              task (user message)
                      │
                      ▼
        ┌─────────────────────────────┐        ┌────────────────────────────┐
        │ Agent (traceguard/agent.py) │ ─────► │ Model (replay-ops-v1 or    │
        │  run() / resume()           │ ◄───── │ OpenAI-compatible endpoint)│
        └──────────────┬──────────────┘        └────────────────────────────┘
                       │ tool call (name, args)
                       ▼
        ┌─────────────────────────────┐        ┌────────────────────────────┐
        │ Guard (guard.py)            │ ─────► │ ApprovalStore (JSON)       │
        │  evaluate() -> decision     │ hold   │  digest = sha256(tool+args)│
        └──────────────┬──────────────┘        └────────────────────────────┘
                       │ allow / deny
                       ▼
        ┌─────────────────────────────┐        ┌────────────────────────────┐
        │ Toolbox (tools.py)          │ ─────► │ DemoStore (in memory)      │
        │  lookup_order, list_open_…  │        │  orders, emails, refunds   │
        └──────────────┬──────────────┘        └────────────────────────────┘
                       │ every step wrapped in sentry_sdk.start_span
                       ▼
        ┌─────────────────────────────┐        ┌────────────────────────────┐
        │ Tracing (tracing.py)        │ ─────► │ CaptureSink -> JSONL       │
        │  offline CaptureTransport   │        │ replay.py -> HTML report   │
        │  live  HttpTransport + tee  │ ─────► │ Sentry Cloud               │
        └─────────────────────────────┘        └────────────────────────────┘
```

## One run, step by step

1. `Agent.run(task, conversation_id=…)` creates a `RunState` (messages, usage,
   pending approval, counters) and calls `_drive`.
2. `_drive` calls `sentry_sdk.new_trace()` so the run gets a fresh trace id
   (otherwise the SDK reuses the propagation context of the previous run),
   opens a scope carrying `gen_ai.conversation.id`, and starts the root span
   `invoke_agent OpsGuard` (`sentry.op=gen_ai.invoke_agent`).
3. `_loop` alternates:
   - `_model_step`: `chat <model>` span with request/response messages, tool
     definitions, token usage, cost; the assistant message (including any
     `tool_call` parts) is appended to the history;
   - budget check: if `input + output > max_tokens` or cost > `max_cost_usd`,
     the run stops with `status=budget_exceeded` **before** the tool call of
     that turn is executed;
   - `_tool_step` for each tool call: `execute_tool <name>` span, guard
     decision written on the span, then one of allow / hold / deny;
   - loop breaker: after **each** tool call the `consecutive_denies_limit`
     count is checked. Once the limit is reached the remaining calls of that
     model response are marked `blocked` and never evaluated or executed, and
     the run stops.
4. On `hold`: the approval record (tool, arguments, SHA-256 digest) is saved,
   the pending step goes into the checkpoint (`checkpoints/<run_id>.json`) and
   the root span ends with `traceguard.status=pending_approval`.
5. `Agent.resume(run_id)` loads the checkpoint, re-reads the approval, checks
   that the digest still matches, and:
   - `approved` → opens a **new root span in the same conversation** and runs
     the pending call with `decision=allow`, `rule=approval_approved`,
     `traceguard.approval.id` and `traceguard.approved.by`, then continues the
     model loop;
   - `declined` → records an `approval_declined` error span, feeds the refusal
     back to the model and lets it answer.

## Guard state

`GuardState` is per run (and survives an approval pause through the checkpoint)
and small:

- `untrusted_chunks` — text returned by `fetch_url` (and flagged by
  `screen_untrusted` for injection signals);
- `executed_calls` — canonical `tool:{json}` keys that actually ran (for the
  duplicate rule). The set is saved in the checkpoint and restored on
  `resume()`; a new `Agent.run()` starts an empty set even if it reuses the
  same `conversation_id`;
- `call_count` — number of tool calls in the run (for the cap).

## Input validation and the receipt ledger

- `send_email` validates the recipient with a strict full-string match: the
  whole `to` value must be one bare address (no commas, semicolons, CR/LF,
  whitespace, display names or surrounding text). The guard checks it before
  the call and the tool checks it again at execution time.
- Refund amounts must be finite numbers: JSON parsing uses `parse_constant` to
  reject `NaN`/`Infinity`/`-Infinity`, and the guard and the tool both check
  `math.isfinite`, positive, non-boolean and within the order total.
- `GuardDecision.reason` never contains an argument value, so `traceguard.reason`
  and a denied span's `sentry.status.message` stay safe when content capture is
  off.
- `ReceiptLedger(path=...)` is durable: every record is appended, flushed and
  fsynced when it happens. `Agent` writes `guard_decision` before a tool runs,
  a `tool_intent` record before a money/email side effect, and `tool_execution`
  after it, so a crash leaves a verifiable chain up to the last event.

## The envelope capture

`CaptureTransport` subclasses `sentry_sdk.transport.Transport` and does
nothing but call `sink.add(envelope)`. `envelope_to_record` keeps:

```json
{"sent_at": "...", "trace": {"trace_id": "...", "environment": "demo-after"},
 "items": [{"type": "span", "content_type": "application/vnd.sentry.items.span.v2+json",
            "payload": {"version": 2, "items": [ {"trace_id", "span_id", "parent_span_id",
                        "is_segment", "name", "start_timestamp", "end_timestamp", "status",
                        "attributes": {"sentry.op": {"value": "...", "type": "string"}}} ]}}]}
```

In live mode `live_transport_class(sink)` returns an `HttpTransport` subclass
whose `capture_envelope` first tees the envelope into the same sink and then
hands it to the SDK's real HTTP transport.

## Replay analysis

`replay.py` flattens span items, dedupes by `(trace_id, span_id)`, groups them
into `Trace` objects by `trace_id`, orders children by start time and derives:

- **summaries** per trace: status, stop reason, duration, tokens, cost (from
  `traceguard.usage.cost_usd` or the price table), decision counts, error spans;
- **findings**: silent failures (result `ok:false` on a non-error span),
  external emails, refunds without an approval id, blocked duplicate calls with
  the tokens spent after the first block, and context re-send overhead;
- **benchmark**: per-scenario before/after metrics plus totals
  (`benchmark.py`) computed from two captures.

## Why checkpoints exist

A held call must survive the process ending: the operator approves it from a
different command, maybe hours later. The checkpoint stores the full message
history, guard state, usage counters and the pending call with its digest. The
digest binding means an edited checkpoint cannot turn an approved $120 refund
into a $500 one: `resume` recomputes `arguments_digest(tool, arguments)` and
refuses on mismatch.
