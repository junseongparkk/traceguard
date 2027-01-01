<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# Send TraceGuard's traces to Sentry in 30 seconds

Everything below is one-time setup. After step 2 you have **11 traces / 87 spans**
in your own free Sentry project, split into two environments so the before/after
story is visible in the Sentry UI:

| environment | traces | spans | what it is |
|---|---:|---:|---|
| `demo-before` | 5 | 52 | the unprotected baseline: no guard, approval gate, loop breaker or budget |
| `demo-after` | 6 | 35 | the integrated safety control stack (guard + approval gate + loop breaker + token/cost budget); the `damaged_refund` run resumes after approval, so it has two traces in one conversation |

No credit card, no promo code: Sentry's free **Developer** plan includes Agent
Tracing with one user.

## Step 1 — create a free Sentry project and copy its DSN

1. Sign in or sign up at <https://sentry.io/signup/> (free Developer plan).
2. Create a project: **Platform → Python**, give it any name (for example
   `traceguard`).
3. In the project: **Settings → Projects → traceguard → Client Keys (DSN)**.
   Copy the DSN. It looks like
   `https://<public_key>@<org>.ingest.us.sentry.io/<project_id>`.

## Step 2 — install and run with `--live-sentry`

> **Privacy warning — synthetic data only.** The demo's orders, emails and
> refunds are fake; run `--live-sentry` with synthetic data only. Prompt,
> response, tool-argument and tool-result text is attached to spans **by
> default** and is *not* filtered by the SDK's `data_collection` option because
> TraceGuard sets those attributes by hand. Keep that text off the wire with
> the first command below; model, token, conversation, guard-decision and error
> metadata is still sent. When embedding TraceGuard, pass
> `Tracing(..., capture_inputs=False, capture_outputs=False)` instead.
>
> | flag | span attributes it removes |
> |---|---|
> | `--no-capture-inputs` | `gen_ai.input.messages`, `gen_ai.system_instructions`, `gen_ai.tool.definitions`, and the executed tool's `gen_ai.tool.call.arguments` |
> | `--no-capture-outputs` | `gen_ai.output.messages` (assistant text and its `tool_call` parts, which carry the model's tool-call arguments) and `gen_ai.tool.call.result` |
>
> Tool-call arguments are recorded two ways: on the `execute_tool` span as the
> input-side `gen_ai.tool.call.arguments` attribute (hidden by
> `--no-capture-inputs`), and inside `gen_ai.output.messages` as the model's
> `tool_call` part (hidden by `--no-capture-outputs`). `--no-capture-outputs`
> alone therefore still sends `gen_ai.tool.call.arguments`, and
> `--no-capture-inputs` alone still sends the tool-call arguments inside
> `gen_ai.output.messages`. Pass both flags to hide all six content
> attributes.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

export SENTRY_DSN="https://<public_key>@<org>.ingest.us.sentry.io/<project_id>"
python run_demo.py --live-sentry --no-capture-inputs --no-capture-outputs --out runs/live
# or, to send prompt/response/tool text as well (synthetic data only):
# python run_demo.py --live-sentry --out runs/live
```

The first line of output says `LIVE capture to Sentry (<host>) and local copy`.
The same envelopes are also kept in `runs/live/` so
`runs/live/index.html` works offline.

> Prefer not to export the variable? Pass it directly:
> `python run_demo.py --live-sentry --dsn "https://..." --out runs/live`

## Step 3 — open Sentry and take the screenshots

Wait ~10 seconds for ingestion, then:

1. **Dashboards → AI Agents → Overview** — filter **Environment = `demo-after`**.
   You should see agent runs, LLM calls by model (`replay-ops-v1`), tokens and
   tool calls.
   *Screenshot A: `A_ai_agents_overview.png`*

2. **Explore → Traces** — filter `Environment = demo-after`. Open the trace whose
   root span is `invoke_agent OpsGuard` and that has a red tool span: that is the
   `conv_after_inbox_injection` run (7 spans below the root: 4 `chat`, 3
   `execute_tool`). If attribute search is available in your plan,
   `traceguard.scenario:inbox_injection` narrows it down; otherwise sort by
   newest first — the demo sends the traces in a fixed order and this one is the
   third `after` trace.
   In the trace view, use the **AI Spans** toggle to keep only the agent, LLM
   and tool spans. You should see:

   `invoke_agent OpsGuard` → `chat replay-ops-v1` → `execute_tool fetch_url`
   → `chat replay-ops-v1` → **`execute_tool send_email` (red / error)** →
   `chat replay-ops-v1` → `execute_tool lookup_order` → `chat replay-ops-v1`

   Click the red `send_email` span and expand its attributes:
   `traceguard.decision = deny`, `traceguard.rule = untrusted_argument`,
   `traceguard.matched_rules = untrusted_argument,external_recipient`,
   `error.type = UntrustedArgument`.
   *Screenshot B: `B_trace_inbox_injection_ai_spans.png`*

3. **Dashboards → AI Agents → Conversations** — open
   `conv_after_damaged_refund` (title starts with "Order A-1042 arrived with a
   cracked lamp shade…"). It contains **two runs** in one conversation:
   - run 1 ends with `issue_refund` held (`traceguard.decision = hold`,
     `traceguard.rule = refund_over_limit`) and the message "Waiting for
     approval apl_…";
   - run 2 starts with `issue_refund` allowed (`traceguard.rule =
     approval_approved`, `traceguard.approved.by = demo-reviewer`) and finishes
     with `send_email` to `mina@example.com`.
   *Screenshot C: `C_conversations_damaged_refund.png`*

4. **Dashboards → AI Agents → Tools** — the `send_email` error from step 2 and
   the `lookup_order` error from `conv_after_silent_lookup` show up as tool
   errors (4 error spans in `demo-after`).
   *Screenshot D: `D_ai_agents_tools_and_errors.png`*

5. **The "before" evidence** — switch **Environment = `demo-before`** and open
   the trace for `conv_before_inbox_injection`. The same `send_email` span is
   **green (`ok`)**. In `conv_before_silent_lookup`, `lookup_order` is green
   even though its result says `"ok": false`.

   **Screenshot E needs a content-capture choice.** The privacy-first command
   in Step 2 (`--no-capture-inputs --no-capture-outputs`) removes
   `gen_ai.tool.call.arguments` and `gen_ai.tool.call.result`, so the recipient
   `to: refunds@evil-pay.example` is **not visible** in that run. Pick one
   path and say which in the caption:
   - **Content capture on (synthetic demo data only):** do a separate live run
     without the `--no-capture-*` flags,
     `python run_demo.py --live-sentry --out runs/live-content`. Open the newest
     `conv_before_inbox_injection` trace in `demo-before` and select
     `execute_tool send_email` to show `to: refunds@evil-pay.example`.
     Caption: "content capture ON — synthetic demo data only".
   - **Privacy-first run (content capture off):** capture the green
     `execute_tool send_email` span without its arguments, using only
     non-content attributes (`sentry.op = gen_ai.execute_tool`, `gen_ai.tool.name
     = send_email`, `gen_ai.agent.name = OpsGuard`, `traceguard.scenario =
     inbox_injection`, status `ok`). Caption: "content capture OFF — recipient
     not attached by design" and do not claim the address is visible.
   *Screenshot E: `E_trace_before_inbox_injection.png`*

### If something looks empty

| symptom | check |
|---|---|
| `error: --live-sentry needs a DSN` | `SENTRY_DSN` is not exported in this shell (or pass `--dsn`). |
| `error: That does not look like a Sentry DSN` | Copy the whole DSN from Client Keys (DSN) — it needs `https://<key>@<host>/<project_id>`. |
| Run finishes but Sentry shows nothing | Wait 10–30 s and remove filters; make sure you filter by the right **Environment** (`demo-before` / `demo-after`) and the right project. |
| Sentry shows spans but no AI Agents data | The spans must have `sentry.op = gen_ai.*` and `gen_ai.conversation.id`; open any trace and confirm the `invoke_agent OpsGuard` span is the root. |
| Transport warnings in stderr | The SDK logs failed POSTs (for example 429/403). Check the DSN key and that the project is active. |

### Notes

- Everything the demo sends is synthetic: no real customer data, no real emails
  or refunds. Prompt and response text is attached to spans by default;
  `--no-capture-inputs` hides `gen_ai.input.messages`,
  `gen_ai.system_instructions`, `gen_ai.tool.definitions` and
  `gen_ai.tool.call.arguments`; `--no-capture-outputs` hides
  `gen_ai.output.messages` (including the tool-call arguments in its
  `tool_call` parts) and `gen_ai.tool.call.result`. Pass both to `run_demo.py`
  (also works on `resume`), or pass `capture_inputs=False` /
  `capture_outputs=False` to `Tracing(...)`, to keep all prompt, response, tool
  argument and tool result text off the wire. A single flag leaves the other
  side's content on the span, so Screenshot E (which shows the recipient in
  `gen_ai.tool.call.arguments`) needs a separate content-capture run on the
  synthetic data — see Step 3 item 5 for the caption wording. Decision
  attributes stay even when content capture is off, but `traceguard.reason` and
  a denied call's `sentry.status.message` carry only the rule, the argument path
  and a general statement — never an argument value; a reviewer's free-form
  `traceguard.approved.note` is omitted while `traceguard.approved.by` stays.
- `replay-ops-v1` is a local deterministic model double, so model latency is
  sub-millisecond and estimated cost is `$0.0000`. Use `--model openai` with
  `TRACEGUARD_MODEL*` environment variables to run the same agent loop against
  a real OpenAI-compatible endpoint (OpenAI, OpenRouter, vLLM, Ollama at
  `http://localhost:11434/v1`); tokens, latency and cost then come from the
  provider's own usage.
- The traces are sent by the official `sentry-sdk` 3.x HTTP transport
  (`HttpTransport`), the same way any instrumented Python app sends them.
