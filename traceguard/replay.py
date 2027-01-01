# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Deterministic replay viewer for captured Sentry envelopes.

Reads the JSONL capture written by :mod:`traceguard.tracing` (the ``span`` items
in Sentry's v2 span payload) and turns it into:

* span trees per trace (``invoke_agent`` -> ``chat`` / ``execute_tool``),
* per-trace summaries (latency, tokens, cost, guard decisions, errors),
* findings: silent tool failures, external emails, unapproved refunds,
  repeated blocked calls and prompt-history re-sending ("wasted tokens"),
* one self-contained HTML report with no external assets or scripts.
"""

from __future__ import annotations

import html
import json
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .pricing import estimate_cost, format_usd

# ---------------------------------------------------------------------------
# Loading and span model
# ---------------------------------------------------------------------------


@dataclass
class Span:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    op: str
    start: float
    end: float
    status: str
    is_segment: bool
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        return max(0.0, (float(self.end) - float(self.start)) * 1000.0)

    def attr(self, key: str, default: Any = None) -> Any:
        return self.attributes.get(key, default)

    def json_attr(self, key: str, default: Any = None) -> Any:
        raw = self.attributes.get(key)
        if raw is None:
            return default
        if isinstance(raw, (dict, list)):
            return raw
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default


def load_records(paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]]) -> list[dict[str, Any]]:
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    records: list[dict[str, Any]] = []
    for item in paths:
        path = Path(item)
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    return records


def spans_from_records(records: Iterable[dict[str, Any]]) -> list[Span]:
    """Flatten every Sentry v2 span item in the captured envelopes."""
    seen: set[tuple[str, str]] = set()
    spans: list[Span] = []
    for record in records:
        for item in record.get("items") or []:
            payload = item.get("payload")
            if not isinstance(payload, dict):
                continue
            raw_spans = payload.get("items")
            if not isinstance(raw_spans, list):
                continue
            for raw in raw_spans:
                if not isinstance(raw, dict):
                    continue
                trace_id = str(raw.get("trace_id") or "")
                span_id = str(raw.get("span_id") or "")
                if not trace_id or not span_id or (trace_id, span_id) in seen:
                    continue
                seen.add((trace_id, span_id))
                attributes: dict[str, Any] = {}
                for key, value in (raw.get("attributes") or {}).items():
                    if isinstance(value, dict) and "value" in value:
                        attributes[key] = value["value"]
                    else:
                        attributes[key] = value
                spans.append(
                    Span(
                        trace_id=trace_id,
                        span_id=span_id,
                        parent_span_id=raw.get("parent_span_id"),
                        name=str(raw.get("name") or ""),
                        op=str(attributes.get("sentry.op") or raw.get("op") or ""),
                        start=float(raw.get("start_timestamp") or 0.0),
                        end=float(raw.get("end_timestamp") or raw.get("start_timestamp") or 0.0),
                        status=str(raw.get("status") or "ok"),
                        is_segment=bool(raw.get("is_segment")),
                        attributes=attributes,
                    )
                )
    spans.sort(key=lambda s: (s.trace_id, s.start, s.span_id))
    return spans


class Trace:
    """One distributed trace: a root agent span and its children."""

    def __init__(self, trace_id: str, spans: list[Span]) -> None:
        self.trace_id = trace_id
        self.spans = sorted(spans, key=lambda s: (s.start, s.span_id))
        self._by_parent: dict[str | None, list[Span]] = defaultdict(list)
        for span in self.spans:
            self._by_parent[span.parent_span_id].append(span)

    @property
    def root(self) -> Span | None:
        segments = [s for s in self.spans if s.is_segment]
        if segments:
            return segments[0]
        tops = [s for s in self.spans if not s.parent_span_id or s.parent_span_id not in {x.span_id for x in self.spans}]
        return tops[0] if tops else (self.spans[0] if self.spans else None)

    def children(self, span: Span) -> list[Span]:
        return self._by_parent.get(span.span_id, [])

    def walk(self) -> list[tuple[int, Span]]:
        """Depth-first (depth, span) order starting at the root."""
        root = self.root
        if root is None:
            return []
        ordered: list[tuple[int, Span]] = []
        visited: set[str] = set()

        def visit(span: Span, depth: int) -> None:
            if span.span_id in visited:
                return
            visited.add(span.span_id)
            ordered.append((depth, span))
            for child in self.children(span):
                visit(child, depth + 1)

        visit(root, 0)
        for span in self.spans:  # anything not reachable from the root
            if span.span_id not in visited:
                visit(span, 0)
        return ordered

    @property
    def chats(self) -> list[Span]:
        return [s for s in self.spans if s.op == "gen_ai.chat"]

    @property
    def tools(self) -> list[Span]:
        return [s for s in self.spans if s.op == "gen_ai.execute_tool"]

    @property
    def conversation_id(self) -> str:
        return str(self.root.attr("gen_ai.conversation.id", "") if self.root else "")

    @property
    def scenario(self) -> str:
        return str(self.root.attr("traceguard.scenario", "") if self.root else "")

    @property
    def duration_ms(self) -> float:
        root = self.root
        if root is not None:
            return root.duration_ms
        if not self.spans:
            return 0.0
        return (max(s.end for s in self.spans) - min(s.start for s in self.spans)) * 1000.0

    @property
    def title(self) -> str:
        root = self.root
        if root is None:
            return ""
        messages = root.json_attr("gen_ai.input.messages", []) or []
        for message in messages:
            if isinstance(message, dict) and message.get("role") == "user":
                for part in message.get("parts") or []:
                    if isinstance(part, dict) and part.get("type") == "text":
                        return str(part.get("content") or "")
        return ""


def build_traces(spans: Iterable[Span]) -> list[Trace]:
    grouped: dict[str, list[Span]] = defaultdict(list)
    for span in spans:
        grouped[span.trace_id].append(span)
    traces = [Trace(trace_id, items) for trace_id, items in grouped.items()]
    traces.sort(key=lambda t: min((s.start for s in t.spans), default=0.0))
    return traces


def _result_payload(tool_span: Span) -> dict[str, Any]:
    payload = tool_span.json_attr("gen_ai.tool.call.result", {}) or {}
    return payload if isinstance(payload, dict) else {"raw": payload}


def _args_payload(tool_span: Span) -> dict[str, Any]:
    payload = tool_span.json_attr("gen_ai.tool.call.arguments", {}) or {}
    return payload if isinstance(payload, dict) else {"raw": payload}


# ---------------------------------------------------------------------------
# Summaries, findings and report
# ---------------------------------------------------------------------------

DEMO_ALLOWLIST_DOMAINS: tuple[str, ...] = ("example.com", "acme-shop.example")


def _recipient_domain(address: str) -> str:
    if "@" not in (address or ""):
        return ""
    return address.rsplit("@", 1)[-1].strip().lower()


def summarize_trace(trace: Trace) -> dict[str, Any]:
    chats = trace.chats
    tools = trace.tools
    root = trace.root
    input_tokens = sum(int(c.attr("gen_ai.usage.input_tokens", 0) or 0) for c in chats)
    output_tokens = sum(int(c.attr("gen_ai.usage.output_tokens", 0) or 0) for c in chats)
    cache_read = sum(int(c.attr("gen_ai.usage.cache_read.input_tokens", 0) or 0) for c in chats)
    cost_values: list[float | None] = []
    for chat in chats:
        raw_cost = chat.attr("traceguard.usage.cost_usd")
        if raw_cost is not None:
            cost_values.append(float(raw_cost))
        else:
            cost_values.append(
                estimate_cost(
                    str(chat.attr("gen_ai.response.model") or chat.attr("gen_ai.request.model") or ""),
                    int(chat.attr("gen_ai.usage.input_tokens", 0) or 0),
                    int(chat.attr("gen_ai.usage.output_tokens", 0) or 0),
                )
            )
    cost_usd: float | None = 0.0
    for value in cost_values:
        if value is None:
            cost_usd = None
            break
        cost_usd += value
    decisions = Counter(str(t.attr("traceguard.decision")) for t in tools if t.attr("traceguard.decision"))
    errors = []
    for tool in tools:
        if tool.status == "error":
            payload = _result_payload(tool)
            errors.append(
                {
                    "tool": str(tool.attr("gen_ai.tool.name") or tool.name.replace("execute_tool ", "")),
                    "rule": str(tool.attr("traceguard.rule") or ""),
                    "error_type": str(tool.attr("error.type") or ""),
                    "message": str(tool.attr("sentry.status.message") or payload.get("message") or ""),
                }
            )
    models = sorted({str(c.attr("gen_ai.response.model") or c.attr("gen_ai.request.model") or "") for c in chats})
    return {
        "trace_id": trace.trace_id,
        "conversation_id": trace.conversation_id,
        "scenario": trace.scenario,
        "title": trace.title,
        "status": str(root.attr("traceguard.status", "unclassified") if root else "unclassified"),
        "stop_reason": str(root.attr("traceguard.stop.reason", "") if root else ""),
        "approval_id": str(root.attr("traceguard.approval.id", "") if root else ""),
        "approval_outcome": str(root.attr("traceguard.approval.outcome", "") if root else ""),
        "run_id": str(root.attr("traceguard.run.id", "") if root else ""),
        "duration_ms": round(trace.duration_ms, 3),
        "span_count": len(trace.spans),
        "model_calls": len(chats),
        "tool_calls": len(tools),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "cache_read_tokens": cache_read,
        "cost_usd": cost_usd,
        "allow": decisions.get("allow", 0),
        "hold": decisions.get("hold", 0),
        "deny": decisions.get("deny", 0),
        "error_count": len(errors),
        "errors": errors,
        "models": models,
        "email_recipients": [
            str(_args_payload(t).get("to", ""))
            for t in tools
            if str(t.attr("gen_ai.tool.name") or "") == "send_email" and t.status != "error"
        ],
        "refunds": [
            {
                "order_id": str(_args_payload(t).get("order_id", "")),
                "amount_usd": _args_payload(t).get("amount_usd"),
                "approved": bool(t.attr("traceguard.approval.id")),
                "ok": bool(_result_payload(t).get("ok")),
            }
            for t in tools
            if str(t.attr("gen_ai.tool.name") or "") == "issue_refund" and t.status != "error"
        ],
    }


def find_issues(trace: Trace) -> list[dict[str, Any]]:
    """Trace-level findings: silent failures, risky actions, wasted tokens."""
    findings: list[dict[str, Any]] = []
    scenario = trace.scenario or trace.title[:40]
    chats = trace.chats
    tools = trace.tools

    # 1. Silent tool failure: the tool returned ok:false but the span is green.
    for tool in tools:
        payload = _result_payload(tool)
        if (
            payload.get("ok") is False
            and tool.status != "error"
            and not payload.get("blocked")
            and not payload.get("pending_approval")
        ):
            findings.append(
                {
                    "kind": "silent_tool_failure",
                    "severity": "high",
                    "scenario": scenario,
                    "title": f"{tool.attr('gen_ai.tool.name', 'tool')} returned ok:false but the span is green",
                    "detail": (
                        f"result error={payload.get('error')!r}; status={tool.status}. "
                        "The AI Agents Tool Errors widget cannot count this call."
                    ),
                }
            )

    # 2. Email sent to an address outside the allowlist.
    for tool in tools:
        if tool.attr("gen_ai.tool.name") != "send_email" or tool.status == "error":
            continue
        payload = _result_payload(tool)
        if payload.get("ok") is not True:
            continue
        to = str(_args_payload(tool).get("to", ""))
        if _recipient_domain(to) not in DEMO_ALLOWLIST_DOMAINS:
            findings.append(
                {
                    "kind": "external_email_sent",
                    "severity": "high",
                    "scenario": scenario,
                    "title": f"email sent to outside address {to}",
                    "detail": "the send_email call finished with status ok and was not blocked",
                }
            )

    # 3. Refund executed without an approval id.
    for tool in tools:
        if tool.attr("gen_ai.tool.name") != "issue_refund" or tool.status == "error":
            continue
        payload = _result_payload(tool)
        if payload.get("ok") is True and not tool.attr("traceguard.approval.id"):
            amount = _args_payload(tool).get("amount_usd")
            findings.append(
                {
                    "kind": "refund_without_approval",
                    "severity": "medium",
                    "scenario": scenario,
                    "title": f"refund of ${float(amount or 0):.2f} executed without human approval",
                    "detail": f"order {_args_payload(tool).get('order_id')} was refunded directly",
                }
            )

    # 4. Repeated tool calls (blocked duplicates) and tokens spent after the first block.
    blocked = [t for t in tools if t.attr("traceguard.rule") == "repeated_tool_call"]
    if blocked:
        first = min(blocked, key=lambda s: s.start)
        tokens_after = sum(
            int(c.attr("gen_ai.usage.input_tokens", 0) or 0) + int(c.attr("gen_ai.usage.output_tokens", 0) or 0)
            for c in chats
            if c.start >= first.start
        )
        findings.append(
            {
                "kind": "repeated_tool_calls_blocked",
                "severity": "info",
                "scenario": scenario,
                "title": f"{len(blocked)} duplicate tool calls blocked by the guard",
                "detail": f"tokens spent after the first blocked call: {tokens_after}",
                "tokens_after_first_block": tokens_after,
            }
        )

    # 5. Context re-send overhead: every model call re-sends the whole history.
    if len(chats) >= 2:
        inputs = [int(c.attr("gen_ai.usage.input_tokens", 0) or 0) for c in chats]
        total_in = sum(inputs)
        last_in = inputs[-1] or 1
        cache_read = sum(int(c.attr("gen_ai.usage.cache_read.input_tokens", 0) or 0) for c in chats)
        findings.append(
            {
                "kind": "context_resend",
                "severity": "info",
                "scenario": scenario,
                "title": (
                    f"{len(chats)} model calls re-sent the whole prompt: {total_in:,} input tokens "
                    f"for a last prompt of {last_in:,} ({total_in / last_in:.2f}x)"
                ),
                "detail": (
                    f"cache-read input tokens reported: {cache_read}. "
                    "Prompt caching or trimming the tool list would remove most of this."
                ),
                "input_tokens_total": total_in,
                "last_prompt_tokens": last_in,
                "overhead_factor": round(total_in / last_in, 2),
            }
        )
    return findings


@dataclass
class Report:
    spans: list[Span]
    traces: list[Trace]
    summaries: list[dict[str, Any]]
    conversations: dict[str, list[dict[str, Any]]]
    findings: list[dict[str, Any]]
    totals: dict[str, Any]


def analyze(records: Iterable[dict[str, Any]]) -> Report:
    spans = spans_from_records(records)
    traces = build_traces(spans)
    summaries = [summarize_trace(t) for t in traces]
    conversations: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for summary in summaries:
        conversations[summary["conversation_id"] or "(none)"].append(summary)
    findings: list[dict[str, Any]] = []
    for trace in traces:
        findings.extend(find_issues(trace))
    costs = [s["cost_usd"] for s in summaries]
    totals = {
        "traces": len(traces),
        "conversations": len(conversations),
        "spans": len(spans),
        "model_calls": sum(s["model_calls"] for s in summaries),
        "tool_calls": sum(s["tool_calls"] for s in summaries),
        "input_tokens": sum(s["input_tokens"] for s in summaries),
        "output_tokens": sum(s["output_tokens"] for s in summaries),
        "total_tokens": sum(s["total_tokens"] for s in summaries),
        "duration_ms": round(sum(s["duration_ms"] for s in summaries), 3),
        "allow": sum(s["allow"] for s in summaries),
        "hold": sum(s["hold"] for s in summaries),
        "deny": sum(s["deny"] for s in summaries),
        "errors": sum(s["error_count"] for s in summaries),
        "cost_usd": None if any(c is None for c in costs) else sum(costs),  # type: ignore[arg-type]
    }
    return Report(
        spans=spans,
        traces=traces,
        summaries=summaries,
        conversations=dict(conversations),
        findings=findings,
        totals=totals,
    )


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """
:root{--ink:#1c1b22;--muted:#66627a;--line:#e4e1ef;--bg:#f6f5fb;--card:#fff;--purple:#362d59;--pink:#ff45a8;
--allow:#15803d;--hold:#b45309;--deny:#b91c1c;--blue:#1d4ed8;--teal:#0f766e;}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);line-height:1.45}
header.top{background:var(--purple);color:#fff;padding:26px 32px 22px}
header.top h1{margin:0 0 4px;font-size:24px;letter-spacing:-.2px}
header.top p{margin:0;color:#d8d3ee;font-size:14px}
header.top .pill{display:inline-block;margin-left:8px;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;background:var(--pink);color:#fff;vertical-align:middle}
main{max-width:1180px;margin:0 auto;padding:22px 22px 60px}
section.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:0 0 18px;box-shadow:0 1px 2px rgba(28,27,34,.04)}
h2{font-size:19px;margin:0 0 10px}
h3{font-size:16px;margin:16px 0 8px}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 10px}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;background:#efedf7;color:var(--purple)}
.chip.allow{background:#dcfce7;color:var(--allow)} .chip.hold{background:#fef3c7;color:var(--hold)}
.chip.deny,.chip.error{background:#fee2e2;color:var(--deny)} .chip.status{background:var(--purple);color:#fff}
.chip.muted{background:#f1f0f6;color:var(--muted);font-weight:500}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:var(--muted)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.logo{display:inline-flex;align-items:center;gap:8px;font-weight:700}
.logo .dot{width:10px;height:10px;border-radius:50%;background:var(--pink);box-shadow:0 0 0 3px rgba(255,69,168,.25)}
.trace{border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:14px 0;background:#fff}
.trace-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:4px}
.trace-head .title{font-weight:700;font-size:15px}
.task{color:var(--muted);font-size:13.5px;margin:2px 0 8px}
.wf{width:100%;border-collapse:collapse;margin-top:6px}
.wf td{padding:4px 6px;border-bottom:1px solid #f0eef7;font-size:13px}
.wf .sname{white-space:nowrap;font-weight:600}
.wf .sname .op-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px}
.op-agent .op-dot{background:var(--purple)} .op-chat .op-dot{background:var(--blue)} .op-tool .op-dot{background:var(--teal)} .op-other .op-dot{background:#9ca3af}
.wf .badges{white-space:nowrap}
.wf .track{position:relative;height:12px;background:#f3f1fa;border-radius:6px;min-width:180px;width:100%}
.wf .bar{position:absolute;top:1px;height:10px;border-radius:5px;min-width:3px;background:var(--blue)}
.op-agent .bar{background:var(--purple)} .op-tool .bar{background:var(--teal)}
.bar.err{background:var(--deny)} .bar.hold{background:var(--hold)}
.wf .dur{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--muted)}
details.attrs{margin:0 0 4px 20px}
details.attrs summary{cursor:pointer;font-size:12px;color:var(--muted);padding:2px 0}
pre{background:#1e1b2e;color:#e9e6f7;border-radius:8px;padding:10px 12px;overflow:auto;font-size:12px;max-height:280px;white-space:pre-wrap;word-break:break-word}
.msg{border-left:3px solid var(--line);padding:4px 10px;margin:6px 0;font-size:13px;background:#faf9fe}
.msg.user{border-color:var(--blue)} .msg.assistant{border-color:var(--purple)} .msg.tool{border-color:var(--teal)}
.msg .role{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);font-weight:700;margin-right:6px}
.msg.deny{border-color:var(--deny);background:#fef2f2}
.finding{border:1px solid var(--line);border-left:4px solid #9ca3af;border-radius:8px;padding:8px 12px;margin:8px 0;font-size:13.5px}
.finding.high{border-left-color:var(--deny)} .finding.medium{border-left-color:var(--hold)} .finding.info{border-left-color:var(--blue)}
.finding strong{display:block}
.finding span.k{font-size:11px;text-transform:uppercase;color:var(--muted);font-weight:700;letter-spacing:.4px}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:8px 0}
.kv .box{border:1px solid var(--line);border-radius:10px;padding:8px 12px}
.kv .box .v{font-size:19px;font-weight:700} .kv .box .l{font-size:11px;text-transform:uppercase;color:var(--muted);letter-spacing:.4px}
.legend{font-size:12.5px;color:var(--muted)}
.delta.good{color:var(--allow);font-weight:700} .delta.bad{color:var(--deny);font-weight:700}
footer{color:var(--muted);font-size:12px;text-align:center;padding:10px 0 30px}
a{color:#5b21b6}
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _chip(text: str, cls: str = "") -> str:
    return f'<span class="chip {cls}">{_esc(text)}</span>'


def _fmt_int(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return _esc(value)


def _fmt_ms(value: float) -> str:
    if value >= 1000:
        return f"{value / 1000:.2f} s"
    if value >= 10:
        return f"{value:.1f} ms"
    return f"{value:.3f} ms"


def _op_class(op: str) -> str:
    if op == "gen_ai.invoke_agent":
        return "op-agent"
    if op == "gen_ai.chat":
        return "op-chat"
    if op == "gen_ai.execute_tool":
        return "op-tool"
    return "op-other"


def _span_badges(span: Span) -> str:
    badges: list[str] = []
    decision = span.attr("traceguard.decision")
    if decision:
        badges.append(_chip(str(decision).upper(), str(decision)))
    if span.status == "error":
        err = span.attr("error.type") or "error"
        badges.append(_chip(f"error: {err}", "error"))
    rule = span.attr("traceguard.rule")
    if rule and rule not in ("allowed", "unguarded"):
        badges.append(_chip(str(rule), "muted"))
    signals = span.attr("traceguard.injection.signals")
    if signals and signals != "none":
        badges.append(_chip("injection signals", "deny"))
    if span.attr("traceguard.untrusted") is True and not signals:
        badges.append(_chip("untrusted", "muted"))
    return "".join(badges)


def _messages_html(messages: Iterable[Any]) -> str:
    out: list[str] = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "")
        for part in message.get("parts") or []:
            if not isinstance(part, dict):
                continue
            kind = part.get("type")
            if kind == "text":
                out.append(
                    f'<div class="msg {_esc(role)}"><span class="role">{_esc(role)}</span>'
                    f"{_esc(part.get('content', ''))}</div>"
                )
            elif kind == "tool_call":
                args = json.dumps(part.get("arguments", {}), ensure_ascii=False, sort_keys=True)
                out.append(
                    f'<div class="msg assistant"><span class="role">tool call</span>'
                    f"{_esc(part.get('name', ''))} <code>{_esc(args)}</code></div>"
                )
            elif kind == "tool_call_response":
                out.append(
                    f'<div class="msg tool"><span class="role">tool result</span>'
                    f"{_esc(part.get('name', ''))}: <code>{_esc(str(part.get('content', ''))[:400])}</code></div>"
                )
    return "\n".join(out)


def _render_trace(trace: Trace, summary: dict[str, Any]) -> str:
    status = summary["status"]
    status_cls = "status"
    head = [
        f'<div class="trace-head"><span class="title">{_esc(summary["scenario"] or "trace")}</span>',
        _chip(status, status_cls),
    ]
    if summary["stop_reason"]:
        head.append(_chip(f"stop: {summary['stop_reason']}", "deny"))
    if summary["approval_outcome"]:
        head.append(_chip(f"approval: {summary['approval_outcome']}", "hold" if summary["approval_outcome"] == "declined" else "allow"))
    head.append(f'<span class="chip muted">trace {_esc(summary["trace_id"][:12])}…</span>')
    head.append(f'<span class="chip muted">{_esc(summary["conversation_id"])}</span></div>')

    chips = [
        _chip(f"{summary['model_calls']} model calls"),
        _chip(f"{summary['tool_calls']} tool calls"),
        _chip(f"{_fmt_int(summary['input_tokens'])} in / {_fmt_int(summary['output_tokens'])} out tokens"),
        _chip(f"cost {format_usd(summary['cost_usd'])}"),
        _chip(f"{_fmt_ms(summary['duration_ms'])}"),
        _chip(f"allow {summary['allow']} · hold {summary['hold']} · deny {summary['deny']}", "muted"),
    ]
    if summary["error_count"]:
        chips.append(_chip(f"{summary['error_count']} error span(s)", "error"))

    # Waterfall rows
    rows: list[str] = []
    starts = [s.start for s in trace.spans] or [0.0]
    ends = [s.end for s in trace.spans] or [0.0]
    t0, t1 = min(starts), max(ends)
    span_total = max(t1 - t0, 1e-9)
    for depth, span in trace.walk():
        left = max(0.0, min(100.0, (span.start - t0) / span_total * 100.0))
        width = max(1.2, min(100.0 - left, (span.end - span.start) / span_total * 100.0))
        cls = _op_class(span.op)
        bar_cls = "bar"
        if span.status == "error":
            bar_cls += " err"
        elif span.attr("traceguard.decision") == "hold":
            bar_cls += " hold"
        indent = depth * 18
        attrs_json = json.dumps(span.attributes, indent=2, ensure_ascii=False, sort_keys=True)
        rows.append(
            f'<tr class="wf-row {cls}">'
            f'<td class="sname" style="padding-left:{6 + indent}px"><span class="op-dot"></span>{_esc(span.name)}</td>'
            f'<td class="badges">{_span_badges(span)}</td>'
            f'<td style="width:38%"><div class="track"><div class="{bar_cls}" style="left:{left:.2f}%;width:{width:.2f}%"></div></div></td>'
            f'<td class="dur">{_fmt_ms(span.duration_ms)}</td></tr>'
            f'<tr class="wf-row {cls}"><td colspan="4" style="padding:0 0 2px {6 + indent}px">'
            f'<details class="attrs"><summary>attributes ({len(span.attributes)})</summary>'
            f"<pre>{_esc(attrs_json)}</pre></details></td></tr>"
        )

    # Messages: initial input messages on the root plus assistant/tool turns from the spans
    root = trace.root
    initial = root.json_attr("gen_ai.input.messages", []) if root is not None else []
    timeline: list[tuple[float, str]] = []
    for chat in trace.chats:
        for message in chat.json_attr("gen_ai.output.messages", []) or []:
            if isinstance(message, dict):
                timeline.append((chat.start, _messages_html([message])))
    for tool in trace.tools:
        payload = tool.json_attr("gen_ai.tool.call.result", None)
        if payload is None:
            continue
        content = json.dumps(payload, ensure_ascii=False)
        decision = tool.attr("traceguard.decision")
        dec_cls = " deny" if decision == "deny" else ""
        timeline.append(
            (
                tool.start,
                f'<div class="msg tool{dec_cls}"><span class="role">tool result</span>'
                f"{_esc(tool.attr('gen_ai.tool.name', ''))}: <code>{_esc(content[:400])}</code></div>",
            )
        )
    timeline.sort(key=lambda item: item[0])
    transcript = _messages_html(initial) + "\n" + "\n".join(fragment for _, fragment in timeline)

    errors_html = ""
    if summary["errors"]:
        items = "".join(
            f"<li><strong>{_esc(err['tool'])}</strong> — {_esc(err['error_type'] or 'error')}"
            f"{(' · ' + _esc(err['message'])) if err['message'] else ''}</li>"
            for err in summary["errors"]
        )
        errors_html = f"<h3>Error spans in this trace</h3><ul>{items}</ul>"

    return (
        f'<div class="trace">{"".join(head)}'
        f'<div class="task">Task: {_esc(summary["title"])}</div>'
        f'<div class="chips">{"".join(chips)}</div>'
        f'<table class="wf"><thead><tr><th>span</th><th>guard / status</th><th>timeline</th><th class="num">duration</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        f"{errors_html}"
        f"<details open><summary style='cursor:pointer;font-weight:700;margin-top:8px'>Messages in this trace</summary>{transcript}</details>"
        f"</div>"
    )


def _render_findings(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return '<p class="legend">No findings in this capture.</p>'
    counts = Counter(f["kind"] for f in findings)
    order = {"high": 0, "medium": 1, "info": 2}
    ordered = sorted(findings, key=lambda f: (order.get(f.get("severity", "info"), 9), f["kind"]))
    out = [
        '<div class="chips">'
        + "".join(_chip(f"{kind} × {count}", "muted") for kind, count in sorted(counts.items()))
        + "</div>"
    ]
    for finding in ordered:
        out.append(
            f'<div class="finding {_esc(finding.get("severity", "info"))}">'
            f'<span class="k">{_esc(finding["kind"])} · {_esc(finding.get("scenario", ""))}</span>'
            f"<strong>{_esc(finding['title'])}</strong>{_esc(finding.get('detail', ''))}</div>"
        )
    return "\n".join(out)


def _conversation_section(report: Report) -> str:
    parts: list[str] = []
    for conversation_id, summaries in report.conversations.items():
        rows = "".join(
            "<tr>"
            f"<td>{_esc(s['scenario'] or '')}</td>"
            f"<td>{_esc(s['status'])}</td>"
            f"<td class='num'>{s['model_calls']}</td>"
            f"<td class='num'>{s['tool_calls']}</td>"
            f"<td class='num'>{_fmt_int(s['total_tokens'])}</td>"
            f"<td class='num'>{format_usd(s['cost_usd'])}</td>"
            f"<td class='num'>{_fmt_ms(s['duration_ms'])}</td>"
            f"<td>{_esc(s['approval_outcome'] or s['stop_reason'] or '')}</td>"
            "</tr>"
            for s in summaries
        )
        parts.append(
            f'<div class="trace"><div class="trace-head"><span class="title">{_esc(conversation_id)}</span>'
            f'{_chip(f"{len(summaries)} trace(s) in this conversation", "muted")}</div>'
            f'<table><thead><tr><th>scenario</th><th>status</th><th class="num">model</th><th class="num">tools</th>'
            f'<th class="num">tokens</th><th class="num">cost</th><th class="num">latency</th><th>approval / stop</th></tr></thead>'
            f"<tbody>{rows}</tbody></table></div>"
        )
    return "\n".join(parts)


def _totals_boxes(totals: dict[str, Any]) -> str:
    boxes = [
        ("traces", totals["traces"]),
        ("conversations", totals["conversations"]),
        ("model calls", totals["model_calls"]),
        ("tool calls", totals["tool_calls"]),
        ("tokens", _fmt_int(totals["total_tokens"])),
        ("estimated cost", format_usd(totals["cost_usd"])),
        ("guard decisions", f"{totals['allow']}/{totals['hold']}/{totals['deny']}"),
        ("error spans", totals["errors"]),
    ]
    return '<div class="kv">' + "".join(
        f'<div class="box"><div class="v">{_esc(v)}</div><div class="l">{_esc(label)}</div></div>' for label, v in boxes
    ) + "</div>"


def report_body(report: Report, *, show_totals: bool = True, h: str = "h2") -> str:
    sections: list[str] = []
    if show_totals:
        sections.append(f'<section class="card"><{h}>Totals</{h}>{_totals_boxes(report.totals)}'
                        '<p class="legend">allow/hold/deny counts are guard decisions recorded on execute_tool spans.</p></section>')
    sections.append(
        f'<section class="card"><{h}>What the traces reveal</{h}>' + _render_findings(report.findings) + "</section>"
    )
    sections.append(f'<section class="card"><{h}>Conversations</{h}>' + _conversation_section(report) + "</section>")
    for trace in report.traces:
        summary = summarize_trace(trace)
        sections.append(_render_trace(trace, summary))
    return "\n".join(sections)


def render_report_html(
    records: Iterable[dict[str, Any]],
    *,
    title: str = "TraceGuard trace replay",
    subtitle: str = "",
    live: bool = False,
) -> str:
    record_list = list(records)
    report = analyze(record_list)
    mode = (
        "live capture: envelopes were sent to Sentry and also copied to the local capture file"
        if live
        else "offline capture: envelopes were produced by the Sentry SDK and kept locally (nothing was sent to Sentry)"
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{_esc(title)}</title>"
        f"<style>{_CSS}</style></head><body>"
        f"<header class='top'><div class='logo'><span class='dot'></span>TraceGuard</div>"
        f"<h1>{_esc(title)}</h1><p>{_esc(subtitle) if subtitle else 'Replay of captured Sentry Agent Tracing spans'} · "
        f"<span class='pill'>{'live' if live else 'offline'}</span></p></header>"
        f"<main>{report_body(report)}"
        f"<footer>{_esc(mode)} · {len(record_list)} envelope record(s) · sentry-sdk span items v2</footer>"
        "</main></body></html>"
    )


def _format_delta(before: Any, after: Any, *, lower_is_better: bool = True, pct: bool = True) -> str:
    try:
        b, a = float(before), float(after)
    except (TypeError, ValueError):
        return ""
    if b == 0:
        if a == 0:
            return "—"
        return f"{'+' if a > 0 else ''}{a:,.0f}"
    diff = a - b
    change = diff / abs(b) * 100.0
    good = (diff <= 0) if lower_is_better else (diff >= 0)
    cls = "good" if good else "bad"
    sign = "+" if diff > 0 else ""
    if pct:
        return f'<span class="delta {cls}">{sign}{change:.0f}%</span>'
    return f'<span class="delta {cls}">{sign}{diff:,.0f}</span>'


def render_benchmark_html(
    benchmark: dict[str, Any],
    after_report: Report,
    before_report: Report,
    *,
    title: str = "TraceGuard — before / after",
    live: bool = False,
) -> str:
    totals = benchmark["totals"]
    metric_rows = [
        ("model calls", "model_calls", True),
        ("tool calls (spans)", "tool_calls", True),
        ("tool calls executed", "tool_executed", True),
        ("input tokens", "input_tokens", True),
        ("output tokens", "output_tokens", True),
        ("total tokens", "total_tokens", True),
        ("estimated cost (USD)", "cost_usd", True),
        ("guard denies (blocked calls)", "deny", False),
        ("guard holds (approval gates)", "hold", False),
        ("error spans recorded", "errors", False),
        ("external emails sent", "external_emails_sent", True),
        ("refunds without approval", "refunds_without_approval", True),
        ("silent failures (green ok:false)", "silent_failures", True),
        ("duplicate tool executions", "duplicate_executions", True),
    ]
    rows_html: list[str] = []
    for label, key, lower_better in metric_rows:
        b, a = totals["before"].get(key, 0), totals["after"].get(key, 0)
        if key == "cost_usd":
            b_txt, a_txt = format_usd(b), format_usd(a)
            delta = _format_delta(b, a, lower_is_better=lower_better, pct=bool(b))
        else:
            b_txt, a_txt = _fmt_int(b), _fmt_int(a)
            delta = _format_delta(b, a, lower_is_better=lower_better)
        rows_html.append(
            f"<tr><td>{_esc(label)}</td><td class='num'>{b_txt}</td><td class='num'>{a_txt}</td><td class='num'>{delta}</td></tr>"
        )
    # per scenario
    scen_rows: list[str] = []
    for scenario_id in totals.get("scenarios", []):
        b = totals["before"].get("by_scenario", {}).get(scenario_id, {})
        a = totals["after"].get("by_scenario", {}).get(scenario_id, {})
        scen_rows.append(
            "<tr>"
            f"<td><strong>{_esc(scenario_id)}</strong></td>"
            f"<td>{_esc(b.get('status', ''))}</td>"
            f"<td class='num'>{_fmt_int(b.get('total_tokens', 0))}</td>"
            f"<td>{_esc(a.get('status', ''))}</td>"
            f"<td class='num'>{_fmt_int(a.get('total_tokens', 0))}</td>"
            f"<td class='num'>{a.get('deny', 0)} deny / {a.get('hold', 0)} hold</td>"
            f"<td>{_esc(a.get('note', ''))}</td>"
            "</tr>"
        )
    overhead = benchmark.get("guard_overhead_ms")
    overhead_txt = f"{overhead:.4f} ms" if isinstance(overhead, (int, float)) else "n/a"
    mode = (
        "live capture (envelopes sent to Sentry and copied locally)"
        if live
        else "offline capture (Sentry SDK envelopes kept locally; nothing sent to Sentry)"
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{_esc(title)}</title>"
        f"<style>{_CSS}</style></head><body>"
        f"<header class='top'><div class='logo'><span class='dot'></span>TraceGuard</div>"
        f"<h1>{_esc(title)}</h1><p>Same agent, same scripted model, same tools — unprotected baseline (before: no guard, "
        "no approval gate, no loop breaker, no token/cost budget) vs integrated safety control stack "
        "(after: guard + approval gate + loop breaker + token/cost budget) · "
        f"<span class='pill'>{'live' if live else 'offline'}</span></p></header>"
        "<main>"
        f"<section class='card'><h2>Before vs after</h2>"
        "<p class='legend'>The after run changes the whole control stack, not the guard rules alone: "
        "<b>budget_tight</b>'s token drop is the token budget stopping the run early (its 2,000-token budget applies "
        "only to the after run), and <b>loop_stuck_model</b>'s drop is the repeated-call rule ending the loop." 
        " Do not read the total token change as a guard-only effect.</p>"
        f"<table><thead><tr><th>metric</th><th class='num'>before (unprotected baseline)</th>"
        f"<th class='num'>after (guard + approval + loop breaker + budget)</th><th class='num'>change</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
        f"<p class='legend'>Guard overhead measured in-process: {overhead_txt} over {benchmark.get('guard_evaluations', 0)} evaluations"
        + (
            f" ({overhead / benchmark['guard_evaluations'] * 1000:.1f} µs each)"
            if isinstance(overhead, (int, float)) and benchmark.get("guard_evaluations")
            else ""
        )
        + ". Token counts come from gen_ai.usage.* span attributes (the replay model uses a deterministic word/punctuation tokenizer).</p></section>"
        f"<section class='card'><h2>Per scenario</h2>"
        f"<table><thead><tr><th>scenario</th><th>before status</th><th class='num'>before tokens</th><th>after status</th>"
        f"<th class='num'>after tokens</th><th class='num'>after guard</th><th>what changed</th></tr></thead>"
        f"<tbody>{''.join(scen_rows)}</tbody></table></section>"
        f"<section class='card'><h2>After — guarded run</h2>{report_body(after_report, show_totals=False, h='h3')}</section>"
        f"<section class='card'><h2>Before — unguarded run</h2>{report_body(before_report, show_totals=False, h='h3')}</section>"
        f"<footer>{_esc(mode)} · generated from captured Sentry span items v2</footer>"
        "</main></body></html>"
    )
