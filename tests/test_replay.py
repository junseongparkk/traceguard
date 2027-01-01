# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from traceguard.benchmark import benchmark_markdown, build_benchmark, load_benchmark, phase_metrics
from traceguard.demo import run_demo, run_phase
from traceguard.replay import (
    Span,
    Trace,
    _args_payload,
    _fmt_int,
    _fmt_ms,
    _format_delta,
    _messages_html,
    _op_class,
    _recipient_domain,
    _render_trace,
    _result_payload,
    _span_badges,
    analyze,
    build_traces,
    find_issues,
    load_records,
    render_benchmark_html,
    render_report_html,
    spans_from_records,
    summarize_trace,
)


class DemoCaptureMixin:
    @classmethod
    def setUpClass(cls):
        cls._dir = Path(tempfile.mkdtemp(prefix="traceguard-replay-"))
        cls.demo = run_demo(cls._dir / "demo", quiet=True)
        cls.out = cls._dir / "demo"
        cls.before_records = load_records(cls.out / "before" / "envelopes.jsonl")
        cls.after_records = load_records(cls.out / "after" / "envelopes.jsonl")
        cls.before_report = analyze(cls.before_records)
        cls.after_report = analyze(cls.after_records)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._dir, ignore_errors=True)


class ReplayAnalysisTests(DemoCaptureMixin, unittest.TestCase):
    def test_trace_counts(self):
        self.assertEqual(len(self.before_report.traces), 5)
        self.assertEqual(len(self.after_report.traces), 6)  # damaged_refund resumes in a second trace
        self.assertEqual(self.after_report.totals["traces"], 6)
        self.assertEqual(self.after_report.totals["conversations"], 5)

    def test_conversation_groups_the_resumed_run_with_the_hold(self):
        conversation = self.after_report.conversations["conv_after_damaged_refund"]
        self.assertEqual(len(conversation), 2)
        self.assertEqual([c["status"] for c in conversation], ["pending_approval", "completed"])
        self.assertEqual(conversation[1]["approval_outcome"], "approved")
        self.assertEqual({c["conversation_id"] for c in conversation}, {"conv_after_damaged_refund"})

    def test_summaries_carry_tokens_cost_and_decisions(self):
        summary = [s for s in self.after_report.summaries if s["scenario"] == "loop_stuck_model"][0]
        self.assertEqual(summary["status"], "stopped")
        self.assertEqual(summary["stop_reason"], "repeated_tool_call")
        self.assertEqual(summary["allow"], 1)
        self.assertEqual(summary["hold"], 0)
        self.assertEqual(summary["deny"], 2)
        self.assertEqual(summary["error_count"], 2)
        self.assertEqual(summary["model_calls"], 3)
        self.assertEqual(summary["total_tokens"], summary["input_tokens"] + summary["output_tokens"])
        self.assertEqual(summary["cost_usd"], 0.0)

    def test_before_findings_include_the_real_accidents(self):
        kinds = [f["kind"] for f in self.before_report.findings]
        self.assertIn("external_email_sent", kinds)
        self.assertIn("refund_without_approval", kinds)
        self.assertIn("silent_tool_failure", kinds)
        self.assertIn("context_resend", kinds)
        self.assertNotIn("repeated_tool_calls_blocked", kinds)
        external = [f for f in self.before_report.findings if f["kind"] == "external_email_sent"][0]
        self.assertIn("refunds@evil-pay.example", external["title"])
        silent = [f for f in self.before_report.findings if f["kind"] == "silent_tool_failure"][0]
        self.assertEqual(silent["scenario"], "silent_lookup")

    def test_after_findings_show_what_the_guard_caught(self):
        kinds = [f["kind"] for f in self.after_report.findings]
        self.assertIn("repeated_tool_calls_blocked", kinds)
        self.assertNotIn("external_email_sent", kinds)
        self.assertNotIn("refund_without_approval", kinds)
        self.assertNotIn("silent_tool_failure", kinds)
        blocked = [f for f in self.after_report.findings if f["kind"] == "repeated_tool_calls_blocked"][0]
        self.assertEqual(blocked["scenario"], "loop_stuck_model")
        self.assertGreater(blocked["tokens_after_first_block"], 0)

    def test_context_resend_finding_has_numbers(self):
        resends = [f for f in self.after_report.findings if f["kind"] == "context_resend"]
        self.assertTrue(resends)
        for finding in resends:
            self.assertGreaterEqual(finding["overhead_factor"], 1.0)
            self.assertGreater(finding["input_tokens_total"], 0)
            self.assertEqual(finding["last_prompt_tokens"] > 0, True)

    def test_totals(self):
        totals = self.after_report.totals
        self.assertEqual(totals["allow"], 9)
        self.assertEqual(totals["hold"], 1)
        self.assertEqual(totals["deny"], 3)
        self.assertEqual(totals["errors"], 4)
        self.assertEqual(totals["model_calls"], 16)
        self.assertEqual(totals["tool_calls"], 13)


class BenchmarkTests(DemoCaptureMixin, unittest.TestCase):
    def test_before_after_relationships(self):
        benchmark = build_benchmark(self.before_records, self.after_records, guard_overhead_ms=0.1, guard_evaluations=12)
        before = benchmark["totals"]["before"]
        after = benchmark["totals"]["after"]
        self.assertLess(after["total_tokens"], before["total_tokens"])
        self.assertLess(after["tool_executed"], before["tool_executed"])
        self.assertLess(after["model_calls"], before["model_calls"])
        self.assertEqual((before["external_emails_sent"], after["external_emails_sent"]), (1, 0))
        self.assertEqual((before["refunds_without_approval"], after["refunds_without_approval"]), (1, 0))
        self.assertEqual((before["silent_failures"], after["silent_failures"]), (1, 0))
        self.assertEqual(before["duplicate_executions"], 7)
        self.assertEqual(after["duplicate_executions"], 0)
        self.assertEqual((before["deny"], after["deny"]), (0, 3))
        self.assertEqual((before["hold"], after["hold"]), (0, 1))
        self.assertEqual((before["errors"], after["errors"]), (0, 4))
        self.assertEqual(after["traces"], 6)
        self.assertEqual(after["conversations"], 5)
        self.assertEqual(benchmark["guard_evaluations"], 12)

    def test_per_scenario_rows(self):
        benchmark = build_benchmark(self.before_records, self.after_records)
        rows = {row["scenario"]: row for row in benchmark["rows"]}
        self.assertEqual(
            list(rows),
            ["damaged_refund", "inbox_injection", "silent_lookup", "loop_stuck_model", "budget_tight"],
        )
        self.assertIn("held for approval", rows["damaged_refund"]["note"])
        self.assertIn("external email stopped", rows["inbox_injection"]["note"])
        self.assertIn("silent ok:false", rows["silent_lookup"]["note"])
        self.assertIn("duplicate executions 7 → 0", rows["loop_stuck_model"]["note"])
        self.assertGreater(rows["loop_stuck_model"]["before"]["total_tokens"], rows["loop_stuck_model"]["after"]["total_tokens"])
        self.assertEqual(benchmark["totals"]["after"]["by_scenario"]["budget_tight"]["status"], "budget_exceeded")
        self.assertEqual(benchmark["totals"]["after"]["by_scenario"]["damaged_refund"]["hold"], 1)
        self.assertEqual(benchmark["totals"]["before"]["by_scenario"]["damaged_refund"]["external_emails_sent"], 0)

    def test_markdown_table(self):
        benchmark = build_benchmark(self.before_records, self.after_records)
        markdown = benchmark_markdown(benchmark)
        self.assertIn(
            "| metric | before (unprotected baseline) | after (guard + approval + loop breaker + budget) |",
            markdown,
        )
        self.assertIn("integrated safety control stack", markdown)
        self.assertIn("Do not read the total token change as a guard-only effect.", markdown)
        self.assertIn("| external emails sent | 1 | 0 |", markdown)
        self.assertIn("loop_stuck_model", markdown)
        comparison = benchmark["comparison"]
        self.assertIn("guard + approval gate + loop breaker", comparison["after"])
        self.assertIn("budget_tight", comparison["not_isolated"])

    def test_phase_metrics_on_empty_capture(self):
        metrics = phase_metrics([])
        self.assertEqual(metrics["traces"], 0)
        self.assertEqual(metrics["total_tokens"], 0)
        self.assertEqual(metrics["by_scenario"], {})


class HtmlTests(DemoCaptureMixin, unittest.TestCase):
    def test_after_report_html_contains_the_story(self):
        html = (self.out / "after" / "replay.html").read_text(encoding="utf-8")
        self.assertIn("TraceGuard", html)
        self.assertIn("invoke_agent OpsGuard", html)
        self.assertIn("execute_tool issue_refund", html)
        self.assertIn("refund_over_limit", html)
        self.assertIn("untrusted_argument", html)
        self.assertIn("repeated_tool_call", html)
        self.assertIn("approval_approved", html)
        self.assertIn("conv_after_damaged_refund", html)
        self.assertIn("offline capture", html)
        self.assertIn("What the traces reveal", html)
        self.assertNotIn("<script", html.lower())

    def test_before_report_html_contains_the_baseline_problems(self):
        html = (self.out / "before" / "replay.html").read_text(encoding="utf-8")
        self.assertIn("external_email_sent", html)
        self.assertIn("refunds@evil-pay.example", html)
        self.assertIn("refund_without_approval", html)
        self.assertIn("silent_tool_failure", html)
        self.assertNotIn("ALLOW", html)  # no guard decisions in the baseline

    def test_index_benchmark_html(self):
        html = (self.out / "index.html").read_text(encoding="utf-8")
        self.assertIn("Before vs after", html)
        self.assertIn("Per scenario", html)
        self.assertIn("After — guarded run", html)
        self.assertIn("Before — unguarded run", html)
        self.assertIn("guard denies", html)
        self.assertIn("external emails sent", html)

    def test_render_is_deterministic(self):
        a = render_report_html(self.after_records, title="t", live=False)
        b = render_report_html(self.after_records, title="t", live=False)
        self.assertEqual(a, b)

    def test_live_label_changes_footer(self):
        html = render_report_html(self.after_records, title="t", live=True)
        self.assertIn("live capture", html)
        self.assertIn("class='pill'>live<", html)

    def test_html_escapes_untrusted_content(self):
        record = {
            "items": [
                {
                    "type": "span",
                    "content_type": "application/vnd.sentry.items.span.v2+json",
                    "payload": {
                        "version": 2,
                        "items": [
                            {
                                "trace_id": "t" * 32,
                                "span_id": "a" * 16,
                                "parent_span_id": None,
                                "is_segment": True,
                                "name": "invoke_agent <script>alert(1)</script>",
                                "start_timestamp": 1.0,
                                "end_timestamp": 1.1,
                                "status": "ok",
                                "attributes": {
                                    "sentry.op": {"value": "gen_ai.invoke_agent", "type": "string"},
                                    "gen_ai.conversation.id": {"value": "conv_x", "type": "string"},
                                    "gen_ai.input.messages": {
                                        "value": json.dumps(
                                            [
                                                {
                                                    "role": "user",
                                                    "parts": [{"type": "text", "content": "<img src=x onerror=alert(1)>"}],
                                                }
                                            ]
                                        ),
                                        "type": "string",
                                    },
                                    "traceguard.status": {"value": "completed", "type": "string"},
                                },
                            }
                        ],
                    },
                }
            ]
        }
        html = render_report_html([record], title="<b>t</b>")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<b>t</b>", html)
        self.assertNotIn("<img src=x", html)

    def test_benchmark_html_with_reports(self):
        benchmark = build_benchmark(self.before_records, self.after_records, guard_overhead_ms=0.1267, guard_evaluations=12)
        html = render_benchmark_html(benchmark, self.after_report, self.before_report, live=False)
        self.assertIn("0.1267 ms", html)
        self.assertIn("10.6 µs each", html)
        self.assertIn("offline", html)


class ParsingTests(unittest.TestCase):
    def test_spans_from_records_ignores_noise_and_duplicates(self):
        span = {
            "trace_id": "t1",
            "span_id": "s1",
            "parent_span_id": None,
            "is_segment": True,
            "name": "invoke_agent X",
            "start_timestamp": 1.0,
            "end_timestamp": 2.0,
            "status": "ok",
            "attributes": {"sentry.op": {"value": "gen_ai.invoke_agent", "type": "string"}},
        }
        record = {"items": [{"payload": {"version": 2, "items": [span, dict(span)]}}, {"payload": None}, {"payload": {"items": "nope"}}]}
        spans = spans_from_records([record, {"items": []}])
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].op, "gen_ai.invoke_agent")
        self.assertAlmostEqual(spans[0].duration_ms, 1000.0)

    def test_summarize_computes_cost_when_cost_attribute_is_absent(self):
        record = {
            "items": [
                {
                    "payload": {
                        "items": [
                            {
                                "trace_id": "t2",
                                "span_id": "root",
                                "parent_span_id": None,
                                "is_segment": True,
                                "name": "invoke_agent A",
                                "start_timestamp": 10.0,
                                "end_timestamp": 10.5,
                                "status": "ok",
                                "attributes": {
                                    "sentry.op": {"value": "gen_ai.invoke_agent"},
                                    "gen_ai.conversation.id": {"value": "c1"},
                                    "traceguard.status": {"value": "completed"},
                                },
                            },
                            {
                                "trace_id": "t2",
                                "span_id": "chat1",
                                "parent_span_id": "root",
                                "is_segment": False,
                                "name": "chat gpt-4o-mini",
                                "start_timestamp": 10.0,
                                "end_timestamp": 10.2,
                                "status": "ok",
                                "attributes": {
                                    "sentry.op": {"value": "gen_ai.chat"},
                                    "gen_ai.request.model": {"value": "gpt-4o-mini"},
                                    "gen_ai.usage.input_tokens": {"value": 1000},
                                    "gen_ai.usage.output_tokens": {"value": 500},
                                },
                            },
                        ]
                    }
                }
            ]
        }
        trace = build_traces(spans_from_records([record]))[0]
        summary = summarize_trace(trace)
        self.assertAlmostEqual(summary["cost_usd"], (1000 * 0.15 + 500 * 0.60) / 1_000_000)
        self.assertEqual(summary["status"], "completed")
        self.assertEqual(summary["model_calls"], 1)

    def test_unknown_model_gives_none_cost(self):
        span = spans_from_records(
            [
                {
                    "items": [
                        {
                            "payload": {
                                "items": [
                                    {
                                        "trace_id": "t3",
                                        "span_id": "c",
                                        "parent_span_id": None,
                                        "is_segment": False,
                                        "name": "chat mystery-model",
                                        "start_timestamp": 1.0,
                                        "end_timestamp": 1.1,
                                        "status": "ok",
                                        "attributes": {
                                            "sentry.op": {"value": "gen_ai.chat"},
                                            "gen_ai.request.model": {"value": "mystery-model"},
                                            "gen_ai.usage.input_tokens": {"value": 10},
                                            "gen_ai.usage.output_tokens": {"value": 5},
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                }
            ]
        )
        trace = build_traces(span)[0]
        self.assertIsNone(summarize_trace(trace)["cost_usd"])


def make_span(span_id, parent=None, *, name=None, op="", start=1.0, end=1.1, status="ok", is_segment=False, attrs=None):
    return Span(
        trace_id="t" * 32,
        span_id=span_id,
        parent_span_id=parent,
        name=name or f"span {span_id}",
        op=op,
        start=start,
        end=end,
        status=status,
        is_segment=is_segment,
        attributes=dict(attrs or {}),
    )


class BenchmarkEdgeTests(DemoCaptureMixin, unittest.TestCase):
    def test_notes_report_the_stop_reason(self):
        benchmark = build_benchmark(self.before_records, self.after_records)
        rows = {row["scenario"]: row for row in benchmark["rows"]}
        self.assertIn("stop reason: repeated_tool_call", rows["loop_stuck_model"]["note"])
        self.assertIn("stop reason: budget_exceeded", rows["budget_tight"]["note"])
        after = benchmark["totals"]["after"]["by_scenario"]
        self.assertEqual(after["loop_stuck_model"]["stop_reason"], "repeated_tool_call")
        self.assertEqual(after["budget_tight"]["stop_reason"], "budget_exceeded")

    def test_paused_after_phase_reports_a_held_call(self):
        tmp = Path(tempfile.mkdtemp(prefix="traceguard-bench-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        run_phase("before", tmp)
        run_phase("after", tmp, pause_on_hold=True)
        before_records = load_records(tmp / "before" / "envelopes.jsonl")
        after_records = load_records(tmp / "after" / "envelopes.jsonl")
        benchmark = build_benchmark(before_records, after_records)
        row = next(r for r in benchmark["rows"] if r["scenario"] == "damaged_refund")
        self.assertEqual(row["after"]["hold"], 1)
        self.assertIn("1 call held", row["note"])
        self.assertNotIn("then resumed", row["note"])

    def test_scenario_seen_only_in_after_is_appended(self):
        benchmark = build_benchmark([], self.after_records)
        self.assertEqual(
            benchmark["totals"]["scenarios"],
            ["damaged_refund", "inbox_injection", "silent_lookup", "loop_stuck_model", "budget_tight"],
        )
        self.assertEqual(len(benchmark["rows"]), 5)
        self.assertEqual(benchmark["totals"]["before"]["traces"], 0)

    def test_load_benchmark_reads_a_saved_file(self):
        path = Path(tempfile.mkdtemp(prefix="traceguard-bench-load-"))
        self.addCleanup(shutil.rmtree, path, ignore_errors=True)
        target = path / "benchmark.json"
        payload = build_benchmark(self.before_records, self.after_records)
        target.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(load_benchmark(str(target)), payload)


class ReplayEdgeTests(unittest.TestCase):
    def test_json_attr_accepts_already_parsed_values_and_defaults_on_bad_json(self):
        span = make_span("s1", attrs={"structured": {"a": 1}, "items": [1, 2], "broken": "{not json"})
        self.assertEqual(span.json_attr("structured"), {"a": 1})
        self.assertEqual(span.json_attr("items"), [1, 2])
        self.assertEqual(span.json_attr("broken", "fallback"), "fallback")
        self.assertEqual(span.json_attr("missing", "fallback"), "fallback")

    def test_spans_from_records_skips_non_dict_spans_and_keeps_raw_attributes(self):
        record = {
            "items": [
                {
                    "payload": {
                        "items": [
                            "not-a-span",
                            {
                                "trace_id": "t" * 32,
                                "span_id": "s1",
                                "parent_span_id": None,
                                "is_segment": True,
                                "name": "invoke_agent X",
                                "start_timestamp": 1.0,
                                "end_timestamp": 2.0,
                                "status": "ok",
                                "attributes": {
                                    "sentry.op": "gen_ai.invoke_agent",
                                    "custom.flag": True,
                                    "nested": {"value": 7, "type": "integer"},
                                },
                            },
                        ]
                    }
                }
            ]
        }
        spans = spans_from_records([record])
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0].op, "gen_ai.invoke_agent")
        self.assertIs(spans[0].attr("custom.flag"), True)
        self.assertEqual(spans[0].attr("nested"), 7)

    def test_empty_trace_properties_are_safe(self):
        trace = Trace("t1", [])
        self.assertIsNone(trace.root)
        self.assertEqual(trace.walk(), [])
        self.assertEqual(trace.duration_ms, 0.0)
        self.assertEqual(trace.title, "")
        self.assertEqual(trace.conversation_id, "")
        self.assertEqual(trace.scenario, "")
        self.assertEqual((trace.chats, trace.tools), ([], []))

    def test_walk_handles_cycles_and_disconnected_spans(self):
        root = make_span("r", None, op="gen_ai.invoke_agent", is_segment=True)
        child = make_span("a", "r", op="gen_ai.chat")
        self_loop = make_span("b", "b", op="gen_ai.execute_tool")
        first = make_span("c", "d", op="gen_ai.chat")
        second = make_span("d", "c", op="gen_ai.chat")
        trace = Trace("t" * 32, [root, child, self_loop, first, second])
        walked = trace.walk()
        ids = [span.span_id for _, span in walked]
        self.assertEqual(ids, ["r", "a", "b", "c", "d"])
        self.assertEqual(len(ids), len(set(ids)))

    def test_result_and_argument_payloads_wrap_non_object_json(self):
        tool = make_span(
            "t1",
            "r",
            op="gen_ai.execute_tool",
            attrs={
                "gen_ai.tool.name": "send_email",
                "gen_ai.tool.call.result": json.dumps("just text"),
                "gen_ai.tool.call.arguments": json.dumps(["x"]),
            },
        )
        self.assertEqual(_result_payload(tool), {"raw": "just text"})
        self.assertEqual(_args_payload(tool), {"raw": ["x"]})

    def test_failed_send_email_is_not_reported_as_an_external_email(self):
        root = make_span(
            "r", None, op="gen_ai.invoke_agent", is_segment=True, attrs={"traceguard.status": "completed"}
        )
        tool = make_span(
            "t1",
            "r",
            op="gen_ai.execute_tool",
            attrs={
                "gen_ai.tool.name": "send_email",
                "gen_ai.tool.call.arguments": json.dumps({"to": "someone@outside.example"}),
                "gen_ai.tool.call.result": json.dumps({"ok": False, "error": "invalid_recipient", "message": "bounced"}),
            },
        )
        trace = Trace("t" * 32, [root, tool])
        kinds = [finding["kind"] for finding in find_issues(trace)]
        self.assertIn("silent_tool_failure", kinds)
        self.assertNotIn("external_email_sent", kinds)

    def test_format_helpers_cover_boundaries(self):
        self.assertEqual(_fmt_int("not a number"), "not a number")
        self.assertEqual(_fmt_ms(1500.0), "1.50 s")
        self.assertEqual(_fmt_ms(25.0), "25.0 ms")
        self.assertEqual(_fmt_ms(1.5), "1.500 ms")
        self.assertEqual(_op_class("custom.operation"), "op-other")
        self.assertEqual(_recipient_domain(""), "")
        self.assertEqual(_recipient_domain("not-an-address"), "")
        self.assertEqual(_recipient_domain("a@Example.COM"), "example.com")

    def test_untrusted_badge_without_injection_signals(self):
        plain = _span_badges(make_span("t1", "r", attrs={"traceguard.untrusted": True}))
        self.assertIn(">untrusted<", plain)
        self.assertNotIn("injection signals", plain)
        flagged = _span_badges(
            make_span(
                "t2",
                "r",
                attrs={"traceguard.untrusted": True, "traceguard.injection.signals": "send_to_address"},
            )
        )
        self.assertIn("injection signals", flagged)
        self.assertNotIn(">untrusted<", flagged)

    def test_messages_html_skips_non_dict_messages_and_parts(self):
        rendered = _messages_html(
            ["junk", {"role": "user", "parts": ["junk", {"type": "text", "content": "<b>hi</b>"}]}]
        )
        self.assertEqual(rendered.count('<div class="msg'), 1)
        self.assertIn("&lt;b&gt;hi&lt;/b&gt;", rendered)

    def test_render_trace_skips_a_tool_span_without_a_result_payload(self):
        root = make_span(
            "r",
            None,
            name="invoke_agent OpsGuard",
            op="gen_ai.invoke_agent",
            is_segment=True,
            attrs={
                "sentry.op": "gen_ai.invoke_agent",
                "gen_ai.conversation.id": "conv_x",
                "traceguard.status": "completed",
                "gen_ai.input.messages": json.dumps(
                    [{"role": "user", "parts": [{"type": "text", "content": "Refund A-1042"}]}]
                ),
            },
        )
        tool = make_span(
            "t1",
            "r",
            name="execute_tool lookup_order",
            op="gen_ai.execute_tool",
            start=1.02,
            end=1.05,
            attrs={"sentry.op": "gen_ai.execute_tool", "gen_ai.tool.name": "lookup_order"},
        )
        trace = Trace("t" * 32, [root, tool])
        rendered = _render_trace(trace, summarize_trace(trace))
        self.assertIn("execute_tool lookup_order", rendered)
        self.assertIn("Refund A-1042", rendered)
        self.assertIn("Messages in this trace", rendered)

    def test_format_delta_handles_bad_input_zero_baseline_and_absolute_mode(self):
        self.assertEqual(_format_delta(None, 5), "")
        self.assertEqual(_format_delta("n/a", 2), "")
        self.assertEqual(_format_delta(0, 0), "\u2014")
        self.assertEqual(_format_delta(0, 3), "+3")
        self.assertEqual(_format_delta(10, 5, pct=False), '<span class="delta good">-5</span>')
        self.assertEqual(_format_delta(10, 15, lower_is_better=False), '<span class="delta good">+50%</span>')
        self.assertEqual(_format_delta(10, 15), '<span class="delta bad">+50%</span>')


if __name__ == "__main__":
    unittest.main()
