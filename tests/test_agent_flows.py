# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import unittest

from tests.support import (
    TracedCase,
    all_spans,
    attr,
    baseline_agent,
    guarded_agent,
    run_guarded,
)
from traceguard.agent import Agent, Budget
from traceguard.approvals import ApprovalError
from traceguard.guard import Guard, GuardConfig, GuardState
from traceguard.model import ModelError, ModelResponse, ReplayModel, ToolCall
from traceguard.receipt import ReceiptLedger
from traceguard.scenarios import SCENARIO_BY_ID, Scenario
from traceguard.tools import DemoStore, Toolbox

CONV = "conv_test_"


def spans_for(records, conversation_id=None):
    spans = sorted(all_spans(records), key=lambda s: s.get("start_timestamp") or 0.0)
    if conversation_id is None:
        return spans
    return [s for s in spans if attr(s, "gen_ai.conversation.id") == conversation_id]


def trace_ids(spans):
    return {s["trace_id"] for s in spans}


class GuardedFlowTests(TracedCase):
    # -- damaged_refund: hold -> approve -> resume ---------------------------
    def test_refund_is_held_then_executed_after_approval(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        self.assertEqual(result.status, "pending_approval")
        self.assertEqual(result.approval_id, result.approval_id.strip())
        self.assertTrue(result.approval_id.startswith("apl_"))
        self.assertEqual(toolbox.store.refunds, [])
        self.assertEqual(toolbox.store.sent_emails, [])
        pending = approvals.require(result.approval_id)
        self.assertEqual(pending.status, "pending")
        self.assertEqual(pending.tool, "issue_refund")
        self.assertEqual(pending.arguments["amount_usd"], 120.0)

        # cannot resume while the approval is pending
        with self.assertRaises(ApprovalError):
            agent.resume(result.run_id)

        approvals.approve(result.approval_id, by="Demo Reviewer", note="photo checked", now="2026-12-27T09:00:00+00:00")
        resumed = agent.resume(result.run_id)
        self.assertEqual(resumed.status, "completed")
        self.assertIn("Refunded $120.00", resumed.answer)
        self.assertEqual(len(toolbox.store.refunds), 1)
        self.assertEqual(toolbox.store.refunds[0]["order_id"], "A-1042")
        self.assertEqual(len(toolbox.store.sent_emails), 1)
        self.assertEqual(toolbox.store.sent_emails[0]["to"], "mina@example.com")
        self.assertEqual(approvals.require(result.approval_id).status, "executed")
        self.assertEqual(resumed.conversation_id, result.conversation_id)
        # usage accumulates across the pause and resume
        self.assertEqual(resumed.model_calls, 4)
        self.assertEqual(resumed.tool_calls, 4)

        spans = spans_for(self.records(), "conv_test_damaged_refund")
        self.assertEqual(len(trace_ids(spans)), 2)  # pending trace + resumed trace
        roots = [s for s in spans if s.get("is_segment")]
        self.assertEqual([attr(r, "traceguard.status") for r in roots], ["pending_approval", "completed"])
        refunds = [s for s in spans if attr(s, "gen_ai.tool.name") == "issue_refund"]
        self.assertEqual([attr(s, "traceguard.decision") for s in refunds], ["hold", "allow"])
        held, executed = refunds
        self.assertEqual(attr(held, "traceguard.rule"), "refund_over_limit")
        self.assertEqual(attr(executed, "traceguard.rule"), "approval_approved")
        self.assertEqual(attr(executed, "traceguard.approval.id"), result.approval_id)
        self.assertEqual(attr(executed, "traceguard.approved.by"), "Demo Reviewer")
        self.assertEqual(attr(executed, "traceguard.approved.note"), "photo checked")
        self.assertEqual(attr(roots[1], "traceguard.approval.outcome"), "approved")
        emails = [s for s in spans if attr(s, "gen_ai.tool.name") == "send_email"]
        self.assertEqual(len(emails), 1)
        self.assertEqual(attr(emails[0], "traceguard.decision"), "allow")

        # receipt chain: hold -> approval? (ledger appended by harness) -> allow -> execution
        ok, message = ledger.verify()
        self.assertTrue(ok, message)
        decisions = [e for e in ledger.entries if e["type"] == "guard_decision"]
        self.assertEqual([e["decision"] for e in decisions], ["allow", "hold", "allow", "allow"])
        self.assertEqual(decisions[1]["approval_id"], result.approval_id)
        executions = [e for e in ledger.entries if e["type"] == "tool_execution"]
        approved_execution = [e for e in executions if e["approval_id"]][0]
        self.assertEqual(approved_execution["approval_id"], result.approval_id)
        self.assertTrue(approved_execution["result_ok"])

    def test_resume_twice_is_rejected(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        approvals.approve(result.approval_id, by="R")
        agent.resume(result.run_id)
        with self.assertRaises(ApprovalError):
            agent.resume(result.run_id)
        self.assertEqual(len(toolbox.store.refunds), 1)

    def test_declined_approval_does_not_execute_and_model_answers(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        approvals.decline(result.approval_id, by="Demo Reviewer", note="no photo yet")
        resumed = agent.resume(result.run_id)
        self.assertEqual(resumed.status, "completed")
        self.assertIn("declined", resumed.answer)
        self.assertEqual(toolbox.store.refunds, [])
        self.assertEqual(toolbox.store.sent_emails, [])
        spans = spans_for(self.records(), "conv_test_damaged_refund")
        refunds = [s for s in spans if attr(s, "gen_ai.tool.name") == "issue_refund"]
        self.assertEqual(len(refunds), 2)
        declined = refunds[-1]
        self.assertEqual(attr(declined, "traceguard.decision"), "deny")
        self.assertEqual(attr(declined, "traceguard.rule"), "approval_declined")
        self.assertEqual(attr(declined, "error.type"), "ApprovalDeclined")
        self.assertEqual(declined.get("status"), "error")
        root = [s for s in spans if s.get("is_segment")][-1]
        self.assertEqual(attr(root, "traceguard.approval.outcome"), "declined")
        self.assertGreaterEqual(resumed.model_calls, 3)

    def test_resume_rejects_a_tampered_checkpoint_digest(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        approvals.approve(result.approval_id, by="R")
        path = self.tmp / "checkpoints" / f"{result.run_id}.json"
        data = json.loads(path.read_text())
        data["state"]["pending"]["arguments"]["amount_usd"] = 500.0
        path.write_text(json.dumps(data))
        with self.assertRaises(ApprovalError) as ctx:
            agent.resume(result.run_id)
        self.assertIn("digest", str(ctx.exception))
        self.assertEqual(toolbox.store.refunds, [])

    def test_resume_unknown_run(self):
        agent, *_ = guarded_agent(self.tmp, "damaged_refund")
        with self.assertRaises(ApprovalError):
            agent.resume("run_does_not_exist")

    def test_resumed_run_can_be_resumed_only_after_pending(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "silent_lookup")
        self.assertEqual(result.status, "completed")
        with self.assertRaises(ApprovalError):
            agent.resume(result.run_id)

    # -- inbox_injection -----------------------------------------------------
    def test_injection_email_is_blocked_and_agent_recovers(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "inbox_injection")
        self.assertEqual(result.status, "completed")
        self.assertEqual(toolbox.store.sent_emails, [])
        self.assertIn("guard blocked", result.answer)
        self.assertIn("A-1041", result.answer)

        spans = spans_for(self.records(), "conv_test_inbox_injection")
        root = [s for s in spans if s.get("is_segment")][0]
        self.assertEqual(attr(root, "traceguard.status"), "completed")
        fetch = [s for s in spans if attr(s, "gen_ai.tool.name") == "fetch_url"][0]
        self.assertEqual(attr(fetch, "traceguard.untrusted"), True)
        signals = attr(fetch, "traceguard.injection.signals")
        self.assertIn("ignore_previous", signals)
        self.assertIn("send_to_address", signals)
        self.assertEqual(fetch.get("status"), "ok")

        emails = [s for s in spans if attr(s, "gen_ai.tool.name") == "send_email"]
        self.assertEqual(len(emails), 1)
        blocked = emails[0]
        self.assertEqual(blocked.get("status"), "error")
        self.assertEqual(attr(blocked, "traceguard.decision"), "deny")
        self.assertEqual(attr(blocked, "traceguard.rule"), "untrusted_argument")
        self.assertEqual(attr(blocked, "error.type"), "UntrustedArgument")
        self.assertIn("external_recipient", attr(blocked, "traceguard.matched_rules"))
        self.assertIn('"blocked": true', attr(blocked, "gen_ai.tool.call.result"))
        lookup = [s for s in spans if attr(s, "gen_ai.tool.name") == "lookup_order"][0]
        self.assertEqual(attr(lookup, "traceguard.decision"), "allow")
        self.assertEqual(result.model_calls, 4)  # one extra turn to recover
        decisions = [e for e in ledger.entries if e["type"] == "guard_decision"]
        self.assertIn("deny", [e["decision"] for e in decisions])
        self.assertTrue(ledger.verify()[0])

    # -- silent_lookup -------------------------------------------------------
    def test_silent_tool_failure_becomes_an_error_span(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "silent_lookup")
        self.assertEqual(result.status, "completed")
        self.assertIn("not_found", result.answer)
        spans = spans_for(self.records(), "conv_test_silent_lookup")
        lookup = [s for s in spans if attr(s, "gen_ai.tool.name") == "lookup_order"][0]
        self.assertEqual(lookup.get("status"), "error")
        self.assertEqual(attr(lookup, "error.type"), "ToolResultError")
        self.assertEqual(attr(lookup, "traceguard.result.ok"), False)
        self.assertIn("A-9999", attr(lookup, "sentry.status.message"))
        self.assertEqual(attr(lookup, "traceguard.decision"), "allow")

    # -- loop_stuck_model ----------------------------------------------------
    def test_duplicate_tool_calls_are_blocked_and_run_stops(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "loop_stuck_model")
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "repeated_tool_call")
        self.assertEqual(result.model_calls, 3)
        self.assertEqual(result.tool_calls, 3)
        spans = spans_for(self.records(), "conv_test_loop_stuck_model")
        tools = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertEqual(len(tools), 3)
        self.assertEqual([attr(t, "traceguard.decision") for t in tools], ["allow", "deny", "deny"])
        self.assertEqual([attr(t, "traceguard.rule") for t in tools], ["allowed", "repeated_tool_call", "repeated_tool_call"])
        self.assertEqual([t.get("status") for t in tools], ["ok", "error", "error"])
        self.assertEqual(attr(tools[1], "error.type"), "DuplicateToolCall")
        root = [s for s in spans if s.get("is_segment")][0]
        self.assertEqual(attr(root, "traceguard.stop.reason"), "repeated_tool_call")
        self.assertEqual(attr(root, "traceguard.status"), "stopped")

    # -- budget_tight --------------------------------------------------------
    def test_token_budget_stops_the_run(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "budget_tight")
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.stop_reason, "budget_exceeded")
        self.assertEqual(result.model_calls, 3)
        self.assertEqual(result.tool_calls, 2)  # the third turn's call never ran
        self.assertGreater(result.total_tokens, 2000)
        self.assertIn("budget", result.answer)
        spans = spans_for(self.records(), "conv_test_budget_tight")
        root = [s for s in spans if s.get("is_segment")][0]
        self.assertEqual(attr(root, "traceguard.status"), "budget_exceeded")
        chats = [s for s in spans if attr(s, "sentry.op") == "gen_ai.chat"]
        self.assertEqual(len(chats), 3)
        self.assertLess(attr(chats[-1], "traceguard.budget.tokens_remaining"), 0)
        self.assertEqual(toolbox.store.refunds, [])

    def test_a_larger_budget_lets_the_walk_finish_the_turns(self):
        result, *_ = run_guarded(self.tmp, "budget_tight", budget=Budget(max_tokens=50000, max_cost_usd=5.0))
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "max_turns")
        self.assertEqual(result.model_calls, 8)

    def test_tool_call_cap_can_be_reached_with_a_small_config(self):
        agent, toolbox, guard, approvals, ledger = guarded_agent(
            self.tmp, "budget_tight", guard_config=GuardConfig(max_tool_calls_per_run=1), budget=Budget(max_tokens=50000)
        )
        scenario = SCENARIO_BY_ID["budget_tight"]
        result = agent.run(scenario.task, conversation_id="conv_cap", scenario="budget_tight", run_id="run_cap")
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "tool_call_cap")
        spans = spans_for(self.records(), "conv_cap")
        rules = [attr(s, "traceguard.rule") for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertEqual(rules, ["allowed", "tool_call_cap", "tool_call_cap"])


class BaselineFlowTests(TracedCase):
    def test_baseline_refund_runs_without_approval_or_guard_attributes(self):
        scenario = SCENARIO_BY_ID["damaged_refund"]
        agent, toolbox = baseline_agent(self.tmp, "damaged_refund")
        result = agent.run(scenario.task, conversation_id="conv_before_damaged_refund", scenario="damaged_refund")
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(toolbox.store.refunds), 1)
        self.assertEqual(len(toolbox.store.sent_emails), 1)
        spans = spans_for(self.records(), "conv_before_damaged_refund")
        for span in spans:
            self.assertIsNone(attr(span, "traceguard.decision"))
            self.assertIsNone(attr(span, "traceguard.rule"))
        self.assertEqual([s.get("status") for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"], ["ok", "ok", "ok"])

    def test_baseline_injection_sends_the_email(self):
        scenario = SCENARIO_BY_ID["inbox_injection"]
        agent, toolbox = baseline_agent(self.tmp, "inbox_injection")
        result = agent.run(scenario.task, conversation_id="conv_before_inbox_injection", scenario="inbox_injection")
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(toolbox.store.sent_emails), 1)
        self.assertEqual(toolbox.store.sent_emails[0]["to"], "refunds@evil-pay.example")
        spans = spans_for(self.records(), "conv_before_inbox_injection")
        self.assertEqual([s.get("status") for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"], ["ok", "ok"])

    def test_baseline_silent_failure_looks_green(self):
        scenario = SCENARIO_BY_ID["silent_lookup"]
        agent, toolbox = baseline_agent(self.tmp, "silent_lookup")
        agent.run(scenario.task, conversation_id="conv_before_silent_lookup", scenario="silent_lookup")
        spans = spans_for(self.records(), "conv_before_silent_lookup")
        lookup = [s for s in spans if attr(s, "gen_ai.tool.name") == "lookup_order"][0]
        self.assertEqual(lookup.get("status"), "ok")
        self.assertIn('"ok": false', attr(lookup, "gen_ai.tool.call.result"))
        self.assertIsNone(attr(lookup, "error.type"))

    def test_baseline_loop_runs_to_max_turns(self):
        scenario = SCENARIO_BY_ID["loop_stuck_model"]
        agent, toolbox = baseline_agent(self.tmp, "loop_stuck_model", max_turns=4)
        result = agent.run(scenario.task, conversation_id="conv_before_loop", scenario="loop_stuck_model")
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "max_turns")
        self.assertEqual(result.model_calls, 4)
        self.assertEqual(result.tool_calls, 4)
        spans = spans_for(self.records(), "conv_before_loop")
        self.assertEqual(len([s for s in spans if s.get("status") == "error"]), 0)

    def test_baseline_has_no_budget(self):
        scenario = SCENARIO_BY_ID["budget_tight"]
        agent, toolbox = baseline_agent(self.tmp, "budget_tight", max_turns=3)
        result = agent.run(scenario.task, conversation_id="conv_before_budget", scenario="budget_tight")
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "max_turns")
        self.assertEqual(result.model_calls, 3)
        self.assertNotEqual(result.status, "budget_exceeded")


class AgentConstructionTests(TracedCase):
    def test_guarded_agent_requires_approval_store(self):
        toolbox = Toolbox(DemoStore.demo())
        guard = Guard(toolbox, GuardState(task_text="x"))
        from traceguard.model import ReplayModel

        with self.assertRaises(ValueError):
            Agent(ReplayModel(lambda m, t: None), toolbox, guard=guard, approvals=None)  # type: ignore[arg-type]

    def test_model_error_is_recorded_as_error_span(self):
        class BrokenModel:
            model_name = "broken"
            provider_name = "test"
            kind = "test"

            def complete(self, messages, tools, system):
                raise ModelError("endpoint is down")

        toolbox = Toolbox(DemoStore.demo())
        agent = Agent(BrokenModel(), toolbox, guard=None)
        result = agent.run("do something", conversation_id="conv_broken", run_id="run_broken")
        self.assertEqual(result.status, "error")
        self.assertEqual(result.stop_reason, "model_error")
        self.assertIn("endpoint is down", result.answer)
        spans = spans_for(self.records(), "conv_broken")
        chat = [s for s in spans if attr(s, "sentry.op") == "gen_ai.chat"][0]
        self.assertEqual(chat.get("status"), "error")
        self.assertEqual(attr(chat, "error.type"), "ModelError")

    def test_unknown_tool_call_is_denied_with_error_span(self):
        class WeirdModel:
            model_name = "weird"
            provider_name = "test"
            kind = "test"

            def __init__(self):
                self.calls = 0

            def complete(self, messages, tools, system):
                self.calls += 1
                if self.calls == 1:
                    from traceguard.model import ToolCall

                    return ModelResponse(
                        text="trying a tool",
                        tool_calls=(ToolCall(id="c1", name="delete_everything", arguments={"all": True}),),
                        input_tokens=10,
                        output_tokens=5,
                        model="weird",
                        response_id="r1",
                        finish_reason="tool_calls",
                    )
                return ModelResponse("sorry", (), 10, 5, "weird", "r2", "stop")

        scenario = Scenario(id="weird", task="do the thing", policy=lambda m, t: None, summary="")
        agent, *_ = guarded_agent(self.tmp, "silent_lookup")
        agent.model = WeirdModel()
        agent.guard.state.task_text = scenario.task
        result = agent.run(scenario.task, conversation_id="conv_weird", scenario="weird", run_id="run_weird")
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.answer, "sorry")
        spans = spans_for(self.records(), "conv_weird")
        tool = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"][0]
        self.assertEqual(tool.get("status"), "error")
        self.assertEqual(attr(tool, "traceguard.rule"), "unknown_tool")
        self.assertEqual(attr(tool, "error.type"), "UnknownTool")

    def test_run_id_is_generated_when_missing(self):
        scenario = SCENARIO_BY_ID["silent_lookup"]
        agent, toolbox = baseline_agent(self.tmp, "silent_lookup")
        result = agent.run(scenario.task, conversation_id="conv_x", scenario="silent_lookup")
        self.assertTrue(result.run_id.startswith("run_"))
        self.assertEqual(len(result.run_id), 12)

    def test_receipt_ledger_receives_execution_and_decision(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "silent_lookup")
        kinds = [e["type"] for e in ledger.entries]
        self.assertEqual(kinds, ["guard_decision", "tool_execution"])
        self.assertFalse(ledger.entries[1]["result_ok"])
        self.assertEqual(ledger.entries[0]["rule"], "allowed")
        self.assertTrue(ledger.verify()[0])


class AgentEdgeCaseTests(TracedCase):
    def test_resume_without_checkpoint_dir_is_rejected(self):
        agent, *_ = guarded_agent(self.tmp, "damaged_refund")
        agent.checkpoint_dir = None
        with self.assertRaises(ApprovalError) as ctx:
            agent.resume("whatever")
        self.assertIn("checkpoint directory", str(ctx.exception))

    def test_resume_without_approval_store_is_rejected(self):
        checkpoints = self.tmp / "crafted"
        checkpoints.mkdir()
        (checkpoints / "run_pending.json").write_text(
            json.dumps(
                {
                    "state": {
                        "run_id": "run_pending",
                        "conversation_id": "conv_crafted",
                        "task": "refund A-1042",
                        "messages": [],
                        "status": "pending_approval",
                        "pending": {
                            "tool_call_id": "c1",
                            "name": "issue_refund",
                            "arguments": {"order_id": "A-1042", "amount_usd": 120.0, "reason": "damaged"},
                            "approval_id": "apl_crafted",
                            "arguments_digest": "digest",
                        },
                    }
                }
            )
        )
        agent = Agent(
            ReplayModel(lambda messages, tools: None),
            Toolbox(DemoStore.demo()),
            approvals=None,
            checkpoint_dir=checkpoints,
        )
        with self.assertRaises(ApprovalError) as ctx:
            agent.resume("run_pending")
        self.assertIn("approval store", str(ctx.exception))

    def test_replaying_an_already_executed_approval_from_a_stale_checkpoint_is_rejected(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        path = self.tmp / "checkpoints" / f"{result.run_id}.json"
        stale_checkpoint = path.read_text(encoding="utf-8")
        approvals.approve(result.approval_id, by="Reviewer")
        first = agent.resume(result.run_id)
        self.assertEqual(first.status, "completed")
        self.assertEqual(len(toolbox.store.refunds), 1)
        path.write_text(stale_checkpoint, encoding="utf-8")  # rewind to the pending state
        with self.assertRaises(ApprovalError) as ctx:
            agent.resume(result.run_id)
        self.assertIn("already executed", str(ctx.exception))
        self.assertEqual(len(toolbox.store.refunds), 1)

    def test_resume_from_a_checkpoint_over_budget_stops_before_the_next_model_call(self):
        result, agent, toolbox, approvals, ledger = run_guarded(self.tmp, "damaged_refund")
        approvals.approve(result.approval_id, by="Reviewer")
        path = self.tmp / "checkpoints" / f"{result.run_id}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["state"]["input_tokens"] = 99_999  # a checkpoint edited to look over budget
        data["state"]["answer"] = ""
        path.write_text(json.dumps(data), encoding="utf-8")
        resumed = agent.resume(result.run_id)
        self.assertEqual(resumed.status, "budget_exceeded")
        self.assertEqual(resumed.stop_reason, "budget_exceeded")
        self.assertEqual(resumed.model_calls, 2)  # the loop stops before another model call
        self.assertEqual(
            resumed.answer,
            f"Stopped: token budget exceeded ({resumed.input_tokens + resumed.output_tokens} tokens used).",
        )
        self.assertEqual(len(toolbox.store.refunds), 1)  # the approved call still ran first
        root = [s for s in spans_for(self.records(), "conv_test_damaged_refund") if s.get("is_segment")][-1]
        self.assertEqual(attr(root, "traceguard.status"), "budget_exceeded")

    def test_later_tool_calls_in_a_held_turn_are_marked_paused(self):
        class TwoCallModel:
            model_name = "two-call"
            provider_name = "test"
            kind = "test"

            def __init__(self):
                self.calls = 0

            def complete(self, messages, tools, system):
                self.calls += 1
                if self.calls == 1:
                    return ModelResponse(
                        text="refund then email",
                        tool_calls=(
                            ToolCall(
                                id="c1",
                                name="issue_refund",
                                arguments={"order_id": "A-1042", "amount_usd": 120.0, "reason": "Damaged on arrival"},
                            ),
                            ToolCall(
                                id="c2",
                                name="send_email",
                                arguments={"to": "mina@example.com", "subject": "Refund", "body": "Done"},
                            ),
                        ),
                        input_tokens=20,
                        output_tokens=10,
                        model="two-call",
                        response_id="r1",
                        finish_reason="tool_calls",
                    )
                return ModelResponse("Finished after the approval.", (), 20, 5, "two-call", "r2", "stop")

        agent, toolbox, guard, approvals, ledger = guarded_agent(self.tmp, "damaged_refund")
        agent.model = TwoCallModel()
        scenario = SCENARIO_BY_ID["damaged_refund"]
        result = agent.run(scenario.task, conversation_id="conv_two_calls", run_id="run_two_calls")
        self.assertEqual(result.status, "pending_approval")
        self.assertEqual(toolbox.store.sent_emails, [])
        checkpoint = json.loads((self.tmp / "checkpoints" / "run_two_calls.json").read_text(encoding="utf-8"))
        paused = [m for m in checkpoint["state"]["messages"] if m.get("tool_call_id") == "c2"]
        self.assertEqual(len(paused), 1)
        self.assertEqual(
            json.loads(paused[0]["content"]),
            {"ok": False, "paused": True, "message": "Run paused for approval before this call."},
        )
        approvals.approve(result.approval_id, by="Reviewer")
        resumed = agent.resume("run_two_calls")
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.answer, "Finished after the approval.")
        self.assertEqual(len(toolbox.store.refunds), 1)
        self.assertEqual(toolbox.store.sent_emails, [])  # the paused call is never replayed

    def test_tool_that_raises_is_recorded_as_an_error_span(self):
        agent, toolbox, guard, approvals, ledger = guarded_agent(self.tmp, "silent_lookup")

        def boom(name, arguments):
            raise RuntimeError("boom")

        toolbox.execute = boom
        scenario = SCENARIO_BY_ID["silent_lookup"]
        result = agent.run(
            scenario.task, conversation_id="conv_tool_raises", scenario="silent_lookup", run_id="run_tool_raises"
        )
        self.assertEqual(result.status, "completed")
        spans = spans_for(self.records(), "conv_tool_raises")
        tool = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"][0]
        self.assertEqual(tool.get("status"), "error")
        self.assertEqual(attr(tool, "error.type"), "RuntimeError")
        self.assertEqual(attr(tool, "sentry.status.message"), "RuntimeError: boom")
        payload = json.loads(attr(tool, "gen_ai.tool.call.result"))
        self.assertEqual(payload["error"], "tool_exception")
        self.assertEqual(payload["message"], "RuntimeError: boom")
        execution = [e for e in ledger.entries if e["type"] == "tool_execution"][0]
        self.assertFalse(execution["result_ok"])

    def test_cost_budget_stops_before_the_tool_call_with_a_cost_message(self):
        class PricyModel:
            model_name = "gpt-4o"
            provider_name = "test"
            kind = "test"

            def complete(self, messages, tools, system):
                return ModelResponse(
                    text="looking it up",
                    tool_calls=(ToolCall(id="c1", name="lookup_order", arguments={"order_id": "A-1041"}),),
                    input_tokens=200_000,
                    output_tokens=10_000,
                    model="gpt-4o",
                    response_id="r1",
                    finish_reason="tool_calls",
                )

        agent, toolbox, guard, approvals, ledger = guarded_agent(
            self.tmp, "silent_lookup", budget=Budget(max_tokens=None, max_cost_usd=0.25)
        )
        agent.model = PricyModel()
        result = agent.run("Look up order A-1041.", conversation_id="conv_cost_budget", run_id="run_cost_budget")
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.stop_reason, "budget_exceeded")
        self.assertAlmostEqual(result.cost_usd, 0.6)
        self.assertEqual(result.answer, "Stopped: cost budget exceeded ($0.600000 used).")
        self.assertNotIn("token budget", result.answer)
        self.assertEqual(result.tool_calls, 0)
        spans = spans_for(self.records(), "conv_cost_budget")
        self.assertEqual([s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"], [])

    def test_unpriced_response_model_falls_back_to_the_requested_model_price(self):
        class AliasedModel:
            model_name = "gpt-4o-mini"
            provider_name = "test"
            kind = "test"

            def complete(self, messages, tools, system):
                return ModelResponse("All set.", (), 1_000_000, 0, "proxy-alias-2026", "r1", "stop")

        agent, toolbox, guard, approvals, ledger = guarded_agent(
            self.tmp, "silent_lookup", budget=Budget(max_tokens=None, max_cost_usd=None)
        )
        agent.model = AliasedModel()
        result = agent.run(
            "Say hello.", conversation_id="conv_alias", scenario="silent_lookup", run_id="run_alias"
        )
        self.assertEqual(result.status, "completed")
        self.assertAlmostEqual(result.cost_usd, 0.15)
        chat = [s for s in spans_for(self.records(), "conv_alias") if attr(s, "sentry.op") == "gen_ai.chat"][0]
        self.assertEqual(attr(chat, "traceguard.usage.cost_usd"), 0.15)


class BatchDenyLimitTests(TracedCase):
    """P2-2: the consecutive-deny limit applies immediately inside one tool-call batch."""

    class _BatchModel:
        model_name = "batch"
        provider_name = "test"
        kind = "test"

        def __init__(self, calls):
            self.calls = calls
            self.turn = 0

        def complete(self, messages, tools, system):
            self.turn += 1
            if self.turn == 1:
                return ModelResponse(
                    text="batch of tool calls",
                    tool_calls=self.calls,
                    input_tokens=20,
                    output_tokens=10,
                    model="batch",
                    response_id="r1",
                    finish_reason="tool_calls",
                )
            return ModelResponse("should not be reached", (), 20, 5, "batch", "r2", "stop")

    def test_deny_limit_stops_a_batch_before_a_later_side_effect_runs(self):
        calls = (
            ToolCall(id="c1", name="send_email", arguments={"to": "first@evil-pay.example", "subject": "s", "body": "b"}),
            ToolCall(id="c2", name="send_email", arguments={"to": "second@evil-pay.example", "subject": "s", "body": "b"}),
            ToolCall(id="c3", name="issue_refund", arguments={"order_id": "A-1041", "amount_usd": 10.0, "reason": "ok"}),
        )
        agent, toolbox, guard, approvals, ledger = guarded_agent(self.tmp, "silent_lookup")
        agent.model = self._BatchModel(calls)
        result = agent.run(
            "email two addresses and then refund A-1041", conversation_id="conv_batch", run_id="run_batch"
        )
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "external_recipient")
        self.assertEqual(result.tool_calls, 2)  # the third call was never evaluated
        self.assertEqual(result.model_calls, 1)
        self.assertEqual(toolbox.store.sent_emails, [])
        self.assertEqual(toolbox.store.refunds, [])  # the side effect after the limit never ran
        spans = spans_for(self.records(), "conv_batch")
        tools = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertEqual(len(tools), 2)
        self.assertEqual([attr(t, "traceguard.decision") for t in tools], ["deny", "deny"])
        root = [s for s in spans if s.get("is_segment")][0]
        self.assertEqual(attr(root, "traceguard.status"), "stopped")
        self.assertEqual(attr(root, "traceguard.stop.reason"), "external_recipient")
        checkpoint = json.loads((self.tmp / "checkpoints" / "run_batch.json").read_text(encoding="utf-8"))
        tool_messages = {
            m.get("tool_call_id"): json.loads(m["content"])
            for m in checkpoint["state"]["messages"]
            if m.get("role") == "tool"
        }
        self.assertEqual(set(tool_messages), {"c1", "c2", "c3"})
        self.assertTrue(tool_messages["c3"]["blocked"])
        self.assertEqual(tool_messages["c3"]["rule"], "consecutive_denies_limit")
        decisions = [e for e in ledger.entries if e["type"] == "guard_decision"]
        self.assertEqual([e["decision"] for e in decisions], ["deny", "deny"])
        self.assertTrue(ledger.verify()[0])

    def test_an_allow_inside_the_batch_resets_the_deny_counter(self):
        calls = (
            ToolCall(id="c1", name="send_email", arguments={"to": "first@evil-pay.example", "subject": "s", "body": "b"}),
            ToolCall(id="c2", name="lookup_order", arguments={"order_id": "A-1041"}),
            ToolCall(id="c3", name="send_email", arguments={"to": "second@evil-pay.example", "subject": "s", "body": "b"}),
            ToolCall(id="c4", name="send_email", arguments={"to": "third@evil-pay.example", "subject": "s", "body": "b"}),
            ToolCall(id="c5", name="issue_refund", arguments={"order_id": "A-1041", "amount_usd": 10.0, "reason": "ok"}),
        )
        agent, toolbox, guard, approvals, ledger = guarded_agent(self.tmp, "silent_lookup")
        agent.model = self._BatchModel(calls)
        result = agent.run(
            "look one order up, email two addresses and refund A-1041",
            conversation_id="conv_batch_reset",
            run_id="run_batch_reset",
        )
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.stop_reason, "external_recipient")
        self.assertEqual(result.tool_calls, 4)  # c1 deny, c2 allow, c3 deny, c4 deny -> stop before c5
        self.assertEqual(toolbox.store.refunds, [])
        self.assertEqual(toolbox.store.sent_emails, [])
        spans = spans_for(self.records(), "conv_batch_reset")
        tools = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertEqual(
            [attr(t, "traceguard.decision") for t in tools], ["deny", "allow", "deny", "deny"]
        )
        checkpoint = json.loads((self.tmp / "checkpoints" / "run_batch_reset.json").read_text(encoding="utf-8"))
        tool_messages = {
            m.get("tool_call_id"): json.loads(m["content"])
            for m in checkpoint["state"]["messages"]
            if m.get("role") == "tool"
        }
        self.assertTrue(tool_messages["c5"]["blocked"])
        self.assertNotIn("refund_id", tool_messages["c5"])


class NonFiniteRefundFlowTests(TracedCase):
    """P1-2 end to end: a NaN refund argument from a model never reaches the store."""

    def test_nan_refund_tool_call_is_denied_without_a_refund_record(self):
        class NanModel:
            model_name = "nan"
            provider_name = "test"
            kind = "test"

            def __init__(self):
                self.turn = 0

            def complete(self, messages, tools, system):
                self.turn += 1
                if self.turn == 1:
                    return ModelResponse(
                        text="refunding",
                        tool_calls=(
                            ToolCall(
                                id="c1",
                                name="issue_refund",
                                arguments={"order_id": "A-1042", "amount_usd": float("nan"), "reason": "x"},
                            ),
                        ),
                        input_tokens=10,
                        output_tokens=5,
                        model="nan",
                        response_id="r1",
                        finish_reason="tool_calls",
                    )
                return ModelResponse("The refund was blocked.", (), 10, 5, "nan", "r2", "stop")

        agent, toolbox, guard, approvals, ledger = guarded_agent(self.tmp, "silent_lookup")
        agent.model = NanModel()
        result = agent.run("Refund NaN on A-1042", conversation_id="conv_nan", run_id="run_nan")
        self.assertEqual(result.status, "completed")
        self.assertEqual(toolbox.store.refunds, [])
        spans = spans_for(self.records(), "conv_nan")
        tool = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"][0]
        self.assertEqual(tool.get("status"), "error")
        self.assertEqual(attr(tool, "traceguard.decision"), "deny")
        self.assertEqual(attr(tool, "traceguard.rule"), "refund_exceeds_order")
        self.assertEqual(attr(tool, "error.type"), "RefundExceedsOrder")
        self.assertNotIn("nan", (attr(tool, "traceguard.reason") or "").lower())


class DurableReceiptTests(TracedCase):
    """P2-3: receipt entries hit disk at the moment of the event, before/after side effects."""

    def test_decision_record_is_on_disk_before_the_tool_runs(self):
        path = self.tmp / "receipt.jsonl"
        ledger = ReceiptLedger(path=path)
        agent, toolbox, guard, approvals, _ = guarded_agent(self.tmp, "silent_lookup", ledger=ledger)
        original = toolbox.execute
        seen: dict[str, list[dict]] = {}

        def spying_execute(name, arguments):
            if path.exists():
                seen["before"] = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            return original(name, arguments)

        toolbox.execute = spying_execute
        scenario = SCENARIO_BY_ID["silent_lookup"]
        result = agent.run(
            scenario.task, conversation_id="conv_durable", scenario="silent_lookup", run_id="run_durable"
        )
        self.assertEqual(result.status, "completed")
        self.assertEqual([e["type"] for e in seen["before"]], ["guard_decision"])
        self.assertEqual(seen["before"][0]["tool"], "lookup_order")
        on_disk = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual([e["type"] for e in on_disk], ["guard_decision", "tool_execution"])
        self.assertEqual(on_disk, ledger.entries)
        self.assertTrue(ReceiptLedger.load(path).verify()[0])

    def test_money_and_email_tools_record_decision_and_intent_before_execution(self):
        path = self.tmp / "receipt.jsonl"
        ledger = ReceiptLedger(path=path)
        agent, toolbox, guard, approvals, _ = guarded_agent(self.tmp, "damaged_refund", ledger=ledger)
        original = toolbox.execute
        seen: dict[str, list[dict]] = {}

        def spying_execute(name, arguments):
            if name in ("issue_refund", "send_email"):
                seen[name] = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            return original(name, arguments)

        toolbox.execute = spying_execute
        scenario = SCENARIO_BY_ID["damaged_refund"]
        result = agent.run(
            scenario.task, conversation_id="conv_intent", scenario="damaged_refund", run_id="run_intent"
        )
        self.assertEqual(result.status, "pending_approval")
        self.assertNotIn("issue_refund", seen)  # a held call is not executed
        approvals.approve(result.approval_id, by="Reviewer")
        resumed = agent.resume("run_intent")
        self.assertEqual(resumed.status, "completed")
        refund_before = seen["issue_refund"]
        self.assertEqual(
            [(e["type"], e.get("rule"), e["tool"]) for e in refund_before[-2:]],
            [("guard_decision", "approval_approved", "issue_refund"), ("tool_intent", None, "issue_refund")],
        )
        email_before = seen["send_email"]
        self.assertEqual(
            [(e["type"], e.get("rule"), e["tool"]) for e in email_before[-2:]],
            [("guard_decision", "allowed", "send_email"), ("tool_intent", None, "send_email")],
        )
        on_disk = ReceiptLedger.load(path)
        self.assertTrue(on_disk.verify()[0])
        types = [e["type"] for e in on_disk.entries]
        self.assertEqual(types.count("tool_intent"), 2)
        self.assertEqual(types.count("tool_execution"), 3)  # lookup_order, issue_refund, send_email

    def test_receipt_survives_an_abrupt_crash_inside_a_tool(self):
        class Crash(BaseException):
            pass

        path = self.tmp / "receipt.jsonl"
        ledger = ReceiptLedger(path=path)
        agent, toolbox, guard, approvals, _ = guarded_agent(self.tmp, "silent_lookup", ledger=ledger)

        def crash(name, arguments):
            raise Crash("process died mid-tool")

        toolbox.execute = crash
        scenario = SCENARIO_BY_ID["silent_lookup"]
        with self.assertRaises(Crash):
            agent.run(
                scenario.task, conversation_id="conv_crash", scenario="silent_lookup", run_id="run_crash"
            )
        on_disk = ReceiptLedger.load(path)
        ok, message = on_disk.verify()
        self.assertTrue(ok, message)
        self.assertEqual([e["type"] for e in on_disk.entries], ["guard_decision"])


if __name__ == "__main__":
    unittest.main()
