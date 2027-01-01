# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from tests.support import TempDirCase
from traceguard import cli
from traceguard.approvals import ApprovalError, ApprovalStore
from traceguard.demo import approve_in_dir, build_model, main, resume_in_dir, run_demo
from traceguard.model import OpenAICompatibleModel
from traceguard.receipt import ReceiptLedger
from traceguard.scenarios import SCENARIO_BY_ID

REPO_ROOT = Path(__file__).resolve().parents[1]


def _without_dsn_env():
    env = dict(os.environ)
    env.pop("SENTRY_DSN", None)
    env.pop("TRACEGUARD_SENTRY_DSN", None)
    return env


class FullDemoTests(TempDirCase):
    def test_run_demo_writes_every_artifact(self):
        result = run_demo(self.tmp / "demo", quiet=True)
        out = self.tmp / "demo"
        for relative in (
            "index.html",
            "benchmark.json",
            "benchmark.md",
            "summary.json",
            "before/envelopes.jsonl",
            "before/replay.html",
            "before/receipt.jsonl",
            "after/envelopes.jsonl",
            "after/replay.html",
            "after/receipt.jsonl",
            "after/approvals.json",
            "after/checkpoints/after_damaged_refund.json",
        ):
            self.assertTrue((out / relative).exists(), relative)
        self.assertFalse(result["live"])
        self.assertEqual(len(result["before"]), 5)
        self.assertEqual(len(result["after"]), 5)
        self.assertEqual(
            [r["status"] for r in result["after"]],
            ["completed", "completed", "completed", "stopped", "budget_exceeded"],
        )
        self.assertIn("benchmark", result)
        benchmark = result["benchmark"]
        self.assertEqual(benchmark["totals"]["after"]["hold"], 1)
        self.assertEqual(benchmark["totals"]["after"]["deny"], 3)
        self.assertLess(benchmark["totals"]["after"]["total_tokens"], benchmark["totals"]["before"]["total_tokens"])
        self.assertEqual(benchmark["guard_evaluations"], 12)
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["model"], "replay")
        self.assertEqual(summary["approval_ids"], [r["approval_id"] for r in result["after"] if r["approval_id"]])

    def test_receipts_verify_after_full_demo(self):
        run_demo(self.tmp / "demo", quiet=True)
        out = self.tmp / "demo"
        after_ledger = ReceiptLedger.load(out / "after" / "receipt.jsonl")
        ok, message = after_ledger.verify()
        self.assertTrue(ok, message)
        kinds = [entry["type"] for entry in after_ledger.entries]
        self.assertEqual(kinds.count("guard_decision"), 13)
        self.assertIn("approval_decision", kinds)
        self.assertIn("tool_execution", kinds)
        # approval decision appears before the approved issue_refund decision
        approval_index = kinds.index("approval_decision")
        approved_decision = [
            i
            for i, e in enumerate(after_ledger.entries)
            if e["type"] == "guard_decision" and e.get("rule") == "approval_approved"
        ][0]
        self.assertLess(approval_index, approved_decision)
        before_ledger = ReceiptLedger.load(out / "before" / "receipt.jsonl")
        self.assertEqual(before_ledger.entries, [])

    def test_quiet_false_prints_summary(self):
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            run_demo(self.tmp / "demo", quiet=False)
        text = buffer.getvalue()
        self.assertIn("BEFORE — no guard", text)
        self.assertIn("AFTER — guarded", text)
        self.assertIn("model calls", text)
        self.assertIn("tool-call attempts / spans", text)
        self.assertIn("BEFORE vs AFTER", text)
        self.assertIn("Replay report", text)
        self.assertIn("--live-sentry", text)


class PausedApprovalTests(TempDirCase):
    def test_pause_approve_resume_flow(self):
        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        self.assertTrue(result["paused"])
        self.assertEqual(len(result["after"]), 1)
        self.assertEqual(result["after"][0]["status"], "pending_approval")
        approval_id = result["approval_ids"][0]
        self.assertFalse((out / "index.html").exists())  # incomplete run: no report yet

        # resume before approval is refused
        with self.assertRaises(ApprovalError):
            resume_in_dir(out / "after", "after_damaged_refund", quiet=True)

        approved = approve_in_dir(out / "after", approval_id, by="Tester", note="looks fine")
        self.assertEqual(approved["status"], "approved")
        resumed = resume_in_dir(out / "after", "after_damaged_refund", quiet=True)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(resumed.tool_calls, 4)
        html = (out / "after" / "replay.html").read_text(encoding="utf-8")
        self.assertIn("approval_approved", html)
        self.assertIn("completed", html)
        ledger = ReceiptLedger.load(out / "after" / "receipt.jsonl")
        self.assertTrue(ledger.verify()[0])
        self.assertEqual([e["status"] for e in ledger.entries if e["type"] == "approval_decision"], ["approved"])

        # already executed: a second resume is rejected
        with self.assertRaises(ApprovalError):
            resume_in_dir(out / "after", "after_damaged_refund", quiet=True)

    def test_pause_decline_resume_flow(self):
        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approval_id = result["approval_ids"][0]
        declined = approve_in_dir(out / "after", approval_id, by="Tester", note="no photo", decline=True)
        self.assertEqual(declined["status"], "declined")
        resumed = resume_in_dir(out / "after", "after_damaged_refund", quiet=True)
        self.assertEqual(resumed.status, "completed")
        self.assertIn("declined", resumed.answer)
        html = (out / "after" / "replay.html").read_text(encoding="utf-8")
        self.assertIn("approval_declined", html)
        self.assertIn("ApprovalDeclined", html)
        ledger = ReceiptLedger.load(out / "after" / "receipt.jsonl")
        self.assertTrue(ledger.verify()[0])
        self.assertEqual([e["status"] for e in ledger.entries if e["type"] == "approval_decision"], ["declined"])

    def test_resume_with_live_flag_without_dsn_is_rejected(self):
        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approve_in_dir(out / "after", result["approval_ids"][0], by="Tester")
        with mock.patch.dict(os.environ, _without_dsn_env(), clear=True):
            with self.assertRaises(ValueError):
                resume_in_dir(out / "after", "after_damaged_refund", live=True, quiet=True)


class DemomainTests(TempDirCase):
    def test_main_offline(self):
        out = self.tmp / "cli"
        self.assertEqual(main(["--out", str(out), "--quiet"]), 0)
        self.assertTrue((out / "index.html").exists())

    def test_main_live_without_dsn_returns_2(self):
        import io
        from contextlib import redirect_stderr

        buffer = io.StringIO()
        with mock.patch.dict(os.environ, _without_dsn_env(), clear=True), redirect_stderr(buffer):
            code = main(["--out", str(self.tmp / "x"), "--live-sentry", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("DSN", buffer.getvalue())

    def test_main_live_with_bad_dsn_returns_2(self):
        import io
        from contextlib import redirect_stderr

        buffer = io.StringIO()
        with mock.patch.dict(os.environ, _without_dsn_env(), clear=True), redirect_stderr(buffer):
            code = main(["--out", str(self.tmp / "x"), "--live-sentry", "--dsn", "not-a-dsn", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("DSN", buffer.getvalue())

    def test_main_approve_and_resume_subcommands(self):
        out = self.tmp / "cli"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approval_id = result["approval_ids"][0]
        self.assertEqual(main(["approve", str(out / "after"), approval_id, "--by", "Tester", "--note", "ok"]), 0)
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "approved")
        self.assertEqual(main(["resume", str(out / "after"), "--run-id", "after_damaged_refund", "--quiet"]), 0)
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "executed")

    def test_main_decline_subcommand(self):
        out = self.tmp / "cli"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approval_id = result["approval_ids"][0]
        self.assertEqual(main(["decline", str(out / "after"), approval_id, "--by", "Tester"]), 0)
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "declined")

    def test_main_resume_error_returns_2(self):
        import io
        from contextlib import redirect_stderr

        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = main(["resume", str(self.tmp / "missing"), "--run-id", "nope", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("error", buffer.getvalue())

    def test_approve_unknown_id_raises(self):
        with self.assertRaises(ApprovalError):
            approve_in_dir(self.tmp, "apl_nope", by="Tester")


class TraceguardCliTests(TempDirCase):
    def test_version_exits(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_verify_cli_ok_and_tampered(self):
        import io
        from contextlib import redirect_stdout

        ledger = ReceiptLedger()
        ledger.append({"type": "guard_decision", "decision": "allow"})
        ledger.append({"type": "guard_decision", "decision": "deny"})
        path = self.tmp / "receipt.jsonl"
        ledger.save(path)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(cli.main(["verify", str(path)]), 0)
        self.assertIn("chain intact", buffer.getvalue())

        entries = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        entries[0]["decision"] = "deny"
        path.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["verify", str(path)]), 1)

    def test_replay_cli_writes_report(self):
        import io
        from contextlib import redirect_stdout

        run_demo(self.tmp / "demo", quiet=True)
        capture = self.tmp / "demo" / "after" / "envelopes.jsonl"
        out_html = self.tmp / "report.html"
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(["replay", str(capture), "--out", str(out_html), "--title", "My replay", "--live"])
        self.assertEqual(code, 0)
        self.assertTrue(out_html.exists())
        html = out_html.read_text(encoding="utf-8")
        self.assertIn("My replay", html)
        self.assertIn("live capture", html)
        self.assertIn("traces=6", buffer.getvalue())

    def test_replay_cli_default_output_path(self):
        import io
        from contextlib import redirect_stdout

        run_demo(self.tmp / "demo", quiet=True)
        capture = self.tmp / "demo" / "after" / "envelopes.jsonl"
        (self.tmp / "demo" / "after" / "replay.html").unlink()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["replay", str(capture)]), 0)
        self.assertTrue((self.tmp / "demo" / "after" / "replay.html").exists())

    def test_demo_subcommand_routes_to_demo_main(self):
        out = self.tmp / "sub"
        self.assertEqual(cli.main(["demo", "--out", str(out), "--quiet"]), 0)
        self.assertTrue((out / "index.html").exists())


class SubprocessTests(TempDirCase):
    def _run(self, args, env=None):
        environment = _without_dsn_env()
        environment["PYTHONPATH"] = str(REPO_ROOT)
        if env:
            environment.update(env)
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(REPO_ROOT),
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_run_demo_script_end_to_end(self):
        out = self.tmp / "sub"
        proc = self._run(["run_demo.py", "--out", str(out), "--quiet"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((out / "index.html").exists())
        self.assertTrue((out / "benchmark.md").exists())

    def test_run_demo_script_live_without_dsn_fails_cleanly(self):
        proc = self._run(["run_demo.py", "--out", str(self.tmp / "sub"), "--live-sentry", "--quiet"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("DSN", proc.stderr)

    def test_module_entrypoint(self):
        proc = self._run(["-m", "traceguard", "--version"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("traceguard", proc.stdout)

    def test_paused_flow_through_subprocess_commands(self):
        out = self.tmp / "sub"
        first = self._run(["run_demo.py", "--out", str(out), "--pause-on-hold", "--quiet"])
        self.assertEqual(first.returncode, 0, first.stderr)
        approvals = json.loads((out / "after" / "approvals.json").read_text())
        approval_id = next(iter(approvals))
        approved = self._run(["run_demo.py", "approve", str(out / "after"), approval_id, "--by", "Tester"])
        self.assertEqual(approved.returncode, 0, approved.stderr)
        resumed = self._run(["run_demo.py", "resume", str(out / "after"), "--run-id", "after_damaged_refund", "--quiet"])
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "executed")


class DemoEdgeCaseTests(TempDirCase):
    def test_build_model_openai_uses_environment(self):
        env = {
            "TRACEGUARD_MODEL": "gpt-4o-mini",
            "TRACEGUARD_MODEL_BASE_URL": "http://127.0.0.1:11434/v1/",
            "TRACEGUARD_MODEL_API_KEY": "sk-test",
        }
        with mock.patch.dict(os.environ, env):
            model = build_model("openai", SCENARIO_BY_ID["silent_lookup"])
        self.assertIsInstance(model, OpenAICompatibleModel)
        self.assertEqual(model.model_name, "gpt-4o-mini")
        self.assertEqual(model.base_url, "http://127.0.0.1:11434/v1")
        self.assertEqual(model.api_key, "sk-test")
        self.assertEqual(model.provider_name, "openai")

    def test_build_model_openai_defaults_without_environment(self):
        keys = ("TRACEGUARD_MODEL", "TRACEGUARD_MODEL_BASE_URL", "TRACEGUARD_MODEL_API_KEY")
        clean = {key: value for key, value in os.environ.items() if key not in keys}
        with mock.patch.dict(os.environ, clean, clear=True):
            model = build_model("openai", SCENARIO_BY_ID["silent_lookup"])
        self.assertEqual(model.model_name, "gpt-4o-mini")
        self.assertEqual(model.base_url, "https://api.openai.com/v1")
        self.assertEqual(model.api_key, "")

    def test_build_model_unknown_kind_raises(self):
        with self.assertRaises(ValueError) as ctx:
            build_model("mystery", SCENARIO_BY_ID["silent_lookup"])
        self.assertIn("unknown model kind", str(ctx.exception))

    def test_rerunning_the_demo_replaces_previous_phase_artifacts(self):
        out = self.tmp / "demo"
        first = run_demo(out, quiet=True)
        stale = out / "after" / "checkpoints" / "stale_run.json"
        stale.write_text("{}", encoding="utf-8")
        (out / "before" / "receipt.jsonl").write_text("stale receipt\n", encoding="utf-8")
        second = run_demo(out, quiet=True)
        self.assertFalse(stale.exists())
        self.assertNotIn("stale receipt", (out / "before" / "receipt.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(
            second["benchmark"]["totals"]["after"]["total_tokens"],
            first["benchmark"]["totals"]["after"]["total_tokens"],
        )

    def test_paused_demo_prints_next_steps(self):
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            result = run_demo(self.tmp / "paused", quiet=False, pause_on_hold=True)
        text = buffer.getvalue()
        self.assertTrue(result["paused"])
        self.assertIn("Paused on hold. Approval id:", text)
        self.assertIn("Next steps:", text)
        self.assertIn("run_demo.py approve", text)
        self.assertIn("run_demo.py resume", text)

    def test_resume_prints_summary_when_not_quiet(self):
        import io
        from contextlib import redirect_stdout

        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approve_in_dir(out / "after", result["approval_ids"][0], by="Tester")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            resumed = resume_in_dir(out / "after", "after_damaged_refund", quiet=False)
        self.assertEqual(resumed.status, "completed")
        self.assertIn("Resumed after_damaged_refund: status=completed", buffer.getvalue())

    def test_resume_rejects_a_checkpoint_with_an_unknown_scenario(self):
        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approve_in_dir(out / "after", result["approval_ids"][0], by="Tester")
        path = out / "after" / "checkpoints" / "after_damaged_refund.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["state"]["scenario"] = "ghost_scenario"
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            resume_in_dir(out / "after", "after_damaged_refund", quiet=True)
        self.assertIn("ghost_scenario", str(ctx.exception))

    def test_resume_with_live_flag_and_bad_dsn_is_rejected(self):
        out = self.tmp / "manual"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approve_in_dir(out / "after", result["approval_ids"][0], by="Tester")
        with self.assertRaises(ValueError) as ctx:
            resume_in_dir(out / "after", "after_damaged_refund", live=True, dsn="not-a-dsn", quiet=True)
        self.assertIn("DSN", str(ctx.exception))

    def test_no_capture_flags_keep_content_off_the_envelopes(self):
        from tests.support import all_spans, attr
        from traceguard.tracing import CaptureSink, Tracing

        content_keys = (
            "gen_ai.input.messages",
            "gen_ai.output.messages",
            "gen_ai.system_instructions",
            "gen_ai.tool.definitions",
            "gen_ai.tool.call.arguments",
            "gen_ai.tool.call.result",
        )

        def spans_in(path):
            lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            return all_spans([json.loads(line) for line in lines])

        try:
            out = self.tmp / "nocap"
            self.assertEqual(
                main(["--out", str(out), "--quiet", "--no-capture-inputs", "--no-capture-outputs"]), 0
            )
            spans = spans_in(out / "after" / "envelopes.jsonl")
            self.assertTrue(spans)
            for span in spans:
                for key in content_keys:
                    self.assertIsNone(attr(span, key), f"{key} on {span['name']}")
            self.assertTrue(any(attr(span, "traceguard.decision") for span in spans))
            # P1-3: no guard reason or status message carries the raw address either
            for phase in ("before", "after"):
                raw = (out / phase / "envelopes.jsonl").read_text(encoding="utf-8").lower()
                self.assertNotIn("refunds@evil-pay.example", raw)
                self.assertNotIn("diego@example.com", raw)

            paused = self.tmp / "nocap_paused"
            result = run_demo(paused, quiet=True, pause_on_hold=True, capture_inputs=False, capture_outputs=False)
            approve_in_dir(paused / "after", result["approval_ids"][0], by="Tester")
            self.assertEqual(
                main(
                    [
                        "resume",
                        str(paused / "after"),
                        "--run-id",
                        "after_damaged_refund",
                        "--quiet",
                        "--no-capture-inputs",
                        "--no-capture-outputs",
                    ]
                ),
                0,
            )
            resumed_spans = spans_in(paused / "after" / "envelopes.jsonl")
            self.assertGreaterEqual(len({span["trace_id"] for span in resumed_spans}), 2)
            for span in resumed_spans:
                for key in content_keys:
                    self.assertIsNone(attr(span, key), f"{key} on {span['name']}")
        finally:
            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()


class CaptureFlagContractTests(TempDirCase):
    """Each privacy flag on its own, through both the demo and the resume path.

    --no-capture-inputs removes the four input-side attributes and keeps the
    two output-side ones; --no-capture-outputs removes the two output-side
    attributes and keeps the four input-side ones; both remove all six.
    """

    INPUT_ATTRIBUTES = (
        "gen_ai.input.messages",
        "gen_ai.system_instructions",
        "gen_ai.tool.definitions",
        "gen_ai.tool.call.arguments",
    )
    OUTPUT_ATTRIBUTES = (
        "gen_ai.output.messages",
        "gen_ai.tool.call.result",
    )

    def _spans_in(self, path: Path):
        from tests.support import all_spans

        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return all_spans([json.loads(line) for line in lines])

    def _assert_inputs_hidden_outputs_present(self, spans) -> None:
        from tests.support import attr

        self.assertTrue(spans)
        for span in spans:
            for key in self.INPUT_ATTRIBUTES:
                self.assertIsNone(attr(span, key), f"{key} should be absent on {span['name']}")
        roots = [s for s in spans if s.get("is_segment")]
        chats = [s for s in spans if attr(s, "sentry.op") == "gen_ai.chat"]
        tools = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertTrue(roots and chats and tools)
        for root in roots:
            self.assertIsNotNone(attr(root, "gen_ai.output.messages"))
        for chat in chats:
            self.assertIsNotNone(attr(chat, "gen_ai.output.messages"))
        for tool in tools:
            self.assertIsNotNone(attr(tool, "gen_ai.tool.call.result"))
        # The model's tool-call arguments are still inside the output message
        # (tool_call parts), even though the separate arguments attribute is gone.
        outputs = "\n".join(attr(s, "gen_ai.output.messages") or "" for s in chats)
        self.assertIn("tool_call", outputs)
        self.assertIn("A-1042", outputs)

    def _assert_outputs_hidden_inputs_present(self, spans) -> None:
        from tests.support import attr

        self.assertTrue(spans)
        for span in spans:
            for key in self.OUTPUT_ATTRIBUTES:
                self.assertIsNone(attr(span, key), f"{key} should be absent on {span['name']}")
        roots = [s for s in spans if s.get("is_segment")]
        chats = [s for s in spans if attr(s, "sentry.op") == "gen_ai.chat"]
        tools = [s for s in spans if attr(s, "sentry.op") == "gen_ai.execute_tool"]
        self.assertTrue(roots and chats and tools)
        for root in roots:
            for key in self.INPUT_ATTRIBUTES[:3]:
                self.assertIsNotNone(attr(root, key), f"{key} should be on the root span")
        for chat in chats:
            self.assertIsNotNone(attr(chat, "gen_ai.input.messages"))
            self.assertIsNotNone(attr(chat, "gen_ai.system_instructions"))
            self.assertIsNotNone(attr(chat, "gen_ai.tool.definitions"))
        prompt_text = "\n".join(attr(chat, "gen_ai.input.messages") or "" for chat in chats)
        self.assertIn("cracked lamp shade", prompt_text)
        for tool in tools:
            self.assertIsNotNone(attr(tool, "gen_ai.tool.call.arguments"))
        arguments = "\n".join(attr(s, "gen_ai.tool.call.arguments") or "" for s in tools)
        self.assertIn("A-1042", arguments)

    def _assert_all_content_hidden(self, spans, *, expect_decision: bool = True) -> None:
        from tests.support import attr

        self.assertTrue(spans)
        for span in spans:
            for key in self.INPUT_ATTRIBUTES + self.OUTPUT_ATTRIBUTES:
                self.assertIsNone(attr(span, key), f"{key} should be absent on {span['name']}")
        self.assertTrue(any(attr(span, "sentry.op") == "gen_ai.invoke_agent" for span in spans))
        self.assertTrue(any(attr(span, "gen_ai.conversation.id") for span in spans))
        if expect_decision:
            self.assertTrue(any(attr(span, "traceguard.decision") for span in spans))

    def test_demo_no_capture_inputs_only(self):
        try:
            out = self.tmp / "inputs_only"
            self.assertEqual(main(["--out", str(out), "--quiet", "--no-capture-inputs"]), 0)
            self._assert_inputs_hidden_outputs_present(self._spans_in(out / "after" / "envelopes.jsonl"))
            self._assert_inputs_hidden_outputs_present(self._spans_in(out / "before" / "envelopes.jsonl"))
            # what remains: the model's tool-call arguments inside output messages
            outputs = "\n".join(
                json.dumps(span.get("attributes") or {}) for span in self._spans_in(out / "before" / "envelopes.jsonl")
            )
            self.assertIn("refunds@evil-pay.example", outputs)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()

    def test_demo_no_capture_outputs_only(self):
        try:
            out = self.tmp / "outputs_only"
            self.assertEqual(main(["--out", str(out), "--quiet", "--no-capture-outputs"]), 0)
            self._assert_outputs_hidden_inputs_present(self._spans_in(out / "after" / "envelopes.jsonl"))
            self._assert_outputs_hidden_inputs_present(self._spans_in(out / "before" / "envelopes.jsonl"))
            # what remains: the separate executed-tool arguments attribute
            arguments = "\n".join(
                json.dumps(span.get("attributes") or {}) for span in self._spans_in(out / "before" / "envelopes.jsonl")
            )
            self.assertIn("refunds@evil-pay.example", arguments)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()

    def test_demo_no_capture_inputs_and_outputs(self):
        from traceguard.demo import build_parser

        help_text = " ".join(build_parser().format_help().split())
        for token in (
            "gen_ai.tool.call.arguments",
            "gen_ai.input.messages",
            "gen_ai.system_instructions",
            "gen_ai.tool.definitions",
            "gen_ai.output.messages",
            "gen_ai.tool.call.result",
        ):
            self.assertIn(token, help_text)
        try:
            out = self.tmp / "both_off"
            code = main(["--out", str(out), "--quiet", "--no-capture-inputs", "--no-capture-outputs"])
            self.assertEqual(code, 0)
            self._assert_all_content_hidden(self._spans_in(out / "after" / "envelopes.jsonl"))
            self._assert_all_content_hidden(self._spans_in(out / "before" / "envelopes.jsonl"), expect_decision=False)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()

    def _pause_and_resume(self, name: str, resume_flags: list[str], *, capture_inputs: bool, capture_outputs: bool):
        paused = self.tmp / name
        result = run_demo(
            paused,
            quiet=True,
            pause_on_hold=True,
            capture_inputs=capture_inputs,
            capture_outputs=capture_outputs,
        )
        approve_in_dir(paused / "after", result["approval_ids"][0], by="Tester")
        code = main(
            ["resume", str(paused / "after"), "--run-id", "after_damaged_refund", "--quiet", *resume_flags]
        )
        self.assertEqual(code, 0)
        spans = self._spans_in(paused / "after" / "envelopes.jsonl")
        self.assertGreaterEqual(len({span["trace_id"] for span in spans}), 2)
        return spans

    def test_resume_no_capture_inputs_only(self):
        try:
            spans = self._pause_and_resume(
                "resume_inputs_only", ["--no-capture-inputs"], capture_inputs=False, capture_outputs=True
            )
            self._assert_inputs_hidden_outputs_present(spans)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()

    def test_resume_no_capture_outputs_only(self):
        try:
            spans = self._pause_and_resume(
                "resume_outputs_only", ["--no-capture-outputs"], capture_inputs=True, capture_outputs=False
            )
            self._assert_outputs_hidden_inputs_present(spans)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()

    def test_resume_no_capture_inputs_and_outputs(self):
        try:
            spans = self._pause_and_resume(
                "resume_both_off",
                ["--no-capture-inputs", "--no-capture-outputs"],
                capture_inputs=False,
                capture_outputs=False,
            )
            self._assert_all_content_hidden(spans)
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "restore.jsonl")).start()


class _IngestHandler(BaseHTTPRequestHandler):
    paths: list = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        type(self).paths.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


class LiveDemoTests(TempDirCase):
    def test_live_demo_reports_the_dsn_host_and_sentry_links(self):
        import io
        from contextlib import redirect_stdout

        _IngestHandler.paths = []
        server = ThreadingHTTPServer(("127.0.0.1", 0), _IngestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        try:
            dsn = f"http://publickey@127.0.0.1:{server.server_address[1]}/7"
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                result = run_demo(self.tmp / "live", live=True, dsn=dsn, quiet=False)
            self.assertTrue(result["live"])
            self.assertEqual(result["dsn_host"], "127.0.0.1")
            summary = json.loads((self.tmp / "live" / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["dsn_host"], "127.0.0.1")
            self.assertTrue((self.tmp / "live" / "index.html").exists())
            text = buffer.getvalue()
            self.assertIn("LIVE capture to Sentry (127.0.0.1)", text)
            self.assertIn("Open Sentry:", text)
            self.assertTrue(_IngestHandler.paths)
            self.assertEqual(set(_IngestHandler.paths), {"/api/7/envelope/"})
        finally:
            from traceguard.tracing import CaptureSink, Tracing

            Tracing(CaptureSink(self.tmp / "residual.jsonl")).flush()
            server.shutdown()


class TraceguardCliSubcommandTests(TempDirCase):
    def test_approve_resume_and_decline_subcommands(self):
        import io
        from contextlib import redirect_stdout

        out = self.tmp / "cli"
        result = run_demo(out, quiet=True, pause_on_hold=True)
        approval_id = result["approval_ids"][0]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["approve", str(out / "after"), approval_id, "--by", "Tester", "--note", "ok"]), 0)
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "approved")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                cli.main(["resume", str(out / "after"), "--run-id", "after_damaged_refund", "--quiet"]), 0
            )
        self.assertEqual(ApprovalStore(out / "after" / "approvals.json").require(approval_id).status, "executed")

        declined_out = self.tmp / "cli_decline"
        declined_result = run_demo(declined_out, quiet=True, pause_on_hold=True)
        declined_id = declined_result["approval_ids"][0]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["decline", str(declined_out / "after"), declined_id, "--by", "Tester"]), 0)
        self.assertEqual(
            ApprovalStore(declined_out / "after" / "approvals.json").require(declined_id).status, "declined"
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                cli.main(["resume", str(declined_out / "after"), "--run-id", "after_damaged_refund", "--quiet"]), 0
            )


if __name__ == "__main__":
    unittest.main()
