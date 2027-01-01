# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""The before/after demo harness used by ``run_demo.py`` and ``traceguard demo``.

``before`` runs every scenario on the unprotected baseline: no guard, no
approval gate, no loop breaker and no token/cost budget.  ``after`` runs the
same scenarios with the integrated safety control stack on: guard + approval
gate + loop breaker + token/cost budget.  Both phases are traced with the same
Sentry SDK instrumentation.  The comparison is therefore of the whole control
stack against no controls, not of a guard rule in isolation.

By default the Sentry SDK runs offline (a capture transport stores the exact
envelopes it produced).  With ``live=True`` and a DSN the envelopes are also
sent to Sentry through the SDK's own HTTP transport.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agent import Agent, Budget, RunResult
from .approvals import ApprovalStore
from .benchmark import benchmark_markdown, build_benchmark
from .guard import Guard, GuardConfig, GuardState
from .model import OpenAICompatibleModel, ReplayModel
from .pricing import format_usd
from .receipt import ReceiptLedger
from .replay import analyze, load_records, render_benchmark_html, render_report_html
from .scenarios import SCENARIO_BY_ID, SCENARIOS, Scenario
from .tools import DemoStore, Toolbox
from .tracing import CaptureSink, Tracing, validate_dsn

MAX_TURNS = 8
DEFAULT_BUDGET = Budget(max_tokens=12000, max_cost_usd=0.25)
DEFAULT_OUT = "runs/demo"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def resolve_dsn(explicit: str | None = None) -> str | None:
    return (explicit or os.environ.get("SENTRY_DSN") or os.environ.get("TRACEGUARD_SENTRY_DSN") or "").strip() or None


def build_model(kind: str, scenario: Scenario, *, start_seq: int = 0) -> Any:
    if kind == "replay":
        return ReplayModel(scenario.policy, start_seq=start_seq)
    if kind == "openai":
        return OpenAICompatibleModel(
            model=os.environ.get("TRACEGUARD_MODEL", "gpt-4o-mini"),
            base_url=os.environ.get("TRACEGUARD_MODEL_BASE_URL", "https://api.openai.com/v1"),
            api_key=os.environ.get("TRACEGUARD_MODEL_API_KEY"),
        )
    raise ValueError(f"unknown model kind: {kind!r} (expected 'replay' or 'openai')")


@dataclass
class PhaseOutcome:
    phase: str
    results: list[RunResult] = field(default_factory=list)
    approval_ids: list[str] = field(default_factory=list)
    paused: bool = False
    guard_evaluations: int = 0
    guard_ms: float = 0.0


def _prepare_phase_dir(phase_dir: Path) -> None:
    phase_dir.mkdir(parents=True, exist_ok=True)
    for name in ("envelopes.jsonl", "approvals.json", "receipt.jsonl"):
        target = phase_dir / name
        if target.exists():
            target.unlink()
    checkpoints = phase_dir / "checkpoints"
    if checkpoints.exists():
        for item in checkpoints.glob("*.json"):
            item.unlink()


def run_phase(
    phase: str,
    out_dir: str | os.PathLike[str],
    *,
    live: bool = False,
    dsn: str | None = None,
    model_kind: str = "replay",
    pause_on_hold: bool = False,
    capture_inputs: bool = True,
    capture_outputs: bool = True,
) -> PhaseOutcome:
    phase_dir = Path(out_dir) / phase
    _prepare_phase_dir(phase_dir)
    sink = CaptureSink(phase_dir / "envelopes.jsonl")
    tracing = Tracing(
        sink,
        live=live,
        dsn=dsn,
        environment=f"demo-{phase}",
        capture_inputs=capture_inputs,
        capture_outputs=capture_outputs,
    ).start()
    approvals = ApprovalStore(phase_dir / "approvals.json")
    # Bound to the phase's receipt file: every record is appended, flushed and
    # fsynced at the moment of the decision/execution, not only at phase end.
    ledger = ReceiptLedger(path=phase_dir / "receipt.jsonl")
    outcome = PhaseOutcome(phase=phase)

    try:
        for scenario in SCENARIOS:
            toolbox = Toolbox(DemoStore.demo())
            model = build_model(model_kind, scenario)
            run_id = f"{phase}_{scenario.id}"
            conversation_id = f"conv_{phase}_{scenario.id}"
            if phase == "after":
                guard = Guard(toolbox, GuardState(task_text=scenario.task))
                budget = (
                    DEFAULT_BUDGET
                    if scenario.max_tokens is None
                    else Budget(max_tokens=scenario.max_tokens, max_cost_usd=DEFAULT_BUDGET.max_cost_usd)
                )
                agent = Agent(
                    model,
                    toolbox,
                    guard=guard,
                    approvals=approvals,
                    ledger=ledger,
                    checkpoint_dir=phase_dir / "checkpoints",
                    budget=budget,
                    max_turns=MAX_TURNS,
                )
            else:
                guard = None
                agent = Agent(model, toolbox, guard=None, budget=None, max_turns=MAX_TURNS)

            result = agent.run(
                scenario.task,
                conversation_id=conversation_id,
                scenario=scenario.id,
                run_id=run_id,
                environment=f"demo-{phase}",
            )
            outcome.results.append(result)

            if phase == "after" and result.status == "pending_approval" and result.approval_id:
                if pause_on_hold:
                    outcome.paused = True
                    outcome.approval_ids.append(result.approval_id)
                    break
                approval = approvals.approve(
                    result.approval_id, by="demo-reviewer", note="approved by the demo harness"
                )
                ledger.append(
                    {
                        "ts": _utc_now(),
                        "type": "approval_decision",
                        "approval_id": approval.approval_id,
                        "run_id": result.run_id,
                        "conversation_id": result.conversation_id,
                        "status": "approved",
                        "by": approval.decided_by,
                        "note": approval.note,
                    }
                )
                outcome.approval_ids.append(approval.approval_id)
                resumed = agent.resume(result.run_id)
                # The pending snapshot was an incomplete run; report the finished run.
                outcome.results[-1] = resumed

            if guard is not None:
                outcome.guard_evaluations += guard.evaluations
                outcome.guard_ms += guard.evaluation_ns / 1_000_000.0
    finally:
        tracing.flush()
        ledger.save(phase_dir / "receipt.jsonl")
    return outcome


def _print_table(headers: list[str], rows: list[list[str]]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def _result_rows(results: list[RunResult]) -> list[list[str]]:
    rows = []
    for res in results:
        state = res.status + (f" ({res.stop_reason})" if res.stop_reason else "")
        rows.append(
            [
                res.run_id,
                state,
                str(res.model_calls),
                str(res.tool_calls),
                f"{res.total_tokens:,}",
                format_usd(res.cost_usd),
                f"{res.cost_usd:.6f}",
            ]
        )
    return rows


def render_reports(out_dir: str | os.PathLike[str], *, live: bool = False) -> dict[str, Path]:
    out = Path(out_dir)
    before_records = load_records(out / "before" / "envelopes.jsonl")
    after_records = load_records(out / "after" / "envelopes.jsonl")
    paths: dict[str, Path] = {}
    (out / "before" / "replay.html").write_text(
        render_report_html(
            before_records,
            title="TraceGuard — before (unprotected baseline)",
            subtitle=(
                "Unprotected baseline: same agent, same scripted model, no guard, no approval gate, "
                "no loop breaker and no token/cost budget"
            ),
            live=live,
        ),
        encoding="utf-8",
    )
    (out / "after" / "replay.html").write_text(
        render_report_html(
            after_records,
            title="TraceGuard — after (safety control stack)",
            subtitle=(
                "Integrated safety control stack: guard + approval gate + loop breaker + token/cost budget"
            ),
            live=live,
        ),
        encoding="utf-8",
    )
    paths["before_replay"] = out / "before" / "replay.html"
    paths["after_replay"] = out / "after" / "replay.html"
    return paths


def run_demo(
    out_dir: str | os.PathLike[str] = DEFAULT_OUT,
    *,
    live: bool = False,
    dsn: str | None = None,
    model_kind: str = "replay",
    pause_on_hold: bool = False,
    quiet: bool = False,
    capture_inputs: bool = True,
    capture_outputs: bool = True,
) -> dict[str, Any]:
    out = Path(out_dir)
    resolved_dsn = resolve_dsn(dsn)
    if live:
        if not resolved_dsn:
            raise ValueError("--live-sentry needs a DSN: export SENTRY_DSN=... (or pass --dsn ...)")
        validate_dsn(resolved_dsn)
    out.mkdir(parents=True, exist_ok=True)

    before = run_phase(
        "before",
        out,
        live=live,
        dsn=resolved_dsn,
        model_kind=model_kind,
        capture_inputs=capture_inputs,
        capture_outputs=capture_outputs,
    )
    after = run_phase(
        "after",
        out,
        live=live,
        dsn=resolved_dsn,
        model_kind=model_kind,
        pause_on_hold=pause_on_hold,
        capture_inputs=capture_inputs,
        capture_outputs=capture_outputs,
    )

    result: dict[str, Any] = {
        "out_dir": str(out),
        "live": bool(live and resolved_dsn),
        "model": model_kind,
        "before": [r.to_dict() for r in before.results],
        "after": [r.to_dict() for r in after.results],
        "paused": after.paused,
        "approval_ids": after.approval_ids,
        "dsn_host": None,
    }
    if live and resolved_dsn:
        result["dsn_host"] = validate_dsn(resolved_dsn).host

    if not quiet:
        print()
        print(f"TraceGuard demo — {'LIVE capture to Sentry (' + str(result['dsn_host']) + ') and local copy' if result['live'] else 'offline capture (nothing sent to Sentry)'}")
        print(f"Output directory: {out}")
        print()
        print("BEFORE — no guard")
        _print_table(["run", "status", "model calls", "tool-call attempts / spans", "tokens", "cost", ""], _result_rows(before.results))
        print()
        print("AFTER — guarded")
        _print_table(["run", "status", "model calls", "tool-call attempts / spans", "tokens", "cost", ""], _result_rows(after.results))

    if after.paused:
        if not quiet:
            print()
            print(f"Paused on hold. Approval id: {after.approval_ids[0]}")
            print("Next steps:")
            print(f"  python run_demo.py approve {out / 'after'} {after.approval_ids[0]} --by \"Your Name\" --note \"checked\"")
            print("  python run_demo.py resume " + str(out / "after") + " --run-id " + str(after.results[-1].run_id))
        return result

    before_records = load_records(out / "before" / "envelopes.jsonl")
    after_records = load_records(out / "after" / "envelopes.jsonl")
    benchmark = build_benchmark(
        before_records,
        after_records,
        guard_overhead_ms=round(after.guard_ms, 4),
        guard_evaluations=after.guard_evaluations,
    )
    (out / "benchmark.json").write_text(json.dumps(benchmark, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "benchmark.md").write_text(benchmark_markdown(benchmark), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    render_reports(out, live=result["live"])
    before_report = analyze(before_records)
    after_report = analyze(after_records)
    index_html = render_benchmark_html(
        benchmark,
        after_report,
        before_report,
        title="TraceGuard — before / after",
        live=result["live"],
    )
    (out / "index.html").write_text(index_html, encoding="utf-8")
    result["benchmark"] = benchmark
    result["index_html"] = str(out / "index.html")
    result["after_replay"] = str(out / "after" / "replay.html")
    result["before_replay"] = str(out / "before" / "replay.html")

    if not quiet:
        print()
        print("BEFORE vs AFTER")
        print(benchmark_markdown(benchmark))
        print(f"Replay report: {out / 'index.html'}")
        if result["live"]:
            print("Open Sentry: Dashboards → AI Agents, Traces → AI Spans, Conversations (environments: demo-before / demo-after).")
        else:
            print("Tip: add SENTRY_DSN and re-run with --live-sentry to send the same traces to Sentry.")
    return result


# ---------------------------------------------------------------------------
# Approval / resume helpers (used by the CLI and the paused demo)
# ---------------------------------------------------------------------------


def approve_in_dir(phase_dir: str | os.PathLike[str], approval_id: str, *, by: str, note: str = "", decline: bool = False) -> dict[str, Any]:
    directory = Path(phase_dir)
    store = ApprovalStore(directory / "approvals.json")
    approval = store.decline(approval_id, by=by, note=note) if decline else store.approve(approval_id, by=by, note=note)
    ledger = ReceiptLedger.load(directory / "receipt.jsonl")
    ledger.append_to_file(
        directory / "receipt.jsonl",
        {
            "ts": _utc_now(),
            "type": "approval_decision",
            "approval_id": approval.approval_id,
            "run_id": approval.run_id,
            "conversation_id": approval.conversation_id,
            "status": approval.status,
            "by": approval.decided_by,
            "note": approval.note,
        },
    )
    return approval.to_dict()


def resume_in_dir(
    phase_dir: str | os.PathLike[str],
    run_id: str,
    *,
    live: bool = False,
    dsn: str | None = None,
    quiet: bool = False,
    capture_inputs: bool = True,
    capture_outputs: bool = True,
) -> RunResult:
    directory = Path(phase_dir)
    meta = json.loads((directory / "checkpoints" / f"{run_id}.json").read_text(encoding="utf-8"))
    state = meta["state"]
    scenario = SCENARIO_BY_ID.get(str(state.get("scenario") or ""))
    if scenario is None:
        raise ValueError(f"scenario {state.get('scenario')!r} not found in the checkpoint")
    model_kind = str(meta.get("model_kind", "replay"))
    start_seq = sum(
        len(message.get("tool_calls") or [])
        for message in state.get("messages", [])
        if message.get("role") == "assistant"
    )
    toolbox = Toolbox(DemoStore.demo())
    model = build_model(model_kind, scenario, start_seq=start_seq)
    guard_config = GuardConfig(**(meta.get("guard_config") or {}))
    guard = Guard(
        toolbox,
        GuardState(
            task_text=state["task"],
            untrusted_chunks=list(state.get("untrusted_chunks", [])),
            executed_calls=set(state.get("executed_calls", [])),
            call_count=int(state.get("tool_calls", 0)),
        ),
        config=guard_config,
    )
    budget = Budget(**(meta.get("budget") or {})) if meta.get("budget") else None
    approvals = ApprovalStore(directory / "approvals.json")
    ledger = ReceiptLedger.load(directory / "receipt.jsonl")
    agent = Agent(
        model,
        toolbox,
        guard=guard,
        approvals=approvals,
        ledger=ledger,
        checkpoint_dir=directory / "checkpoints",
        budget=budget,
        max_turns=int(meta.get("max_turns", MAX_TURNS)),
        agent_name=str(meta.get("agent_name", "OpsGuard")),
    )
    resolved_dsn = resolve_dsn(dsn)
    if live:
        if not resolved_dsn:
            raise ValueError("--live-sentry needs a DSN: export SENTRY_DSN=... (or pass --dsn ...)")
        validate_dsn(resolved_dsn)
    sink = CaptureSink(directory / "envelopes.jsonl")
    tracing = Tracing(
        sink,
        live=live,
        dsn=resolved_dsn,
        environment=str(meta.get("environment", "demo-after")),
        capture_inputs=capture_inputs,
        capture_outputs=capture_outputs,
    ).start()
    try:
        result = agent.resume(run_id)
    finally:
        tracing.flush()
        ledger.save(directory / "receipt.jsonl")
    if not quiet:
        print(f"Resumed {run_id}: status={result.status} answer={result.answer!r}")
    # refresh the HTML report for this phase
    records = load_records(directory / "envelopes.jsonl")
    html_name = "replay.html"
    (directory / html_name).write_text(
        render_report_html(
            records,
            title=f"TraceGuard — {directory.name}",
            subtitle="Updated after resume",
            live=bool(live and resolved_dsn),
        ),
        encoding="utf-8",
    )
    return result


# ---------------------------------------------------------------------------
# argparse entry points
# ---------------------------------------------------------------------------


#: Exact span attributes each privacy flag controls.  The executed-tool
#: arguments are an input-side attribute (``gen_ai.tool.call.arguments``), but
#: the model's own tool-call arguments also appear inside ``gen_ai.output.messages``
#: (``tool_call`` parts), so neither flag alone removes every copy of them.
_INPUT_CONTENT_HELP = (
    "do not attach input-side content to spans: gen_ai.input.messages, "
    "gen_ai.system_instructions, gen_ai.tool.definitions and the executed tool's "
    "gen_ai.tool.call.arguments"
)
_OUTPUT_CONTENT_HELP = (
    "do not attach output-side content to spans: gen_ai.output.messages "
    "(assistant text and any tool-call arguments inside its tool_call parts) "
    "and gen_ai.tool.call.result"
)


def _add_capture_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--no-capture-inputs", action="store_true", help=_INPUT_CONTENT_HELP)
    parser.add_argument("--no-capture-outputs", action="store_true", help=_OUTPUT_CONTENT_HELP)


def _add_live_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--live-sentry", action="store_true", help="also send the traces to Sentry using SENTRY_DSN")
    parser.add_argument("--dsn", default=None, help="Sentry DSN (default: SENTRY_DSN environment variable)")
    parser.add_argument("--model", default="replay", choices=["replay", "openai"], help="model backend (default: replay)")
    parser.add_argument("--quiet", action="store_true", help="do not print the summary tables")
    _add_capture_flags(parser)


def build_parser(prog: str = "run_demo.py") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Run the TraceGuard before/after demo. Offline by default; add --live-sentry to send traces to Sentry.",
    )
    _add_live_flags(parser)
    parser.add_argument("--out", default=DEFAULT_OUT, help="output directory (default: runs/demo)")
    parser.add_argument("--pause-on-hold", action="store_true", help="stop at the first approval hold instead of auto-approving")
    return parser


def main(argv: list[str] | None = None, prog: str = "run_demo.py") -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "approve":
        parser = argparse.ArgumentParser(prog=f"{prog} approve", description="Approve a held tool call")
        parser.add_argument("phase_dir")
        parser.add_argument("approval_id")
        parser.add_argument("--by", required=True)
        parser.add_argument("--note", default="")
        args = parser.parse_args(argv[1:])
        approval = approve_in_dir(args.phase_dir, args.approval_id, by=args.by, note=args.note)
        print(f"Approved {approval['approval_id']} ({approval['tool']}) by {approval['decided_by']}")
        return 0
    if argv and argv[0] == "decline":
        parser = argparse.ArgumentParser(prog=f"{prog} decline", description="Decline a held tool call")
        parser.add_argument("phase_dir")
        parser.add_argument("approval_id")
        parser.add_argument("--by", required=True)
        parser.add_argument("--note", default="")
        args = parser.parse_args(argv[1:])
        approval = approve_in_dir(args.phase_dir, args.approval_id, by=args.by, note=args.note, decline=True)
        print(f"Declined {approval['approval_id']} ({approval['tool']}) by {approval['decided_by']}")
        return 0
    if argv and argv[0] == "resume":
        parser = argparse.ArgumentParser(prog=f"{prog} resume", description="Resume a paused run after a decision")
        parser.add_argument("phase_dir")
        parser.add_argument("--run-id", required=True)
        parser.add_argument("--live-sentry", action="store_true")
        parser.add_argument("--dsn", default=None)
        parser.add_argument("--quiet", action="store_true")
        _add_capture_flags(parser)
        args = parser.parse_args(argv[1:])
        try:
            result = resume_in_dir(
                args.phase_dir,
                args.run_id,
                live=args.live_sentry,
                dsn=args.dsn,
                quiet=args.quiet,
                capture_inputs=not args.no_capture_inputs,
                capture_outputs=not args.no_capture_outputs,
            )
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0 if result.status in ("completed", "stopped", "budget_exceeded", "declined") else 1
    parser = build_parser(prog)
    args = parser.parse_args(argv)
    try:
        run_demo(
            args.out,
            live=args.live_sentry,
            dsn=args.dsn,
            model_kind=args.model,
            pause_on_hold=args.pause_on_hold,
            quiet=args.quiet,
            capture_inputs=not args.no_capture_inputs,
            capture_outputs=not args.no_capture_outputs,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
