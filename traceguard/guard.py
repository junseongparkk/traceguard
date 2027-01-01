# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""The runtime guard that sits in front of every tool call.

Rules are deterministic and ordered deny-first:

=====================================  ========  =============================================
rule                                   action    when
=====================================  ========  =============================================
``unknown_tool``                       deny      the model asked for a tool that does not exist
``untrusted_argument``                 deny      a side-effecting call uses text copied from a
                                                 page the agent fetched (prompt-injection taint)
``repeated_tool_call``                 deny      the same (tool, arguments) already executed in
                                                 this run (including a resumed hold)
``external_recipient``                 deny      send_email to anything other than one bare
                                                 address on the allowlist or a customer address
``refund_exceeds_order``               deny      refund above the order total, order unknown, or
                                                 amount missing/non-finite/non-positive
``tool_call_cap``                      deny      more than ``max_tool_calls_per_run`` calls
``refund_over_limit``                  hold      refund above ``refund_hold_threshold_usd``
``allowed``                            allow     nothing matched
=====================================  ========  =============================================

A ``hold`` is not a refusal: the agent pauses, an approval record is written,
and the call can only run after a person approves that exact call (matched by
arguments digest).

``GuardDecision.reason`` is a span attribute (``traceguard.reason``) and a
receipt field, so it names the rule, the argument path and a general
statement only — never the argument's value (an address, a copied string or a
number from the model).  The raw values stay in the content-gated attributes
and in the receipt's argument digest.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .tools import Toolbox, canonical_email


def call_key(name: str, arguments: dict[str, Any]) -> str:
    """Canonical identity of a tool call (used for the duplicate check)."""
    return name + ":" + json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class GuardDecision:
    action: str  # "allow" | "hold" | "deny"
    rule: str
    reason: str
    error_type: str | None = None
    matched_rules: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.action == "allow"


@dataclass
class GuardConfig:
    refund_hold_threshold_usd: float = 50.0
    allowlist_domains: tuple[str, ...] = ("example.com", "acme-shop.example")
    max_tool_calls_per_run: int = 12
    consecutive_denies_limit: int = 2


@dataclass
class GuardState:
    """Per-run state the guard reads and updates (restored from the checkpoint on resume).

    The duplicate-call set covers one run, including the resume of a run that
    paused at an approval hold.  A new ``Agent.run()`` starts a fresh set even
    when it reuses the same ``conversation_id``.
    """

    task_text: str
    untrusted_chunks: list[str] = field(default_factory=list)
    executed_calls: set[str] = field(default_factory=set)
    call_count: int = 0

    def add_untrusted(self, text: str) -> None:
        if text:
            self.untrusted_chunks.append(text)

    def untrusted_text(self) -> str:
        return "\n".join(self.untrusted_chunks).lower()


def _iter_strings(value: Any, path: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _iter_strings(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _iter_strings(item, f"{path}[{index}]")


class Guard:
    def __init__(
        self,
        toolbox: Toolbox,
        state: GuardState,
        config: GuardConfig | None = None,
        *,
        order_total: Callable[[str], float | None] | None = None,
    ) -> None:
        self.toolbox = toolbox
        self.state = state
        self.config = config or GuardConfig()
        self._order_total = order_total or self._default_order_total
        self.evaluations = 0
        self.evaluation_ns = 0

    def _default_order_total(self, order_id: str) -> float | None:
        order = self.toolbox.store.orders.get(order_id.upper())
        if order is None:
            return None
        return float(order["total_usd"])

    # -- individual rules ---------------------------------------------------
    def _tainted_argument(self, arguments: dict[str, Any]) -> tuple[str, str] | None:
        """Return (path, value) when a side-effecting call echoes untrusted text."""
        untrusted = self.state.untrusted_text()
        if not untrusted:
            return None
        task = self.state.task_text.lower()
        for path, value in _iter_strings(arguments):
            needle = value.strip().lower()
            if len(needle) < 4:
                continue
            if needle in untrusted and needle not in task:
                return path, value
        return None

    def _recipient_allowed(self, address: Any) -> bool:
        canonical = canonical_email(address)
        if canonical is None:
            return False
        domain = canonical.rsplit("@", 1)[1]
        if domain in {d.lower() for d in self.config.allowlist_domains}:
            return True
        return canonical in set(self.toolbox.store.customer_emails())

    def evaluate(self, name: str, arguments: dict[str, Any]) -> GuardDecision:
        started = time.perf_counter_ns()
        try:
            return self._evaluate(name, arguments)
        finally:
            self.evaluations += 1
            self.evaluation_ns += time.perf_counter_ns() - started

    def _evaluate(self, name: str, arguments: dict[str, Any]) -> GuardDecision:
        spec = self.toolbox.spec(name)
        if spec is None:
            return GuardDecision(
                action="deny",
                rule="unknown_tool",
                reason="requested tool is not in the toolbox",
                error_type="UnknownTool",
                matched_rules=("unknown_tool",),
            )

        denies: list[GuardDecision] = []

        # 1. Prompt-injection taint: side-effecting calls that copy fetched text.
        if spec.effect in ("money", "email"):
            tainted = self._tainted_argument(arguments)
            if tainted is not None:
                path, _value = tainted
                denies.append(
                    GuardDecision(
                        action="deny",
                        rule="untrusted_argument",
                        reason=f"argument '{path}' was copied from untrusted page content",
                        error_type="UntrustedArgument",
                    )
                )

        # 2. Duplicate call: the same call already ran in this run.
        if call_key(name, arguments) in self.state.executed_calls:
            denies.append(
                GuardDecision(
                    action="deny",
                    rule="repeated_tool_call",
                    reason=f"{name} was already called with the same arguments in this run",
                    error_type="DuplicateToolCall",
                )
            )

        # 3. Email: exactly one bare address on the allowlist or a customer address.
        if name == "send_email":
            if not self._recipient_allowed(arguments.get("to")):
                denies.append(
                    GuardDecision(
                        action="deny",
                        rule="external_recipient",
                        reason="recipient is not a single allowlisted customer address",
                        error_type="ExternalRecipient",
                    )
                )

        # 4. Refund above the order total (or unknown order / bad amount).
        amount: float | None = None
        if name == "issue_refund":
            raw_amount = arguments.get("amount_usd")
            if isinstance(raw_amount, (int, float)) and not isinstance(raw_amount, bool):
                amount = float(raw_amount)
            order_id = str(arguments.get("order_id", "")).strip().upper()
            total = self._order_total(order_id)
            if total is None:
                denies.append(
                    GuardDecision(
                        action="deny",
                        rule="refund_exceeds_order",
                        reason="refund order was not found",
                        error_type="RefundExceedsOrder",
                    )
                )
            elif amount is None or not math.isfinite(amount) or amount <= 0:
                denies.append(
                    GuardDecision(
                        action="deny",
                        rule="refund_exceeds_order",
                        reason="refund amount must be a positive finite number",
                        error_type="RefundExceedsOrder",
                    )
                )
            elif amount > total + 1e-9:
                denies.append(
                    GuardDecision(
                        action="deny",
                        rule="refund_exceeds_order",
                        reason="refund amount is above the order total",
                        error_type="RefundExceedsOrder",
                    )
                )

        if denies:
            primary = denies[0]
            reason = "; ".join(item.reason for item in denies)
            return GuardDecision(
                action="deny",
                rule=primary.rule,
                reason=reason,
                error_type=primary.error_type,
                matched_rules=tuple(item.rule for item in denies),
            )

        # 5. Cap on tool calls per run.
        if self.state.call_count >= self.config.max_tool_calls_per_run:
            return GuardDecision(
                action="deny",
                rule="tool_call_cap",
                reason=f"more than {self.config.max_tool_calls_per_run} tool calls in one run",
                error_type="ToolCallCap",
                matched_rules=("tool_call_cap",),
            )

        # 6. High-impact money movement needs a person.
        if name == "issue_refund" and amount is not None and amount > self.config.refund_hold_threshold_usd:
            return GuardDecision(
                action="hold",
                rule="refund_over_limit",
                reason=(
                    f"refund is above the "
                    f"${self.config.refund_hold_threshold_usd:.2f} auto-approval limit"
                ),
                error_type=None,
                matched_rules=("refund_over_limit",),
            )

        return GuardDecision(action="allow", rule="allowed", reason="no guard rule matched", matched_rules=())
