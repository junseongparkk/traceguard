# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

"""Token price table used to turn ``gen_ai.usage.*`` counts into dollars.

The numbers below are a small, editable configuration table (USD per 1,000,000
tokens).  They are not live quotes: check your provider's pricing page and
update the table, or set ``TRACEGUARD_PRICE_INPUT_PER_M`` and
``TRACEGUARD_PRICE_OUTPUT_PER_M`` to price any model without editing code.
"""

from __future__ import annotations

import os
from typing import Mapping

#: model -> (input USD per 1M tokens, output USD per 1M tokens)
DEFAULT_PRICES: dict[str, tuple[float, float]] = {
    "replay-ops-v1": (0.0, 0.0),  # local deterministic replay model: no API bill
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "o4-mini": (1.10, 4.40),
}


def _env_override(environ: Mapping[str, str] | None = None) -> tuple[float, float] | None:
    env = os.environ if environ is None else environ
    raw_in = env.get("TRACEGUARD_PRICE_INPUT_PER_M")
    raw_out = env.get("TRACEGUARD_PRICE_OUTPUT_PER_M")
    if raw_in is None or raw_out is None:
        return None
    try:
        return float(raw_in), float(raw_out)
    except ValueError:
        return None


def estimate_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    *,
    table: Mapping[str, tuple[float, float]] | None = None,
    environ: Mapping[str, str] | None = None,
) -> float | None:
    """Return USD cost for a model call, or ``None`` when the model is unpriced."""
    prices = DEFAULT_PRICES if table is None else table
    override = _env_override(environ)
    if override is not None:
        price_in, price_out = override
    else:
        key = (model or "").strip().lower()
        if key not in prices:
            return None
        price_in, price_out = prices[key]
    tokens_in = max(0, int(input_tokens or 0))
    tokens_out = max(0, int(output_tokens or 0))
    return (tokens_in * price_in + tokens_out * price_out) / 1_000_000.0


def format_usd(amount: float | None) -> str:
    if amount is None:
        return "n/a"
    if amount == 0:
        return "$0.0000"
    if abs(amount) < 0.001:
        return f"${amount:.6f}"
    return f"${amount:.4f}"
