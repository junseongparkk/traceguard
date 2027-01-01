# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import unittest

from traceguard.pricing import DEFAULT_PRICES, estimate_cost, format_usd


class PricingTests(unittest.TestCase):
    def test_replay_model_is_free(self):
        self.assertEqual(estimate_cost("replay-ops-v1", 5000, 500), 0.0)

    def test_known_model_uses_table(self):
        cost = estimate_cost("gpt-4o-mini", 1000, 500)
        self.assertAlmostEqual(cost, (1000 * 0.15 + 500 * 0.60) / 1_000_000)

    def test_lookup_is_case_insensitive(self):
        self.assertEqual(estimate_cost("GPT-4O-MINI", 0, 1000), estimate_cost("gpt-4o-mini", 0, 1000))

    def test_unknown_model_returns_none(self):
        self.assertIsNone(estimate_cost("some-local-llama", 100, 100))

    def test_negative_counts_are_clamped(self):
        self.assertEqual(estimate_cost("gpt-4o-mini", -50, -10), 0.0)

    def test_env_override_prices_any_model(self):
        env = {"TRACEGUARD_PRICE_INPUT_PER_M": "1.0", "TRACEGUARD_PRICE_OUTPUT_PER_M": "2.0"}
        self.assertAlmostEqual(estimate_cost("whatever", 1_000_000, 1_000_000, environ=env), 3.0)
        # override wins over the table
        self.assertAlmostEqual(estimate_cost("gpt-4o-mini", 1_000_000, 0, environ=env), 1.0)

    def test_invalid_env_override_is_ignored(self):
        env = {"TRACEGUARD_PRICE_INPUT_PER_M": "abc", "TRACEGUARD_PRICE_OUTPUT_PER_M": "2.0"}
        self.assertAlmostEqual(estimate_cost("gpt-4o-mini", 1_000_000, 0, environ=env), 0.15)

    def test_single_env_var_is_not_enough(self):
        env = {"TRACEGUARD_PRICE_INPUT_PER_M": "1.0"}
        self.assertAlmostEqual(estimate_cost("gpt-4o-mini", 1_000_000, 0, environ=env), 0.15)

    def test_custom_table(self):
        self.assertEqual(estimate_cost("m", 1_000_000, 0, table={"m": (5.0, 7.0)}), 5.0)
        self.assertIsNone(estimate_cost("other", 1, 1, table={"m": (5.0, 7.0)}))

    def test_table_values_are_non_negative_numbers(self):
        for name, (price_in, price_out) in DEFAULT_PRICES.items():
            self.assertIsInstance(price_in, (int, float), name)
            self.assertIsInstance(price_out, (int, float), name)
            self.assertGreaterEqual(price_in, 0)
            self.assertGreaterEqual(price_out, 0)

    def test_format_usd(self):
        self.assertEqual(format_usd(None), "n/a")
        self.assertEqual(format_usd(0), "$0.0000")
        self.assertEqual(format_usd(0.0000004), "$0.000000")
        self.assertEqual(format_usd(0.00045), "$0.000450")
        self.assertEqual(format_usd(1.23456), "$1.2346")


if __name__ == "__main__":
    unittest.main()
