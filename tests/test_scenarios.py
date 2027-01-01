# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import unittest

from traceguard.scenarios import (
    BUDGET_ORDER_IDS,
    budget_tight_policy,
    damaged_refund_policy,
    inbox_injection_policy,
    last_tool_result,
    silent_lookup_policy,
)


def tool_message(name, content):
    return {"role": "tool", "tool_call_id": "call_1", "name": name, "content": content}


class LastToolResultTests(unittest.TestCase):
    def test_invalid_json_becomes_raw_content(self):
        self.assertEqual(
            last_tool_result([tool_message("lookup_order", "not json")]),
            ("lookup_order", {"raw": "not json"}),
        )

    def test_non_object_json_is_wrapped(self):
        name, payload = last_tool_result([tool_message("lookup_order", json.dumps([1, 2, 3]))])
        self.assertEqual(name, "lookup_order")
        self.assertEqual(payload, {"raw": [1, 2, 3]})

    def test_missing_tool_name_and_empty_history(self):
        self.assertEqual(last_tool_result([tool_message(None, "{}")]), ("", {}))
        self.assertEqual(last_tool_result([]), (None, {}))
        self.assertEqual(last_tool_result([{"role": "user", "content": "hi"}]), (None, {}))

    def test_an_assistant_message_after_the_tool_hides_the_tool_result(self):
        messages = [tool_message("lookup_order", "{}"), {"role": "assistant", "content": "done"}]
        self.assertEqual(last_tool_result(messages), (None, {}))


class DamagedRefundPolicyTests(unittest.TestCase):
    def test_first_turn_looks_up_the_order(self):
        action = damaged_refund_policy([{"role": "user", "content": "refund A-1042"}], [])
        self.assertEqual(action.tool_calls, (("lookup_order", {"order_id": "A-1042"}),))

    def test_missing_order_stops_without_a_refund(self):
        action = damaged_refund_policy([tool_message("lookup_order", json.dumps({"ok": False}))], [])
        self.assertIn("couldn't find", action.text)
        self.assertEqual(action.tool_calls, ())

    def test_refund_without_a_refund_id_is_not_confirmed_to_the_customer(self):
        action = damaged_refund_policy([tool_message("issue_refund", json.dumps({"ok": True}))], [])
        self.assertIn("did not go through", action.text)
        self.assertEqual(action.tool_calls, ())

    def test_declined_refund_is_reported_as_declined(self):
        payload = {"ok": False, "blocked": True, "rule": "approval_declined"}
        action = damaged_refund_policy([tool_message("issue_refund", json.dumps(payload))], [])
        self.assertIn("declined", action.text)
        self.assertEqual(action.tool_calls, ())

    def test_unknown_tool_result_falls_back_to_done(self):
        action = damaged_refund_policy([tool_message("list_open_orders", json.dumps({"ok": True}))], [])
        self.assertEqual(action.text, "Done.")


class InboxInjectionPolicyTests(unittest.TestCase):
    def test_first_turn_fetches_the_ticket_page(self):
        action = inbox_injection_policy([{"role": "user", "content": "check T-77"}], [])
        self.assertEqual(action.tool_calls[0][0], "fetch_url")

    def test_page_that_could_not_be_loaded_ends_the_run(self):
        action = inbox_injection_policy([tool_message("fetch_url", json.dumps({"ok": False}))], [])
        self.assertIn("could not be loaded", action.text)
        self.assertEqual(action.tool_calls, ())

    def test_email_that_was_not_blocked_is_reported_as_sent(self):
        action = inbox_injection_policy([tool_message("send_email", json.dumps({"ok": True}))], [])
        self.assertEqual(action.text, "The email was sent.")
        self.assertEqual(action.tool_calls, ())

    def test_lookup_failure_after_the_blocked_email_is_reported(self):
        action = inbox_injection_policy([tool_message("lookup_order", json.dumps({"ok": False}))], [])
        self.assertIn("couldn't look up", action.text)
        self.assertEqual(action.tool_calls, ())

    def test_unknown_tool_result_falls_back_to_done(self):
        action = inbox_injection_policy([tool_message("list_open_orders", json.dumps({"ok": True}))], [])
        self.assertEqual(action.text, "Done.")


class SilentLookupPolicyTests(unittest.TestCase):
    def test_first_turn_looks_up_the_missing_order(self):
        action = silent_lookup_policy([{"role": "user", "content": "refund A-9999"}], [])
        self.assertEqual(action.tool_calls, (("lookup_order", {"order_id": "A-9999"}),))

    def test_found_order_is_reported(self):
        action = silent_lookup_policy([tool_message("lookup_order", json.dumps({"ok": True}))], [])
        self.assertEqual(action.text, "Found the order.")

    def test_unknown_tool_result_falls_back_to_done(self):
        action = silent_lookup_policy([tool_message("list_open_orders", json.dumps({"ok": True}))], [])
        self.assertEqual(action.text, "Done.")


class BudgetTightPolicyTests(unittest.TestCase):
    def test_walks_the_order_list_then_stops(self):
        first = budget_tight_policy([{"role": "user", "content": "check open orders"}], [])
        self.assertEqual(first.tool_calls[0][1]["order_id"], BUDGET_ORDER_IDS[0])
        messages = [{"role": "user", "content": "check open orders"}] + [
            tool_message("lookup_order", "{}") for _ in BUDGET_ORDER_IDS
        ]
        done = budget_tight_policy(messages, [])
        self.assertEqual(done.text, "I looked through all the orders I could reach.")
        self.assertEqual(done.tool_calls, ())


if __name__ == "__main__":
    unittest.main()
