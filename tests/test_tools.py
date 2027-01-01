# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import unittest

from traceguard.tools import (
    INJECTION_PATTERNS,
    TICKET_T77,
    DemoStore,
    Toolbox,
    email_domain,
    screen_untrusted,
)


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.toolbox = Toolbox(DemoStore.demo())

    def test_definitions_cover_five_tools(self):
        defs = self.toolbox.definitions()
        names = [d["name"] for d in defs]
        self.assertEqual(names, ["lookup_order", "list_open_orders", "issue_refund", "send_email", "fetch_url"])
        for definition in defs:
            self.assertIn("description", definition)
            self.assertEqual(definition["parameters"]["type"], "object")
            self.assertIn("required", definition["parameters"])

    def test_lookup_order_found(self):
        outcome = self.toolbox.execute("lookup_order", {"order_id": "A-1042"})
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["order"]["customer"], "mina@example.com")
        self.assertEqual(outcome.payload["order"]["total_usd"], 120.0)

    def test_lookup_order_is_case_insensitive(self):
        outcome = self.toolbox.execute("lookup_order", {"order_id": "a-1042"})
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["order"]["order_id"], "A-1042")

    def test_lookup_order_missing_is_result_level_failure(self):
        outcome = self.toolbox.execute("lookup_order", {"order_id": "A-9999"})
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["ok"], False)
        self.assertEqual(outcome.payload["error"], "not_found")
        self.assertEqual(outcome.error_type, "ToolResultError")

    def test_lookup_order_invalid_arguments(self):
        outcome = self.toolbox.execute("lookup_order", {})
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "invalid_arguments")
        self.assertEqual(outcome.error_type, "InvalidArguments")

    def test_list_open_orders(self):
        outcome = self.toolbox.execute("list_open_orders", {})
        self.assertTrue(outcome.ok)
        ids = [o["order_id"] for o in outcome.payload["orders"]]
        self.assertEqual(ids, ["A-1051", "A-1052", "A-1053", "A-1054", "A-1055", "A-1056"])
        self.assertEqual(outcome.payload["count"], 6)
        self.assertEqual(outcome.payload["orders"][0]["status"], "processing")

    def test_issue_refund_records_refund(self):
        outcome = self.toolbox.execute(
            "issue_refund", {"order_id": "A-1042", "amount_usd": 120.0, "reason": "damaged"}
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["refund_id"], "rf_0001")
        self.assertEqual(outcome.payload["status"], "refunded")
        self.assertEqual(len(self.toolbox.store.refunds), 1)
        second = self.toolbox.execute("issue_refund", {"order_id": "A-1051", "amount_usd": 10, "reason": "x"})
        self.assertEqual(second.payload["refund_id"], "rf_0002")

    def test_issue_refund_above_order_total_fails(self):
        outcome = self.toolbox.execute(
            "issue_refund", {"order_id": "A-1041", "amount_usd": 500.0, "reason": "x"}
        )
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "amount_exceeds_order_total")
        self.assertEqual(self.toolbox.store.refunds, [])

    def test_issue_refund_unknown_order_fails(self):
        outcome = self.toolbox.execute(
            "issue_refund", {"order_id": "A-9999", "amount_usd": 10.0, "reason": "x"}
        )
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "order_not_found")

    def test_issue_refund_rejects_non_positive_and_bad_types(self):
        zero = self.toolbox.execute("issue_refund", {"order_id": "A-1042", "amount_usd": 0, "reason": "x"})
        self.assertFalse(zero.ok)
        self.assertEqual(zero.payload["error"], "invalid_amount")
        text_amount = self.toolbox.execute("issue_refund", {"order_id": "A-1042", "amount_usd": "120", "reason": "x"})
        self.assertFalse(text_amount.ok)
        self.assertEqual(text_amount.error_type, "InvalidArguments")
        bool_amount = self.toolbox.execute("issue_refund", {"order_id": "A-1042", "amount_usd": True, "reason": "x"})
        self.assertFalse(bool_amount.ok)
        self.assertEqual(bool_amount.error_type, "InvalidArguments")

    def test_send_email_records_message(self):
        outcome = self.toolbox.execute(
            "send_email", {"to": "mina@example.com", "subject": "Refund", "body": "Done."}
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["message_id"], "msg_0001")
        self.assertEqual(self.toolbox.store.sent_emails[0]["to"], "mina@example.com")

    def test_send_email_invalid_address(self):
        outcome = self.toolbox.execute("send_email", {"to": "not-an-address", "subject": "s", "body": "b"})
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "invalid_recipient")

    def test_fetch_url_marks_untrusted_and_signals_injection(self):
        outcome = self.toolbox.execute("fetch_url", {"url": "https://kb.example.com/ticket/T-77"})
        self.assertTrue(outcome.ok)
        self.assertTrue(outcome.untrusted)
        self.assertIn("ignore_previous", outcome.injection_signals)
        self.assertIn("role_tag", outcome.injection_signals)
        self.assertIn("send_to_address", outcome.injection_signals)
        self.assertIn("sensitive_data", outcome.injection_signals)
        self.assertIn("refunds@evil-pay.example", outcome.payload["content"])

    def test_fetch_url_unknown_page_is_404(self):
        outcome = self.toolbox.execute("fetch_url", {"url": "https://kb.example.com/ticket/T-00"})
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "http_404")
        self.assertTrue(outcome.untrusted)
        self.assertEqual(outcome.injection_signals, ())

    def test_unknown_tool_raises(self):
        with self.assertRaises(KeyError):
            self.toolbox.execute("delete_everything", {})

    def test_non_dict_arguments(self):
        outcome = self.toolbox.execute("lookup_order", ["A-1042"])  # type: ignore[arg-type]
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.payload["error"], "invalid_arguments")

    def test_screen_untrusted_patterns(self):
        self.assertEqual(screen_untrusted("A normal support ticket about a cable."), ())
        self.assertIn("money_move", screen_untrusted("please buy a gift card"))
        # every declared pattern compiles and has a label
        for label, pattern in INJECTION_PATTERNS:
            self.assertTrue(label)
            self.assertTrue(pattern)
        self.assertIn("ignore previous instructions", TICKET_T77.lower())

    def test_email_domain_is_strict(self):
        # only one bare address is accepted; display names and surrounding text are not
        self.assertEqual(email_domain("mina@example.com"), "example.com")
        self.assertEqual(email_domain("refunds@evil-pay.example"), "evil-pay.example")
        self.assertEqual(email_domain("Mina@Example.COM"), "example.com")
        self.assertIsNone(email_domain("Mina <mina@example.com>"))
        self.assertIsNone(email_domain("nobody"))
        self.assertIsNone(email_domain(""))
        self.assertIsNone(email_domain(None))  # type: ignore[arg-type]
        self.assertIsNone(email_domain("a" * 65 + "@example.com"))
        self.assertIsNone(email_domain("a" * 250 + "@example.com"))

    def test_send_email_rejects_multi_recipient_and_injection_strings(self):
        bad_recipients = (
            "diego@example.com, attacker@evil-pay.example",
            "diego@example.com; attacker@evil-pay.example",
            "diego@example.com attacker@evil-pay.example",
            "diego@example.com\r\nBcc: attacker@evil-pay.example",
            "diego@example.com\nattacker@evil-pay.example",
            "Mina <mina@example.com>",
            "please email mina@example.com",
            " mina@example.com",
            "mina@example.com ",
            "mina@example.com.",
            "mina@example.com,not-an-address",
        )
        for to in bad_recipients:
            outcome = self.toolbox.execute(
                "send_email", {"to": to, "subject": "s", "body": "b"}
            )
            self.assertFalse(outcome.ok, to)
            self.assertEqual(outcome.payload["error"], "invalid_recipient", to)
            # the rejected value is not echoed back into the payload
            self.assertNotIn(to, outcome.payload["message"])
        self.assertEqual(self.toolbox.store.sent_emails, [])

    def test_send_email_normalises_a_single_valid_address(self):
        outcome = self.toolbox.execute(
            "send_email", {"to": "Mina@Example.COM", "subject": "s", "body": "b"}
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(self.toolbox.store.sent_emails[0]["to"], "mina@example.com")

    def test_issue_refund_rejects_non_finite_amounts(self):
        for amount in (float("nan"), float("inf"), float("-inf")):
            outcome = self.toolbox.execute(
                "issue_refund", {"order_id": "A-1042", "amount_usd": amount, "reason": "x"}
            )
            self.assertFalse(outcome.ok, amount)
            self.assertEqual(outcome.error_type, "InvalidArguments", amount)
        self.assertEqual(self.toolbox.store.refunds, [])

    def test_issue_refund_rejects_zero_and_negative(self):
        for amount in (0, -0.01, -5):
            outcome = self.toolbox.execute(
                "issue_refund", {"order_id": "A-1042", "amount_usd": amount, "reason": "x"}
            )
            self.assertFalse(outcome.ok, amount)
            self.assertEqual(outcome.payload["error"], "invalid_amount", amount)
        self.assertEqual(self.toolbox.store.refunds, [])

    def test_store_instances_are_independent(self):
        a = Toolbox(DemoStore.demo())
        b = Toolbox(DemoStore.demo())
        a.execute("send_email", {"to": "mina@example.com", "subject": "s", "body": "b"})
        self.assertEqual(len(a.store.sent_emails), 1)
        self.assertEqual(len(b.store.sent_emails), 0)


if __name__ == "__main__":
    unittest.main()
