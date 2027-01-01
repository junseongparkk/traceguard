# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import unittest

from traceguard.approvals import ApprovalError, ApprovalStore, arguments_digest
from tests.support import TempDirCase


class ApprovalTests(TempDirCase):
    def _store(self) -> ApprovalStore:
        return ApprovalStore(self.tmp / "approvals.json")

    def _create(self, store: ApprovalStore, args=None, run_id="run_1"):
        return store.create(
            run_id=run_id,
            conversation_id="conv_1",
            tool="issue_refund",
            arguments=args or {"order_id": "A-1042", "amount_usd": 120.0, "reason": "damaged"},
            rule="refund_over_limit",
            reason="refund $120.00 is above the $50.00 auto-approval limit",
            now="2026-12-27T08:00:00+00:00",
        )

    def test_digest_is_stable_and_key_order_independent(self):
        a = arguments_digest("issue_refund", {"order_id": "A-1042", "amount_usd": 120.0})
        b = arguments_digest("issue_refund", {"amount_usd": 120.0, "order_id": "A-1042"})
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)

    def test_digest_changes_with_arguments_or_tool(self):
        base = arguments_digest("issue_refund", {"order_id": "A-1042", "amount_usd": 120.0})
        self.assertNotEqual(base, arguments_digest("issue_refund", {"order_id": "A-1042", "amount_usd": 121.0}))
        self.assertNotEqual(base, arguments_digest("send_email", {"order_id": "A-1042", "amount_usd": 120.0}))

    def test_create_makes_a_pending_record_with_stable_id(self):
        store = self._store()
        first = self._create(store)
        self.assertEqual(first.status, "pending")
        self.assertTrue(first.approval_id.startswith("apl_"))
        self.assertEqual(first.created_at, "2026-12-27T08:00:00+00:00")
        self.assertEqual(first.arguments_digest, arguments_digest(first.tool, first.arguments))
        # same run + same call returns the same record instead of a duplicate
        second = self._create(store)
        self.assertEqual(first.approval_id, second.approval_id)
        self.assertEqual(len(store.all()), 1)

    def test_approve_sets_decider_and_note(self):
        store = self._store()
        record = self._create(store)
        approved = store.approve(record.approval_id, by="Demo Reviewer", note="checked photo", now="2026-12-27T09:00:00+00:00")
        self.assertEqual(approved.status, "approved")
        self.assertEqual(approved.decided_by, "Demo Reviewer")
        self.assertEqual(approved.note, "checked photo")
        self.assertEqual(approved.decided_at, "2026-12-27T09:00:00+00:00")

    def test_approve_twice_raises(self):
        store = self._store()
        record = self._create(store)
        store.approve(record.approval_id, by="R")
        with self.assertRaises(ApprovalError):
            store.approve(record.approval_id, by="R")

    def test_decline(self):
        store = self._store()
        record = self._create(store)
        declined = store.decline(record.approval_id, by="R", note="policy says no")
        self.assertEqual(declined.status, "declined")
        with self.assertRaises(ApprovalError):
            store.approve(record.approval_id, by="R")

    def test_approve_requires_a_name(self):
        store = self._store()
        record = self._create(store)
        with self.assertRaises(ApprovalError):
            store.approve(record.approval_id, by="   ")

    def test_unknown_id_raises(self):
        store = self._store()
        with self.assertRaises(ApprovalError):
            store.approve("apl_nope", by="R")
        self.assertIsNone(store.get("apl_nope"))

    def test_mark_executed_only_after_approval(self):
        store = self._store()
        record = self._create(store)
        with self.assertRaises(ApprovalError):
            store.mark_executed(record.approval_id)
        store.approve(record.approval_id, by="R")
        executed = store.mark_executed(record.approval_id, now="2026-12-27T10:00:00+00:00")
        self.assertEqual(executed.status, "executed")
        self.assertEqual(executed.executed_at, "2026-12-27T10:00:00+00:00")
        with self.assertRaises(ApprovalError):
            store.mark_executed(record.approval_id)

    def test_persists_and_reloads(self):
        store = self._store()
        record = self._create(store)
        store.approve(record.approval_id, by="R", note="ok")
        reloaded = ApprovalStore(self.tmp / "approvals.json")
        loaded = reloaded.require(record.approval_id)
        self.assertEqual(loaded.status, "approved")
        self.assertEqual(loaded.arguments, record.arguments)
        self.assertEqual(loaded.decided_by, "R")

    def test_list_pending(self):
        store = self._store()
        first = self._create(store)
        second = self._create(store, args={"order_id": "A-1051", "amount_usd": 64.0, "reason": "late"})
        store.approve(first.approval_id, by="R")
        pending = store.list_pending()
        self.assertEqual([p.approval_id for p in pending], [second.approval_id])

    def test_in_memory_store_without_path(self):
        store = ApprovalStore(None)
        record = self._create(store)
        store.approve(record.approval_id, by="R")
        self.assertEqual(store.require(record.approval_id).status, "approved")


if __name__ == "__main__":
    unittest.main()
