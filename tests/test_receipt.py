# SPDX-FileCopyrightText: 2026 Junseong Park
#
# SPDX-License-Identifier: MIT

import json
import unittest

from traceguard.receipt import GENESIS_HASH, ReceiptLedger, canonical_json, compute_hash
from tests.support import TempDirCase


class ReceiptTests(TempDirCase):
    def _ledger(self) -> ReceiptLedger:
        ledger = ReceiptLedger()
        ledger.append({"type": "guard_decision", "tool": "lookup_order", "decision": "allow", "rule": "allowed"})
        ledger.append({"type": "guard_decision", "tool": "issue_refund", "decision": "hold", "rule": "refund_over_limit"})
        ledger.append({"type": "approval_decision", "approval_id": "apl_1", "status": "approved", "by": "R"})
        ledger.append({"type": "tool_execution", "tool": "issue_refund", "approval_id": "apl_1", "result_ok": True})
        return ledger

    def test_first_entry_links_to_genesis(self):
        ledger = self._ledger()
        self.assertEqual(ledger.entries[0]["prev_hash"], GENESIS_HASH)
        self.assertEqual([e["seq"] for e in ledger.entries], [1, 2, 3, 4])

    def test_chain_links_previous_hash(self):
        ledger = self._ledger()
        for prev, current in zip(ledger.entries, ledger.entries[1:]):
            self.assertEqual(current["prev_hash"], prev["hash"])

    def test_verify_passes(self):
        ok, message = self._ledger().verify()
        self.assertTrue(ok)
        self.assertIn("4 entries", message)

    def test_empty_ledger_verifies(self):
        ok, message = ReceiptLedger().verify()
        self.assertTrue(ok)
        self.assertIn("0 entries", message)

    def test_tampering_content_breaks_chain_at_that_entry(self):
        ledger = self._ledger()
        ledger.entries[1]["decision"] = "allow"
        ok, message = ledger.verify()
        self.assertFalse(ok)
        self.assertIn("entry 2", message)

    def test_tampering_prev_hash_breaks_chain_at_that_entry(self):
        ledger = self._ledger()
        ledger.entries[1]["prev_hash"] = "a" * 64
        ok, message = ledger.verify()
        self.assertFalse(ok)
        self.assertEqual(message, "entry 2: prev_hash does not match entry 1")

    def test_tampering_hash_breaks_chain(self):
        ledger = self._ledger()
        ledger.entries[2]["hash"] = "f" * 64
        ok, message = ledger.verify()
        self.assertFalse(ok)
        self.assertIn("entry 3", message)

    def test_removing_an_entry_breaks_the_chain(self):
        ledger = self._ledger()
        del ledger.entries[1]
        ok, message = ledger.verify()
        self.assertFalse(ok)

    def test_reordering_entries_breaks_the_chain(self):
        ledger = self._ledger()
        ledger.entries[1], ledger.entries[2] = ledger.entries[2], ledger.entries[1]
        ok, _ = ledger.verify()
        self.assertFalse(ok)

    def test_append_rejects_reserved_fields(self):
        ledger = ReceiptLedger()
        for field in ("seq", "hash", "prev_hash"):
            with self.assertRaises(ValueError):
                ledger.append({field: 1, "type": "x"})

    def test_hash_is_independent_of_key_order(self):
        a = {"type": "x", "tool": "t", "n": 1}
        b = {"n": 1, "tool": "t", "type": "x"}
        self.assertEqual(canonical_json(a), canonical_json(b))
        self.assertEqual(compute_hash(GENESIS_HASH, a), compute_hash(GENESIS_HASH, b))

    def test_save_and_load_roundtrip(self):
        ledger = self._ledger()
        path = self.tmp / "receipt.jsonl"
        ledger.save(path)
        loaded = ReceiptLedger.load(path)
        self.assertEqual(len(loaded.entries), 4)
        self.assertTrue(loaded.verify()[0])

    def test_load_missing_file_is_empty(self):
        loaded = ReceiptLedger.load(self.tmp / "missing.jsonl")
        self.assertEqual(loaded.entries, [])

    def test_append_to_file_keeps_memory_and_disk_in_sync(self):
        path = self.tmp / "receipt.jsonl"
        ledger = ReceiptLedger()
        ledger.append_to_file(path, {"type": "a"})
        entry = ledger.append_to_file(path, {"type": "b"})
        self.assertEqual(entry["seq"], 2)
        lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[1]["hash"], entry["hash"])
        self.assertTrue(ReceiptLedger.load(path).verify()[0])

    def test_changing_a_record_changes_the_hash(self):
        base = {"type": "guard_decision", "decision": "allow"}
        changed = {"type": "guard_decision", "decision": "deny"}
        self.assertNotEqual(compute_hash(GENESIS_HASH, base), compute_hash(GENESIS_HASH, changed))

    def test_a_path_bound_ledger_writes_each_entry_immediately(self):
        path = self.tmp / "durable.jsonl"
        ledger = ReceiptLedger(path=path)
        ledger.append({"type": "guard_decision", "tool": "lookup_order", "decision": "allow"})
        # no save() call: the entry is already on disk, one line per record
        lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0], ledger.entries[0])
        ledger.append({"type": "tool_execution", "tool": "lookup_order", "result_ok": True})
        self.assertEqual(len(path.read_text().splitlines()), 2)
        on_disk = ReceiptLedger.load(path)
        self.assertTrue(on_disk.verify()[0])
        self.assertEqual(on_disk.path, path)
        # a ledger loaded from the file keeps appending to the same file
        on_disk.append({"type": "guard_decision", "tool": "list_open_orders", "decision": "deny"})
        self.assertEqual(len(path.read_text().splitlines()), 3)
        self.assertTrue(ReceiptLedger.load(path).verify()[0])

    def test_append_to_file_on_the_bound_path_writes_once(self):
        path = self.tmp / "bound.jsonl"
        ledger = ReceiptLedger(path=path)
        ledger.append_to_file(path, {"type": "a"})
        ledger.append({"type": "b"})
        lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual([entry["type"] for entry in lines], ["a", "b"])
        self.assertEqual(len(ledger.entries), 2)


if __name__ == "__main__":
    unittest.main()
