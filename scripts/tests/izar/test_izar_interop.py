import time
import unittest
from unittest.mock import patch

import izar_interop as check


class InteropTest(unittest.TestCase):
    def test_unique_owners(self):
        self.assertEqual(check.assignments("1,3-5"), {1, 3, 4, 5})
        with self.assertRaises(ValueError):
            check.assignments("5-4")

    def test_selected_committee_concatenation(self):
        committees = {0: [7, 9], 1: [81], 2: [11, 41, 17]}
        vote = {"committee_bits": "0x05", "aggregation_bits": "0x32", "signature": ["a", "b"]}
        self.assertEqual(check.signers(vote, committees), {9, 17})
        vote["aggregation_bits"] = "0x12"
        with self.assertRaises(ValueError):
            check.signers(vote, committees)
        vote["aggregation_bits"] = "0x3a"
        with self.assertRaises(ValueError):
            check.signers(vote, committees)

    def test_inclusion_after_restart_requires_a_fresh_vote(self):
        def vote(slot):
            return {"data": {"slot": str(slot)}, "committee_bits": "0x01",
                    "aggregation_bits": "0x03", "signature": ["a"]}

        block = {"body": {"attestations": [vote(9), vote(10)]}}
        cache = {9: {0: [21]}, 10: {0: [42]}}
        self.assertEqual(check.voters(["a"], block, cache, 10), {42})

    def test_historical_committee_falls_back_to_archive_only_on_missing_state(self):
        missing = check.HTTPError("http://node/", 404, "Not Found", {}, None)
        nodes = ["pruned", "archive"]
        rows = [{"slot": "1", "index": "0", "validators": ["12"]}]
        with patch.object(check, "get", side_effect=[missing, rows]) as read:
            self.assertEqual(check.committees_at(nodes, 1), rows)
            read.assert_called_with("archive", "beacon/states/1/committees?slot=1")
        with patch.object(check, "get", side_effect=missing):
            with self.assertRaises(ConnectionError):
                check.committees_at(nodes, 1)
        failed = check.HTTPError("http://node/", 500, "Internal Error", {}, None)
        with patch.object(check, "get", side_effect=[failed, rows]):
            with self.assertRaises(check.HTTPError):
                check.committees_at(nodes, 1)

    def test_only_unanimous_misses_are_skipped(self):
        missing = check.HTTPError("http://node/", 404, "Not Found", {}, None)
        header = {"canonical": True, "root": "0xaa"}
        with patch.object(check, "get", side_effect=[missing, missing]):
            self.assertIsNone(check.canonical_block(["a", "b"], 10))
        for responses in ([missing, header], [header, missing]):
            with patch.object(check, "get", side_effect=responses):
                with self.assertRaises(ConnectionError):
                    check.canonical_block(["a", "b"], 10)
        with patch.object(check, "get", side_effect=[header, dict(header, root="0xbb")]):
            with self.assertRaises(ValueError):
                check.canonical_block(["a", "b"], 10)

    def test_exact_izar_request_fields(self):
        fields = {name: [] for name in check.REQUESTS}
        header = {"canonical": True, "root": "0xab"}
        message = {"slot": "10", "body": {"parent_execution_requests": fields}}
        block = {"version": "izar", "data": {"message": message}}
        with patch.object(check, "get", return_value=header), patch.object(check, "request", return_value=block):
            self.assertEqual(check.canonical_block(["a", "b"], 10), message)
            fields.update(voluntary_exits=[], sweep_thresholds=[])
            with self.assertRaises(ValueError):
                check.canonical_block(["a", "b"], 10)

    def test_disagreeing_finality_fails(self):
        nodes = ["lighthouse", "teku"]
        with patch.object(check, "finality", side_effect=[(3, "a"), (4, "b")]):
            self.assertIsNone(check.common_checkpoint(nodes, 0))
        with patch.object(check, "finality", side_effect=[(3, "a"), (3, "b")]):
            with self.assertRaises(ValueError):
                check.common_checkpoint(nodes, 0)
        with patch.object(check, "finality", return_value=(4, "c")):
            self.assertIsNone(check.common_checkpoint(nodes, 4))
            self.assertEqual(check.common_checkpoint(nodes, 3), (4, "c"))

    def test_delayed_requests(self):
        requests = {
            "withdrawals": [{"amount": "1"}],
            "consolidations": [{"source_pubkey": "a", "target_pubkey": "b"}],
        }
        block = {"body": {"parent_execution_requests": requests}}
        exit_block = {"body": {"parent_execution_requests": {
            "withdrawals": [{"amount": "0"}], "consolidations": [],
        }}}
        with patch.object(check, "get", return_value={"SHARD_COMMITTEE_PERIOD": "256"}), \
             patch.object(check, "common_checkpoint", return_value=(257, "root")), \
             patch.object(check, "canonical_block", side_effect=[block, exit_block]) as read:
            nodes = ["a", "b"]
            check.delayed_operations(nodes, 8, time.monotonic() + 1)
            self.assertEqual(read.call_count, 2)
            read.assert_called_with(nodes, 2049)


if __name__ == "__main__":
    unittest.main()
