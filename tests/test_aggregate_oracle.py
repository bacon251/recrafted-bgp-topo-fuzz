import json
from pathlib import Path
import unittest

from bgptopofuzz.aggregate_oracle import aggregate_community_rule
from bgptopofuzz.model import compile_experiment

ROOT = Path(__file__).resolve().parents[1]
AGGREGATE = "203.0.113.0/24"
A = "203.0.113.0/25"
B = "203.0.113.128/25"


def path(prefix, communities, peer="10.0.12.1", raw=None):
    return {"prefix": prefix, "communities": communities, "peer": peer,
            "valid": True, "raw": raw or {}}


def aggregate(communities):
    return path(AGGREGATE, communities, peer=None,
                raw={"local": True, "aggregated": True, "aggregatorAs": 65020,
                     "aggregatorId": "10.255.0.20"})


def downstream(communities):
    return path(AGGREGATE, communities, peer="10.0.23.1")


class AggregateCommunityOracleTests(unittest.TestCase):
    def setUp(self):
        raw = json.loads((ROOT / "examples/aggregate-base.json").read_text(encoding="utf-8"))
        self.materialized = compile_experiment(raw)["materialized"]

    def state(self, actual, export=None):
        state = {
            "initial_rib": [path(A, ["65000:1"]), path(B, [])],
            "current_rib": [path(B, [])],
            "dut": aggregate(actual),
            "downstream": downstream(actual),
        }
        if export is not None:
            state["export"] = {"prefix": AGGREGATE, "communities": export}
        return state

    def evaluate(self, state):
        return aggregate_community_rule(self.materialized, AGGREGATE, state)

    def test_current_contributors_not_initial_snapshot_drive_expected(self):
        result = self.evaluate(self.state(["65000:1"], ["65000:1"]))
        self.assertEqual(result["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "AGGREGATE_COMMUNITY_UNION_MISMATCH")
        self.assertEqual(result["expected"], [])
        self.assertEqual(result["removal_witness"], ["65000:1"])
        self.assertEqual(result["actual"], {
            "dut": ["65000:1"], "downstream": ["65000:1"], "export": ["65000:1"]})
        self.assertEqual(result["coverage"], ["downstream", "dut", "export"])

    def test_normal_removal_and_other_values_are_not_case_specific(self):
        state = self.state([])
        result = self.evaluate(state)
        self.assertEqual(result["status"], "SATISFIED")
        self.assertEqual(result["coverage"], ["downstream", "dut"])
        state = self.state(["65000:2"])
        state["initial_rib"] = [path(A, ["65100:7"]), path(B, ["65000:2"])]
        state["current_rib"] = [path(B, ["65000:2"])]
        result = self.evaluate(state)
        self.assertEqual(result["status"], "SATISFIED")
        self.assertEqual(result["expected"], ["65000:2"])
        self.assertEqual(result["removal_witness"], ["65100:7"])

    def test_wire_mismatch_is_not_hidden_by_correct_rib(self):
        result = self.evaluate(self.state([], ["65000:1"]))
        self.assertEqual(result["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "AGGREGATE_COMMUNITY_PROPAGATION_MISMATCH")
        self.assertEqual(result["mismatches"], ["export"])

    def test_no_removal_witness_is_not_a_pass(self):
        state = self.state(["65000:1"])
        state["current_rib"] = [path(A, ["65000:1"]), path(B, [])]
        result = self.evaluate(state)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertIn("removal witness", result["reason"])

    def test_invalid_ambiguous_or_unobserved_contributors_fail_closed(self):
        mutations = []
        def history(state):
            state["current_rib"] = [path(B, [], raw={"history": True})]
        mutations.append(history)
        def wrong_peer(state):
            state["current_rib"] = [path(B, [], peer="10.0.99.1")]
        mutations.append(wrong_peer)
        def missing_view(state):
            state["current_rib"] = [path(B, None)]
        mutations.append(missing_view)
        def llgr(state):
            state["current_rib"] = [path(B, ["llgr-stale"])]
        mutations.append(llgr)
        def extra(state):
            state["current_rib"].append(path("203.0.113.64/26", ["65000:3"]))
        mutations.append(extra)
        def ambiguous(state):
            state["current_rib"].append(path(B, ["65000:3"]))
        mutations.append(ambiguous)
        for mutate in mutations:
            with self.subTest(mutate=mutate.__name__):
                state = self.state([])
                mutate(state)
                result = self.evaluate(state)
                self.assertEqual(result["status"], "INCOMPLETE")

    def test_local_aggregate_and_downstream_identity_are_required(self):
        state = self.state([])
        state["dut"]["raw"]["aggregatorAs"] = 65099
        self.assertEqual(self.evaluate(state)["status"], "INCOMPLETE")
        state = self.state([])
        state["downstream"]["peer"] = "10.0.99.1"
        self.assertEqual(self.evaluate(state)["status"], "INCOMPLETE")
        state = self.state([])
        del state["downstream"]
        self.assertEqual(self.evaluate(state)["status"], "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
