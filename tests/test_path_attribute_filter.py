import tempfile
import unittest
from pathlib import Path

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.frr import render_router
from bgptopofuzz.frr_observer import path_attribute_configuration
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.path_attribute_filter import path_attribute_withdraw_rule


ROOT = Path(__file__).resolve().parents[1]
PREFIX = "203.0.113.0/24"


def observation(config, present, materialized=None):
    path = {"peer": "10.0.12.1", "prefix": PREFIX, "valid": True, "best": True,
            "as_path": [{"type": 2, "asns": [65010]}], "next_hops": ["10.0.12.1"]}
    result = {"schema_version": "bgptopofuzz.observation/v1", "evidence_refs": ["raw.json"],
              "collection": {"status": "COMPLETE", "stable": True,
                             "observed_at": 2 if present else 1,
                             "wire": {"update_confirmed": True, "probe": "P-ALLOW", "prefix": PREFIX,
                                      "operation": "announce", "sequence_sha256": "wire"}},
              "nodes": {"X": {"rib": {PREFIX: [path]} if present else {},
                              "observed_at": 2, "rib_observed_at": 2,
                              "adj_in": {"10.0.12.1": {PREFIX: [path]} if present else {}},
                              "view_status": {view: "OBSERVED" for view in ("rib", "adj_in", "neighbors")},
                              "neighbors": [{"peer": "10.0.12.1", "session_state": "established",
                                             "remote_as": 65010, "local_as": 65020}],
                              "path_attribute_config": {"10.0.12.1": config}}}}
    if materialized is not None:
        result["experiment_sha256"] = materialized["experiment_sha256"]
    return result


class PathAttributeWithdrawTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        compile_path(ROOT / "examples/path-attribute-withdraw-base.json", temporary.name)
        self.materialized = read_json(Path(temporary.name) / "materialized.json")
        self.binding = read_json(Path(temporary.name) / "fuzzer-binding.json")
        self.probe = self.materialized["injection"]["probes"][0]
        self.constraints = {"nodes": {"X": {"peers": {"10.0.12.1": {"import": {
            "default": "reject", "policies": [{"name": "P", "statements": [{
                "name": "10", "conditions": [], "action": "accept", "set_clauses": []}]}]}}}}}}
        self.wire = {"packets": [None, None, {"update": {
            "nlri_hex": "18 cb 00 71", "attributes": [
                {"flags": 64, "type": 1, "value": "00"},
                {"flags": 64, "type": 2, "value": "02 01 fd f2"},
                {"flags": 64, "type": 3, "value": "0a 00 0c 01"},
                {"flags": 128, "type": 9, "value": "c0 00 02 09"}]}}]}
        self.pcap = {"update_confirmed": True, "update": dict(self.wire["packets"][2]["update"],
                                                                frame="1"),
                     "rows": [{"frame.number": "1", "frame.time_epoch": "1.5"}]}

    def evaluate(self, config=(9,), present=True):
        return path_attribute_withdraw_rule(self.materialized, self.binding,
                                             observation(config, False, self.materialized),
                                             observation(config, present, self.materialized),
                                             self.wire, self.pcap, self.probe, self.constraints)

    def test_renderer_derives_effective_neighbor_and_numeric_attribute(self):
        config = render_router(self.materialized, "X")
        self.assertIn(" neighbor 10.0.12.1 path-attribute treat-as-withdraw 9", config)
        self.assertNotIn("path-attribute", render_router(self.materialized, "N"))
        self.assertEqual(self.materialized["features"][0]["attributes"], [9])

    def test_running_config_preserves_the_numeric_attribute(self):
        text = "router bgp 65020\n neighbor 10.0.12.1 path-attribute treat-as-withdraw 9\n"
        self.assertEqual(path_attribute_configuration(text, "10.0.12.1"), [9])
        self.assertEqual(path_attribute_configuration(text, "10.0.12.2"), [])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            path_attribute_configuration(text + text, "10.0.12.1")

    def test_present_target_attribute_must_withdraw_route(self):
        result = self.evaluate()
        self.assertEqual(result["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "PATH_ATTRIBUTE_WITHDRAW_BYPASSED")
        self.assertFalse(result["expected_accepted"])

    def test_effective_withdrawal_and_absent_attribute_are_distinguished(self):
        self.assertEqual(self.evaluate(present=False)["status"], "NO_VIOLATION")
        self.wire["packets"][2]["update"]["attributes"] = []
        self.pcap["update"]["attributes"] = []
        self.assertEqual(self.evaluate()["status"], "NOT_APPLICABLE")

    def test_wrong_readback_and_dirty_baseline_fail_closed(self):
        self.assertEqual(self.evaluate(config=[])["status"], "INCOMPLETE")
        self.assertEqual(self.evaluate(config=[5])["status"], "INCOMPLETE")
        before = observation([], True)
        result = path_attribute_withdraw_rule(self.materialized, self.binding, before,
                                              observation([9], False), self.wire, self.pcap, self.probe,
                                              self.constraints)
        self.assertEqual(result["status"], "INCOMPLETE")

    def test_no_configured_feature_is_not_applicable(self):
        self.materialized["features"] = []
        self.assertEqual(self.evaluate()["status"], "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()
