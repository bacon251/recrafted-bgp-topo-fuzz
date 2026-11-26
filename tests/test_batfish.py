import copy
import json
import unittest
from pathlib import Path

from bgptopofuzz.batfish import expected_peers, layer1_checks, peer_checks
from bgptopofuzz.model import compile_experiment


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class BatfishEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.materialized = compile_experiment(json.loads(
            EXAMPLE.read_text(encoding="utf-8")))["materialized"]
        self.records = []
        for (node, remote_ip), expected in expected_peers(self.materialized).items():
            record = copy.deepcopy(expected)
            record["VRF"] = "default"
            record["Send_Community"] = True
            self.records.append(record)

    def test_peer_bindings_match_independent_shape(self):
        checks = peer_checks(self.materialized, self.records)
        self.assertEqual(len(checks), 3)
        self.assertTrue(all(check["status"] == "SATISFIED" for check in checks))

    def test_wrong_peer_as_and_policy_direction_are_mismatch(self):
        changed = copy.deepcopy(self.records)
        changed[0]["Remote_AS"] = "65123"
        changed[1]["Import_Policy"], changed[1]["Export_Policy"] = (
            changed[1]["Export_Policy"], changed[1]["Import_Policy"])
        checks = peer_checks(self.materialized, changed)
        mismatches = [check for check in checks if check["status"] == "CONFIG_MISMATCH"]
        self.assertEqual(len(mismatches), 2)
        self.assertIn("Remote_AS", mismatches[0]["differences"])
        self.assertIn("Import_Policy", mismatches[1]["differences"])
        self.assertIn("Export_Policy", mismatches[1]["differences"])

    def test_missing_and_unexpected_peers_are_not_ignored(self):
        changed = copy.deepcopy(self.records)[1:]
        extra = copy.deepcopy(self.records[0])
        extra["Node"] = "rogue"
        extra["Remote_IP"] = "10.99.0.1"
        changed.append(extra)
        checks = peer_checks(self.materialized, changed)
        self.assertEqual(sum(check["status"] == "CONFIG_MISMATCH" for check in checks), 2)
        self.assertTrue(any(check["type"] == "UNEXPECTED_BGP_PEER" for check in checks))

    def test_layer1_checks_remote_endpoint_not_only_interface_count(self):
        records = [
            {"Interface": "X[eth1]", "Remote_Interface": "N[eth0]"},
            {"Interface": "N[eth0]", "Remote_Interface": "X[eth1]"},
        ]
        self.assertEqual(layer1_checks(self.materialized, records)[0]["status"], "SATISFIED")
        records[0]["Remote_Interface"] = "X[eth0]"
        self.assertEqual(layer1_checks(self.materialized, records)[0]["status"], "CONFIG_MISMATCH")


if __name__ == "__main__":
    unittest.main()
