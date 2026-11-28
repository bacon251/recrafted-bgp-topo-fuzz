import copy
import hashlib
import json
import unittest
from pathlib import Path

from bgptopofuzz.frr import (
    ACCEPT_ALL,
    DEFAULT_SEQUENCE,
    render_batfish,
    render_frr,
    router_bindings,
    statement_sequence,
)
from bgptopofuzz.model import compile_experiment


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class FrrRendererTests(unittest.TestCase):
    def setUp(self):
        self.raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.materialized = compile_experiment(self.raw)["materialized"]

    def test_interfaces_are_derived_once_in_materialization(self):
        links = self.materialized["topology"]["links"]
        tx = next(link for link in links if link["id"] == "T-X")
        xn = next(link for link in links if link["id"] == "X-N")
        self.assertEqual({endpoint["node"]: endpoint["interface"] for endpoint in tx["endpoints"]},
                         {"T": "eth0", "X": "eth0"})
        self.assertEqual({endpoint["node"]: endpoint["interface"] for endpoint in xn["endpoints"]},
                         {"N": "eth0", "X": "eth1"})
        self.assertIn("materialized_sha256", self.materialized)

    def test_only_real_routers_get_daemon_configs(self):
        files, bindings = render_frr(self.materialized)
        self.assertEqual(set(files), {"frr/X.conf", "frr/N.conf"})
        self.assertNotIn("frr/T.conf", files)
        self.assertEqual(len(bindings), 3)
        dut = files["frr/X.conf"]
        self.assertIn("router bgp 65020", dut)
        self.assertIn("neighbor 10.0.12.1 remote-as 65010", dut)
        self.assertIn("neighbor 10.0.23.2 remote-as 65030", dut)
        self.assertIn("neighbor 10.0.12.1 update-source 10.0.12.2", dut)
        self.assertIn("neighbor 10.0.12.1 soft-reconfiguration inbound", dut)
        self.assertIn("route-map X-import-T deny 10", dut)
        self.assertIn("match ip address prefix-list PL_X-import-T_deny-P-IMPORT", dut)
        self.assertIn("route-map X-import-T permit 65535", dut)
        self.assertIn("route-map X-export-N deny 10", dut)
        self.assertIn("route-map X-export-N permit 65535", dut)
        self.assertNotIn("no bgp ebgp-requires-policy", dut)

    def test_unbound_direction_uses_explicit_accept_all(self):
        _, bindings = render_frr(self.materialized)
        for binding in bindings:
            if binding["node"] == "N":
                self.assertEqual(binding["import_policy"], ACCEPT_ALL)
                self.assertEqual(binding["export_policy"], ACCEPT_ALL)
            elif binding["session"] == "T-X-v4":
                self.assertEqual(binding["import_policy"], "X-import-T")
                self.assertEqual(binding["export_policy"], ACCEPT_ALL)
            elif binding["session"] == "X-N-v4":
                self.assertEqual(binding["import_policy"], ACCEPT_ALL)
                self.assertEqual(binding["export_policy"], "X-export-N")

    def test_statement_and_default_sequences_are_traceable(self):
        policy = self.materialized["topology"]["policies"][0]
        self.assertEqual(statement_sequence(policy, "deny-P-IMPORT"), 10)
        self.assertEqual(statement_sequence(policy, "default-accept"), DEFAULT_SEQUENCE)

    def test_statement_order_changes_rendered_sequence(self):
        changed = copy.deepcopy(self.raw)
        policy = changed["topology"]["policies"][0]
        policy["statements"].insert(0, {
            "id": "accept-P-ALLOW", "match": {"prefix": "203.0.113.0/24"}, "action": "accept",
        })
        materialized = compile_experiment(changed)["materialized"]
        config = render_frr(materialized)[0]["frr/X.conf"]
        self.assertIn("route-map X-import-T permit 10", config)
        self.assertIn("route-map X-import-T deny 20", config)

    def test_as_path_prepend_is_derived_from_policy_action(self):
        changed = copy.deepcopy(self.raw)
        policy = changed["topology"]["policies"][0]
        policy["statements"].append({
            "id": "prepend-allow", "match": {"prefix": "203.0.113.0/24"}, "action": "accept",
            "set": {"as_path_prepend": {"asn": 65020, "repeat": 2}},
        })
        materialized = compile_experiment(changed)["materialized"]
        config = render_frr(materialized)[0]["frr/X.conf"]
        self.assertIn(" set as-path prepend 65020 65020\n", config)
        policy = next(item for item in materialized["topology"]["policies"]
                      if item["id"] == "X-import-T")
        from bgptopofuzz.frr_effective import route_map_check
        actual = {policy["id"]: {"rules": [
            {"sequenceNumber": 10, "type": "deny",
             "matchClauses": ["ip address prefix-list PL_X-import-T_deny-P-IMPORT"], "setClauses": []},
            {"sequenceNumber": 20, "type": "permit",
             "matchClauses": ["ip address prefix-list PL_X-import-T_prepend-allow"],
             "setClauses": ["as-path prepend 65020 65020"]},
            {"sequenceNumber": 65535, "type": "permit", "matchClauses": [], "setClauses": []},
        ]}}
        self.assertEqual(route_map_check(policy, actual)["status"], "SATISFIED")
        actual[policy["id"]]["rules"][1]["setClauses"] = ["as-path prepend 0 0"]
        self.assertEqual(route_map_check(policy, actual)["status"], "CONFIG_MISMATCH")

    def test_batfish_snapshot_has_only_router_router_layer1(self):
        runtime, _ = render_frr(self.materialized)
        snapshot = render_batfish(self.materialized, runtime)
        self.assertEqual(set(snapshot), {
            "batfish/snapshot/configs/X.cfg", "batfish/snapshot/configs/N.cfg",
        })
        self.assertIn("# ports.conf --", snapshot["batfish/snapshot/configs/X.cfg"])
        self.assertTrue(snapshot["batfish/snapshot/configs/X.cfg"].startswith(
            "X\n# This file describes the network interfaces"))

    def test_config_manifest_hashes_actual_files(self):
        import tempfile
        from bgptopofuzz.compiler import compile_path
        with tempfile.TemporaryDirectory() as temporary:
            output = compile_path(EXAMPLE, Path(temporary) / "out", frr=True, batfish=True)
            root = Path(temporary) / "out"
            manifest = json.loads((root / "config-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["materialized_sha256"],
                             output["materialized"]["materialized_sha256"])
            self.assertFalse(manifest["runtime_effective_evidence"])
            for filename, expected in manifest["files"].items():
                actual = hashlib.sha256((root / filename).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)
            self.assertTrue((root / "batfish/snapshot/layer1_topology.json").is_file())


if __name__ == "__main__":
    unittest.main()
