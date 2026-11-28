import copy
import json
from pathlib import Path
import unittest

from bgptopofuzz.community_update import community_update_rule
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.frr import render_frr
from bgptopofuzz.frr_effective import route_map_check
from bgptopofuzz.model import compile_experiment


ROOT = Path(__file__).resolve().parents[1]


def spec(trigger=False):
    raw = json.loads((ROOT / "examples/import-export-base.json").read_text())
    raw["topology"]["community_lists"] = [{"id": "L", "entries": ["65000:1"]}]
    raw["topology"]["policies"][0]["statements"].append({
        "id": "replace-allow", "match": {"prefix": "203.0.113.0/24"}, "action": "accept",
        "set": {"community_list_replace": {"list": "L"}},
    })
    raw["features"] = [{"id": "update-L", "type": "community_list_update", "list": "L",
                        "updated": ["65000:1", "65000:2"], "probes": [{"id": "P-ALLOW"}],
                        "trigger_route_map": trigger}]
    return raw


def update_with_community(value):
    raw = b"".join(item.to_bytes(4, "big") for item in value) if isinstance(value, list) else \
        value.to_bytes(4, "big")
    attribute = bytes([192, 8, len(raw)]) + raw
    body = bytes(2) + len(attribute).to_bytes(2, "big") + attribute + bytes([24, 203, 0, 113, 0])
    return bytes([255]) * 16 + (19 + len(body)).to_bytes(2, "big") + bytes([2]) + body


class CommunityUpdateTests(unittest.TestCase):
    def test_model_renderer_and_readback(self):
        materialized = compile_experiment(spec())["materialized"]
        config = render_frr(materialized)[0]["frr/X.conf"]
        self.assertIn("bgp community-list standard L seq 5 permit 65000:1", config)
        self.assertIn(" set comm-list replace L", config)
        policy = materialized["topology"]["policies"][0]
        raw = {policy["id"]: {"rules": [
            {"sequenceNumber": 10, "type": "deny",
             "matchClauses": ["ip address prefix-list PL_X-import-T_deny-P-IMPORT"], "setClauses": []},
            {"sequenceNumber": 20, "type": "permit",
             "matchClauses": ["ip address prefix-list PL_X-import-T_replace-allow"],
             "setClauses": ["comm-list-replace L replace"]},
            {"sequenceNumber": 65535, "type": "permit", "matchClauses": [], "setClauses": []},
        ]}}
        self.assertEqual(route_map_check(policy, raw)["status"], "SATISFIED")

    def test_invalid_reference_and_noop_are_rejected(self):
        for mutation in ("missing", "noop", "trigger"):
            raw = spec()
            if mutation == "missing":
                raw["topology"]["policies"][0]["statements"][-1]["set"]["community_list_replace"]["list"] = "missing"
            elif mutation == "noop":
                raw["features"][0]["updated"] = ["65000:1"]
            else:
                raw["features"][0]["trigger_route_map"] = 1
            with self.subTest(mutation=mutation), self.assertRaises(ExperimentError):
                compile_experiment(raw)

    def oracle(self, communities, wires):
        materialized = compile_experiment(spec())["materialized"]
        binding = {"seeds": [{"id": "P-ALLOW", "prefix": "203.0.113.0/24"}],
                   "transport": {"source_ip": "10.0.12.1"}}
        path = {"prefix": "203.0.113.0/24", "peer": "10.0.12.1", "communities": communities}
        after = {"experiment_sha256": materialized["experiment_sha256"],
                 "collection": {"status": "COMPLETE", "stable": True,
                                "wire": {"update_confirmed": True}},
                 "nodes": {"X": {"rib": {"203.0.113.0/24": [path]},
                                 "adj_out": {"10.0.23.2": {"203.0.113.0/24": [path]}}},
                           "N": {"rib": {"203.0.113.0/24": [path]}}},
                 "policy_update": {"status": "COMPLETE", "initial_entries": ["65000:1"],
                                   "updated_entries": ["65000:1", "65000:2"],
                                   "pre_update_path": ["65000:1"], "list": "L",
                                   "post_import_path": communities,
                                   "post_adj_out_path": communities,
                                   "post_downstream_path": communities,
                                   "route_map": {"rules": [{"setClauses": ["comm-list-replace L replace"]}]},
                                   "trigger_route_map": False, "export_peer": "10.0.23.2",
                                   "downstream_node": "N"}}
        return community_update_rule(materialized, binding, after,
                                     [update_with_community(value) for value in wires], "P-ALLOW")

    def test_adj_out_detail_preserves_original_source_identity(self):
        from unittest.mock import patch
        from bgptopofuzz.community_update import detail_communities
        raw = {"advertisedRoutes": {"203.0.113.0/24": {"paths": [{
            "community": {"string": "65000:1", "list": ["65000:1"]},
            "peer": {"peerId": "10.0.12.1"},
        }]}}}
        with patch("bgptopofuzz.community_update.capture", return_value=raw):
            result = detail_communities("socket", "show advertised", "detail.json",
                                        "203.0.113.0/24", "10.0.23.2",
                                        expected_peer="10.0.12.1")
        self.assertEqual(result, ["65000:1"])

    def test_stale_and_updated_policy_results_are_distinguished(self):
        stale = self.oracle(["65000:1"], [65000 << 16 | 1])
        self.assertEqual(stale["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(stale["code"], "STALE_POLICY_SET_REFERENCE")
        updated = self.oracle(["65000:1", "65000:2"],
                              [65000 << 16 | 1, [65000 << 16 | 1, 65000 << 16 | 2]])
        self.assertEqual(updated["status"], "NO_VIOLATION")
        missing = self.oracle(["65000:1"], [])
        self.assertEqual(missing["status"], "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
