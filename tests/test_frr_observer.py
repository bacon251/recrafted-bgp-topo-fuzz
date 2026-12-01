import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bgptopofuzz.frr_observer import as_path, canonical_nodes, path_from_raw, route_table


class FrrObserverTests(unittest.TestCase):
    def test_rib_path_preserves_identity_and_attributes(self):
        raw = {"routes": {"203.0.113.0/24": [{
            "valid": True, "bestpath": True, "selectionReason": "First path received",
            "pathFrom": "external", "prefix": "203.0.113.0", "prefixLen": 24,
            "network": "203.0.113.0/24", "version": 1, "weight": 0,
            "peerId": "10.0.12.1", "path": "65010", "origin": "IGP",
            "nexthops": [{"ip": "10.0.12.1", "afi": "ipv4", "used": True}],
        }]}}
        table = route_table(raw, "rib", None)
        path = table["203.0.113.0/24"][0]
        self.assertEqual(path["peer"], "10.0.12.1")
        self.assertEqual(path["as_path"], [{"type": 2, "asns": [65010]}])
        self.assertEqual(path["next_hops"], ["10.0.12.1"])
        self.assertTrue(path["best"])
        self.assertTrue(path["valid"])
        self.assertEqual(path["table"], "rib")
        self.assertIn("selectionReason", path["raw"])

    def test_adj_in_single_object_becomes_path_list(self):
        raw = {"receivedRoutes": {"198.51.100.0/24": {
            "addrPrefix": "198.51.100.0", "prefixLen": 24,
            "network": "198.51.100.0/24", "nextHop": "10.0.12.1", "weight": 0,
            "path": "65010", "origin": "IGP", "valid": True, "best": True,
        }}}
        table = route_table(raw, "adj_in", "10.0.12.1")
        self.assertEqual(len(table["198.51.100.0/24"]), 1)
        self.assertEqual(table["198.51.100.0/24"][0]["table"], "adj_in")
        self.assertEqual(table["198.51.100.0/24"][0]["next_hops"], ["10.0.12.1"])

    def test_empty_table_is_valid_but_missing_view_key_fails(self):
        self.assertEqual(route_table({"routes": {}}, "rib", None), {})
        with self.assertRaisesRegex(ValueError, "no routes object"):
            route_table({}, "rib", None)

    def test_filtered_routes_accepts_received_routes_alias(self):
        raw = {"receivedRoutes": {}, "filteredPrefixCounter": 0}
        self.assertEqual(route_table(raw, "filtered", "10.0.12.1"), {})

    def test_as_path_distinguishes_missing_empty_and_sequence(self):
        self.assertIsNone(as_path(None))
        self.assertEqual(as_path(""), [])
        self.assertEqual(as_path("65020 65010"), [{"type": 2, "asns": [65020, 65010]}])
        self.assertEqual(as_path("{65010,65011}"), [{"type": 1, "asns": [65010, 65011]}])

    def test_nested_as_path_preserves_segment_types_and_values(self):
        value = {"segments": [
            {"type": "as-sequence", "list": [65020, 65010]},
            {"type": "as-set", "list": [65100, 65101]},
            {"type": "as-confed-sequence", "list": [65200]},
            {"type": "as-confed-set", "list": [65300]},
        ]}
        self.assertEqual(as_path(value), [
            {"type": 2, "asns": [65020, 65010]},
            {"type": 1, "asns": [65100, 65101]},
            {"type": 3, "asns": [65200]},
            {"type": 4, "asns": [65300]},
        ])
        with self.assertRaises(ValueError):
            as_path({"segments": [{"type": "as-set", "list": "65010"}]})

    def test_community_dict_preserves_list_and_unknown_view_is_not_empty(self):
        raw = {"valid": True, "peerId": "10.0.12.1", "community": {"list": ["65000:1"]}}
        path = path_from_raw("203.0.113.0/24", raw, "detail", "10.0.12.1")
        self.assertEqual(path["communities"], ["65000:1"])
        path = path_from_raw("203.0.113.0/24", dict(raw, community={"unknown": []}),
                             "detail", "10.0.12.1")
        self.assertIsNone(path["communities"])

    def test_observation_records_the_collection_time(self):
        from bgptopofuzz.frr_observer import collect_observation
        with tempfile.TemporaryDirectory() as directory:
            with patch("bgptopofuzz.frr_observer.time.time", return_value=1234.5):
                result = collect_observation({"experiment_sha256": "fixture",
                                              "topology": {"nodes": []}}, Path(directory),
                                             "after", Path(directory))
        self.assertEqual(result["collection"]["observed_at"], 1234.5)

    def test_canonical_nodes_remove_raw_and_optionally_sessions(self):
        observation = {"nodes": {"X": {
            "name": "X", "neighbors": [{"peer": "T", "session_state": "established"}],
            "rib": {"P": [{"raw": {"version": 1}, "prefix": "P"}]},
            "adj_in": {"T": {}}, "adj_out": {"N": {}},
        }}}
        with_sessions = canonical_nodes(observation)
        self.assertNotIn("raw", with_sessions["X"]["rib"]["P"][0])
        self.assertNotIn("name", with_sessions["X"])
        without_sessions = canonical_nodes(observation, include_sessions=False)
        self.assertEqual(without_sessions["X"]["neighbors"], [])


if __name__ == "__main__":
    unittest.main()
