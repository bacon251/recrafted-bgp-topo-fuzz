import re
import unittest
from pathlib import Path

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.gobgp_lab import render_policies
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.policy_transform import (
    api_extended_communities, evaluate_extended_community_remove,
    remove_extended_communities, wire_extended_communities,
)


ROOT = Path(__file__).resolve().parents[1]
RT = "00 02 fd f2 00 00 00 32"
NON_TRANSITIVE_SOO = "40 03 fd f2 00 00 00 c8"


def update(value):
    attributes = bytes.fromhex(
        "40 01 01 00 40 02 04 02 01 fd f2 40 03 04 0a 00 0c 01 c0 10 " +
        "%02x" % (len(bytes.fromhex(value)))) + bytes.fromhex(value)
    nlri = bytes.fromhex("18 cb 00 71")
    body = b"\0\0" + len(attributes).to_bytes(2, "big") + attributes + nlri
    return b"\xff" * 16 + (len(body) + 19).to_bytes(2, "big") + b"\x02" + body


def evidence(values, prefix="203.0.113.0/24"):
    return {"status": "COMPLETE", "queries": {
        "import_assignment": {"data": {"policies": [{"name": "P"}], "default_action": 2}},
        "definitions": {"data": [{"name": "P", "statements": [{
            "name": "S", "conditions": {"prefix_set": {"name": "PS", "type": 1}},
            "actions": {"route_action": 1,
                        "ext_community": {"type": 2, "communities": [
                            re.sub(r"^([^:]+):([0-9]+):([0-9]+)$", r"\1:^\2:\3$", item)
                            for item in values]}}, 
        }]}]},
        "prefix_sets": {"data": [{"name": "PS", "prefixes": [{
            "ip_prefix": prefix, "mask_length_min": 24, "mask_length_max": 24}]}]},
    }}


def api_path(values):
    attrs = [{"type": 2, "as_paths": []}]
    communities = []
    for value in values:
        data = bytes.fromhex(value)
        communities.append({
            "type": data[0], "subtype": data[1],
            "value": "%d:%d" % (int.from_bytes(data[2:4], "big"),
                               int.from_bytes(data[4:8], "big")),
        })
    if communities:
        attrs.append({"type": 16, "value": communities})
    return {"nlri": {"prefix": "203.0.113.0/24"}, "peer-address": "10.0.12.1", "attrs": attrs}


class ExtendedCommunityTests(unittest.TestCase):
    def test_renderer_and_model_preserve_the_selected_literals(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            compile_path(ROOT / "examples/extended-community-remove-base.json", directory)
            materialized = read_json(Path(directory) / "materialized.json")
        policy = materialized["topology"]["policies"][0]
        values = policy["statements"][0]["set"]["extended_community_remove"]["values"]
        self.assertEqual(values, ["rt:65010:100"])
        config = "\n".join(render_policies(materialized, "X"))
        self.assertIn('options = "remove"', config)
        self.assertIn('communities-list = ["rt:65010:100"]', config)

    def test_remove_unmatched_preserves_both_transitive_and_nontransitive_values(self):
        values = [RT.replace(" ", ""), NON_TRANSITIVE_SOO.replace(" ", "")]
        actual = remove_extended_communities(values, {"type": 2, "communities": ["rt:65010:100"]})
        self.assertEqual(actual, values)

    def test_actual_wire_to_policy_output_detects_nontransitive_removal(self):
        received = api_path([RT.replace(" ", ""), NON_TRANSITIVE_SOO.replace(" ", "")])
        accepted = api_path([RT.replace(" ", "")])
        after = {"status": "COMPLETE", "stable": True,
                 "adj_in": {"status": "COMPLETE", "peer": "10.0.12.1", "paths": [received]},
                 "global_rib": {"status": "COMPLETE", "paths": [accepted]}}
        result = evaluate_extended_community_remove(
            evidence(["rt:65010:100"]), "X", after, [update(RT + " " + NON_TRANSITIVE_SOO)])
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "ATTRIBUTE_VALUE_MISMATCH")
        self.assertEqual(result["expected"], sorted([item.replace(" ", "") for item in (RT, NON_TRANSITIVE_SOO)]))

    def test_subview_incomplete_and_leading_zero_cannot_change_the_verdict(self):
        received = api_path([RT.replace(" ", "")])
        accepted = api_path([])
        after = {"status": "COMPLETE", "stable": True,
                 "adj_in": {"status": "INCOMPLETE", "peer": "10.0.12.1", "paths": [received]},
                 "global_rib": {"status": "COMPLETE", "paths": [accepted]}}
        result = evaluate_extended_community_remove(
            evidence(["rt:65010:100"]), "X", after, [update(RT)])
        self.assertEqual(result["verdict"], "INCOMPLETE")
        expected = remove_extended_communities(
            [RT.replace(" ", "")], {"type": 2, "communities": ["rt:^65010:100$"]})
        self.assertEqual(expected, [RT.replace(" ", "")])
        removed = remove_extended_communities(
            [RT.replace(" ", "")], {"type": 2, "communities": ["rt:^065010:050$"]})
        self.assertEqual(removed, [])

    def test_matched_transitive_control_leaves_nontransitive_value(self):
        matched = "00 02 fd f2 00 00 00 64"
        actual = remove_extended_communities([matched.replace(" ", ""),
                                               NON_TRANSITIVE_SOO.replace(" ", "")],
                                              {"type": 2, "communities": ["RT:65010:100"]})
        self.assertEqual(actual, [NON_TRANSITIVE_SOO.replace(" ", "")])

    def test_incomplete_path_and_unknown_observer_representation_fail_closed(self):
        result = evaluate_extended_community_remove(
            evidence(["rt:65010:100"]), "X", {"status": "COMPLETE", "stable": True,
                                              "adj_in": {"paths": []}, "global_rib": {"paths": []}}, [])
        self.assertEqual(result["verdict"], "INCOMPLETE")
        with self.assertRaisesRegex(Exception, "attribute view"):
            api_extended_communities({})
        with self.assertRaisesRegex(Exception, "unsupported EC"):
            api_extended_communities({"attrs": [{"type": 16, "value": [{"type": 1, "subtype": 2}]}]})

    def test_wire_requires_one_nonempty_wellformed_ec_attribute(self):
        values = wire_extended_communities([update(RT + " " + NON_TRANSITIVE_SOO)],
                                           "203.0.113.0/24")
        self.assertEqual(values, [RT.replace(" ", ""), NON_TRANSITIVE_SOO.replace(" ", "")])
        with self.assertRaisesRegex(Exception, "non-integral"):
            wire_extended_communities([update("00")], "203.0.113.0/24")
        with self.assertRaisesRegex(Exception, "exactly one"):
            wire_extended_communities([], "203.0.113.0/24")


if __name__ == "__main__":
    unittest.main()
