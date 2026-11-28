import unittest

from bgptopofuzz.gobgp_experiment import validate_policy_evidence
from bgptopofuzz.policy_transform import (
    evaluate_as_path_prepend, frr_prepend_rule, prepend_segments, wire_segments,
)
from test_gobgp_experiment import GoBgpCaseOracleTests as _GoBgpCaseOracleTests
from test_gobgp_lab import materialized_experiment


PREFIX = "203.0.113.0/24"


def path(asns):
    return {"nlri": {"prefix": PREFIX}, "peer-address": "10.0.12.1", "attrs": [
        {"type": 2, "as_paths": [{"segment_type": 2, "num": len(asns), "asns": asns}]},
    ]}


def update(asns):
    as_path = bytes([2, len(asns)]) + b"".join(asn.to_bytes(4, "big") for asn in asns)
    attributes = bytes([64, 1, 1, 0, 64, 2, len(as_path)]) + as_path
    body = bytes(2) + len(attributes).to_bytes(2, "big") + attributes + bytes([24, 203, 0, 113, 0])
    return bytes([255]) * 16 + (19 + len(body)).to_bytes(2, "big") + bytes([2]) + body


class GoBgpAsPathTransformationTests(unittest.TestCase):
    def experiment(self, asn, imported, exported, input_asns=None, wire=True):
        materialized = materialized_experiment()
        policy = next(item for item in materialized["topology"]["policies"]
                      if item["id"] == "left-import-speaker")
        policy["statements"] = [{"id": "prepend", "match": {"prefix": PREFIX},
                                 "action": "accept",
                                 "set": {"as_path_prepend": {"asn": asn, "repeat": 1}}}]
        materialized, node, evidence = _GoBgpCaseOracleTests().policy_fixture(materialized)
        validate_policy_evidence(materialized, node, evidence)
        after = {"status": "COMPLETE", "stable": True,
                 "adj_in": {"paths": [path(input_asns or [65010])]},
                 "global_rib": {"paths": [path(imported)]},
                 "export": {"status": "COMPLETE", "neighbor": {"established": True, "neighbor": {
                     "conf": {"local_asn": 64513, "peer_asn": 64512},
                     "state": {"router_id": "172.31.255.12", "local_cap": [
                         {"Cap": {"FourOctetAsn": {"asn": 64512}}}], "remote_cap": [
                         {"Cap": {"FourOctetAsn": {"asn": 64513}}}],
                     }}}, "adj_out": {"paths": [path(exported)]},
                    "downstream_rib": {"status": "COMPLETE", "route_present": True,
                                        "paths": [path(exported)]}}}
        session = next(item for item in materialized["topology"]["sessions"]
                       if item["id"] == "left-right-v4")
        messages = [update(exported)] if wire else []
        return evaluate_as_path_prepend(evidence, node, 64512, after, messages, session), evidence

    def test_nonzero_prepend_matches_import_adj_out_wire_and_downstream(self):
        result, _ = self.experiment(65020, [65020, 65010], [64512, 65020, 65010])
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertEqual(result["expected_import"][0]["asns"], [65020, 65010])
        self.assertEqual(result["expected_export"][0]["asns"], [64512, 65020, 65010])

    def test_zero_prepend_is_an_rfc_violation_without_exact_zero_readback(self):
        result, evidence = self.experiment(0, [0, 65010], [64512, 0, 65010])
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "RESERVED_AS_IN_AS_PATH")
        self.assertIsNone(result["expected_import"])
        self.assertEqual(result["policy_checks"][0]["verdict"], "INCOMPLETE")
        self.assertEqual(evidence["limitations"][0]["field"], "as_prepend.asn")

    def test_wrong_repeat_and_missing_wire_are_distinguished(self):
        result, _ = self.experiment(65020, [65020, 65020, 65010], [64512, 65020, 65010])
        self.assertEqual(result["code"], "ATTRIBUTE_VALUE_MISMATCH")
        self.assertEqual(result["stage"], "import")
        result, _ = self.experiment(65020, [65020, 65010], [64512, 65020, 65010], wire=False)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_zero_in_input_is_not_attributed_to_local_origination(self):
        result, _ = self.experiment(0, [0, 65010], [64512, 0, 65010], input_asns=[0, 65010])
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_empty_end_of_rib_is_not_a_path_announcement(self):
        end_of_rib = bytes([255]) * 16 + bytes([0, 23, 2, 0, 0, 0, 0])
        self.assertEqual(wire_segments([end_of_rib, update([65010])], PREFIX), [
            {"type": 2, "asns": [65010]}])

    def test_prepend_does_not_insert_into_an_as_set(self):
        self.assertEqual(prepend_segments([{"type": 1, "asns": [65010]}], 65020, 2), [
            {"type": 2, "asns": [65020, 65020]}, {"type": 1, "asns": [65010]}])


class FrrAsPathTransformationTests(unittest.TestCase):
    def experiment(self, asn, wire=True):
        materialized = materialized_experiment()
        source = "172.31.12.1"
        peer = "172.31.23.2"
        binding = {"session": "speaker-left-v4",
                   "transport": {"source_ip": source},
                   "seeds": [{"id": "P-ALLOW", "prefix": PREFIX}]}
        constraint = {"experiment_sha256": materialized["experiment_sha256"], "nodes": {
            "left": {"peers": {source: {"import": {"default": "reject", "policies": [{
                "name": "import", "statements": [{"name": "10", "sequence": 10,
                "conditions": [{"type": "prefix-list", "entries": [["permit", PREFIX]]}],
                "action": "accept", "set_clauses": ["as-path prepend %d" % asn]}],
            }]}}}},
        }}
        imported = [asn, 65010]
        exported = [64512, asn, 65010]

        def observed(asns, peer):
            return {"prefix": PREFIX, "peer": peer,
                    "as_path": [{"type": 2, "asns": asns}], "valid": True}

        after = {"experiment_sha256": materialized["experiment_sha256"],
                 "collection": {"status": "COMPLETE", "stable": True,
                                "wire": {"update_confirmed": True}}, "nodes": {
            "left": {"neighbors": [{"peer": peer, "session_state": "established",
                                    "local_as": 64512, "remote_as": 64513}],
                     "adj_in": {source: {PREFIX: [observed([65010], source)]}},
                     "rib": {PREFIX: [observed(imported, source)]},
                     "adj_out": {peer: {PREFIX: [observed(exported, peer)]}}},
            "right": {"rib": {PREFIX: [observed(exported, "172.31.23.1")]}},
        }}
        return frr_prepend_rule(constraint, materialized, binding, after,
                                [update(exported)] if wire else [], "P-ALLOW")

    def test_nonzero_frr_prepend_matches_all_stages(self):
        result = self.experiment(65020)
        self.assertEqual(result["status"], "NO_VIOLATION")
        self.assertEqual(result["actual_import"][0]["asns"], [65020, 65010])
        self.assertEqual(result["actual_export"][0]["asns"], [64512, 65020, 65010])

    def test_zero_frr_prepend_violates_the_standard_invariant(self):
        result = self.experiment(0)
        self.assertEqual(result["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "RESERVED_AS_IN_AS_PATH")

    def test_missing_frr_export_wire_is_incomplete(self):
        self.assertEqual(self.experiment(65020, wire=False)["status"], "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
