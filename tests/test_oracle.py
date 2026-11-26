import unittest

from bgptopofuzz.constraints import extract_constraints
from bgptopofuzz.oracle import evaluate_seed
from fixture_support import daemon_evidence, materialized, prefix_texts


T = "10.0.12.1"
N = "10.0.23.2"
X_LOCAL_N = "10.0.23.1"


def path(prefix, peer, table, best=None, valid=True):
    return {
        "prefix": prefix, "peer": peer, "table": table, "afi": "ipv4", "safi": "unicast",
        "path_id": None, "best": best, "valid": valid, "filtered": None,
        "as_path": [{"type": 2, "asns": [65010]}], "origin": "IGP",
        "next_hops": [peer] if peer else [], "local_pref": None, "med": None,
        "aigp": None, "communities": [], "raw": {"fixture": True},
    }


class RouteSetOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.materialized = materialized()
        cls.constraints = extract_constraints(
            cls.materialized, daemon_evidence(cls.materialized), prefix_texts())

    def probe(self, probe_id):
        return next(probe for probe in self.materialized["injection"]["probes"]
                    if probe["id"] == probe_id)

    def snapshot(self, probe_id, phase):
        probe = self.probe(probe_id)
        result = {
            "schema_version": "bgptopofuzz.observation/v1",
            "experiment_sha256": self.materialized["experiment_sha256"],
            "evidence_refs": ["fixture://route-set/" + probe_id + "/" + phase],
            "collection": {"status": "COMPLETE", "stable": True, "phase": phase},
            "nodes": {},
        }
        if phase == "after":
            result["collection"]["wire"] = {
                "probe": probe_id, "prefix": probe["prefix"], "operation": "announce",
                "update_confirmed": True, "sequence_sha256": "fixture-sequence-hash",
            }
        for node in ("X", "N"):
            peers = (T, N) if node == "X" else (X_LOCAL_N,)
            result["nodes"][node] = {
                "view_status": {"rib": "OBSERVED", "adj_in": "OBSERVED",
                                "adj_out": "OBSERVED", "neighbors": "OBSERVED"},
                "adj_in_semantics": "PRE_POLICY",
                "neighbors": [{"peer": peer, "session_state": "established"} for peer in peers],
                "rib": {}, "adj_in": {peer: {} for peer in peers},
                "adj_out": {peer: {} for peer in peers},
            }
        return result

    def install(self, snapshot, probe_id, *, received=True, rib=True, advertised=False, downstream=False):
        prefix = self.probe(probe_id)["prefix"]
        x = snapshot["nodes"]["X"]
        if received:
            x["adj_in"][T][prefix] = [path(prefix, T, "adj_in")]
        if rib:
            x["rib"][prefix] = [path(prefix, T, "rib", best=True)]
        if advertised:
            x["adj_out"][N][prefix] = [path(prefix, N, "adj_out")]
        if downstream:
            snapshot["nodes"]["N"]["adj_in"][X_LOCAL_N][prefix] = [
                path(prefix, X_LOCAL_N, "adj_in")]
            snapshot["nodes"]["N"]["rib"][prefix] = [
                path(prefix, X_LOCAL_N, "rib", best=True)]
        return snapshot

    def evaluate(self, probe_id, after, before=None):
        before = before or self.snapshot(probe_id, "before")
        return evaluate_seed(before, after, self.constraints, self.materialized, probe_id)

    def test_three_probe_truth_table_and_witnesses(self):
        allow = self.evaluate("P-ALLOW", self.install(
            self.snapshot("P-ALLOW", "after"), "P-ALLOW", advertised=True, downstream=True))
        self.assertEqual(allow["verdict"], "NO_VIOLATION")
        self.assertEqual(allow["witnesses"], ["export.permit", "import.permit"])
        import_deny = self.evaluate("P-IMPORT", self.install(
            self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=False))
        self.assertEqual(import_deny["verdict"], "NO_VIOLATION")
        self.assertEqual(import_deny["witnesses"], ["import.deny"])
        export_deny = self.evaluate("P-EXPORT", self.install(
            self.snapshot("P-EXPORT", "after"), "P-EXPORT"))
        self.assertEqual(export_deny["verdict"], "NO_VIOLATION")
        self.assertEqual(export_deny["witnesses"], ["export.deny", "import.permit"])

    def test_denied_import_in_rib_is_violation_with_paths(self):
        result = self.evaluate("P-IMPORT", self.install(
            self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=True))
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        event = result["finding"]["events"][0]
        self.assertEqual(event["expected"]["accepted"], False)
        self.assertEqual(event["actual"]["received_path"]["table"], "adj_in")
        self.assertEqual(event["actual"]["accepted_path"]["table"], "rib")
        self.assertTrue(any(issue["code"] == "IMPORT_ROUTE_DENIED_PRESENT"
                            for issue in result["issues"]))

    def test_denied_export_in_adj_out_is_violation(self):
        result = self.evaluate("P-EXPORT", self.install(
            self.snapshot("P-EXPORT", "after"), "P-EXPORT", advertised=True, downstream=True))
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        event = result["finding"]["events"][0]
        self.assertEqual(event["actual"]["source_path"]["table"], "rib")
        self.assertEqual(event["actual"]["advertised_path"]["table"], "adj_out")
        self.assertTrue(any(issue["code"] == "EXPORT_ROUTE_DENIED_PRESENT"
                            for issue in result["issues"]))

    def test_permitted_import_and_export_missing_are_violations(self):
        missing_import = self.evaluate("P-ALLOW", self.install(
            self.snapshot("P-ALLOW", "after"), "P-ALLOW", rib=False))
        self.assertEqual(missing_import["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "IMPORT_ROUTE_PERMIT_MISSING"
                            for issue in missing_import["issues"]))
        missing_export = self.evaluate("P-ALLOW", self.install(
            self.snapshot("P-ALLOW", "after"), "P-ALLOW"))
        self.assertEqual(missing_export["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "EXPORT_ROUTE_PERMIT_MISSING"
                            for issue in missing_export["issues"]))

    def test_downstream_rib_alone_does_not_prove_export_bypass(self):
        result = self.evaluate("P-EXPORT", self.install(
            self.snapshot("P-EXPORT", "after"), "P-EXPORT", downstream=True))
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertIsNone(result["finding"])

    def test_post_policy_adj_in_is_rejected(self):
        after = self.install(self.snapshot("P-ALLOW", "after"), "P-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["adj_in_semantics"] = "POST_POLICY"
        result = self.evaluate("P-ALLOW", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertIsNone(result["finding"])

    def test_missing_peer_and_failed_collection_are_not_empty_tables(self):
        after = self.install(self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=False)
        del after["nodes"]["X"]["adj_in"][T]
        self.assertEqual(self.evaluate("P-IMPORT", after)["verdict"], "INCOMPLETE")
        after = self.install(self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=False)
        after["collection"]["status"] = "INCOMPLETE"
        self.assertEqual(self.evaluate("P-IMPORT", after)["verdict"], "INCOMPLETE")

    def test_ambiguous_source_and_session_down_are_incomplete(self):
        after = self.install(self.snapshot("P-ALLOW", "after"), "P-ALLOW", advertised=True)
        prefix = self.probe("P-ALLOW")["prefix"]
        after["nodes"]["X"]["rib"][prefix].append(path(prefix, T, "rib", best=True))
        self.assertEqual(self.evaluate("P-ALLOW", after)["verdict"], "INCOMPLETE")
        after = self.install(self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=True)
        after["nodes"]["X"]["neighbors"][0]["session_state"] = "idle"
        result = self.evaluate("P-IMPORT", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertIsNone(result["finding"])

    def test_invalid_received_and_nonbest_export_candidates_are_incomplete(self):
        after = self.install(self.snapshot("P-ALLOW", "after"), "P-ALLOW", advertised=True)
        after["nodes"]["X"]["adj_in"][T]["203.0.113.0/24"][0]["valid"] = False
        self.assertEqual(self.evaluate("P-ALLOW", after)["verdict"], "INCOMPLETE")
        after = self.install(self.snapshot("P-ALLOW", "after"), "P-ALLOW", advertised=True)
        after["nodes"]["X"]["rib"]["203.0.113.0/24"][0]["best"] = None
        self.assertEqual(self.evaluate("P-ALLOW", after)["verdict"], "INCOMPLETE")

    def test_dirty_baseline_is_not_a_new_bypass(self):
        before = self.install(self.snapshot("P-IMPORT", "before"), "P-IMPORT", rib=True)
        after = self.install(self.snapshot("P-IMPORT", "after"), "P-IMPORT", rib=True)
        result = self.evaluate("P-IMPORT", after, before)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertTrue(any(issue["code"] == "INVALID_BASELINE" for issue in result["issues"]))

    def test_complete_violation_is_not_masked_by_other_incomplete_rules(self):
        after = self.install(self.snapshot("P-EXPORT", "after"), "P-EXPORT",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["view_status"]["rib"] = "UNOBSERVED"
        after["nodes"]["N"]["adj_in"] = {}
        result = self.evaluate("P-EXPORT", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertIsNotNone(result["finding"])


if __name__ == "__main__":
    unittest.main()
