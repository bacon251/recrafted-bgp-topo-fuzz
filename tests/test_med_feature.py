import copy
import json
from pathlib import Path
import tempfile
import unittest

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.constraints import extract_constraints
from bgptopofuzz.errors import ExperimentError, UnsupportedExperiment
from bgptopofuzz.features import merge_feature_overlay
from bgptopofuzz.frr import render_frr
from bgptopofuzz.frr_effective import route_map_check
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.model import compile_experiment, evaluate_declared_policy
from fixture_support import daemon_evidence, prefix_texts
from test_oracle import RouteSetOracleTests


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "import-export-base.json"
OVERLAY = ROOT / "examples" / "med-filter-overlay.json"


def merged_example():
    raw = json.loads(BASE.read_text(encoding="utf-8"))
    overlay = json.loads(OVERLAY.read_text(encoding="utf-8"))
    return merge_feature_overlay(raw, overlay)


class MedFeatureModelTests(unittest.TestCase):
    def setUp(self):
        self.merged = merged_example()
        self.artifacts = compile_experiment(self.merged)

    def test_overlay_preserves_base_and_appends_med_semantics(self):
        base = compile_experiment(json.loads(BASE.read_text()))
        merged = self.artifacts["materialized"]
        self.assertEqual(merged["topology"]["policies"][0]["statements"][:1],
                         base["materialized"]["topology"]["policies"][0]["statements"])
        self.assertEqual(merged["injection"]["probes"][:3],
                         base["materialized"]["injection"]["probes"])
        self.assertEqual(len(merged["injection"]["probes"]), 5)
        allow = next(rule for rule in self.artifacts["constraints"]["rules"]
                     if rule["probe"] == "P-MED-ALLOW" and rule["direction"] == "import")
        deny = next(rule for rule in self.artifacts["constraints"]["rules"]
                    if rule["probe"] == "P-MED-DENY" and rule["direction"] == "import")
        self.assertEqual(allow["expected"]["decision"], "accept")
        self.assertEqual(allow["expected"]["output_attributes"]["med"], 200)
        self.assertEqual(deny["expected"]["decision"], "reject")
        self.assertEqual(self.artifacts["fuzzer_binding"]["seeds"][-2]["med"], 100)
        self.assertEqual(self.artifacts["fuzzer_binding"]["seeds"][-1]["med"], 101)

    def test_frr_and_effective_ast_contain_match_and_set_metric(self):
        materialized = self.artifacts["materialized"]
        config = render_frr(materialized)[0]["frr/X.conf"]
        self.assertIn("route-map X-import-T permit 20", config)
        self.assertIn("match metric 100", config)
        self.assertIn("set metric 200", config)
        self.assertIn("route-map X-import-T deny 30", config)
        self.assertIn("match metric 101", config)
        self.assertIn("neighbor 10.0.23.2 attribute-unchanged med", config)
        policy = materialized["topology"]["policies"][0]
        daemon = daemon_evidence(materialized)
        ast = next(check for check in daemon["checks"]
                   if check["type"] == "DAEMON_POLICY_AST" and check["policy"] == policy["id"])
        self.assertEqual(route_map_check(policy, {policy["id"]: {"rules": ast["actual"]}})["status"],
                         "SATISFIED")

    def test_projection_contains_med_and_shared_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            compile_path(BASE, root / "compiled", feature=OVERLAY)
            manifest = project_fuzzer(root / "compiled", root / "projection")
            self.assertEqual(len(manifest["ordered_seeds"]), 5)
            allow = read_json(root / "projection/seeds/P-MED-ALLOW/wire.json")
            self.assertEqual(allow["packets"][2]["update"]["med"], 100)
            self.assertEqual(allow["packets"][2]["update"]["prefix"], "203.0.113.0/25")
            deny = read_json(root / "projection/seeds/P-MED-DENY/wire.json")
            self.assertEqual(deny["packets"][2]["update"]["med"], 101)
            base = read_json(root / "projection/seeds/P-ALLOW/wire.json")
            self.assertIsNone(base["packets"][2]["update"]["med"])
            reference = (root / "projection/reference.xml").read_text()
            self.assertIn("<Value>04</Value>", reference)
            self.assertIn('type="Value32"', reference)

    def test_overlay_cannot_override_base_probe_or_feature_type(self):
        overlay = json.loads(OVERLAY.read_text())
        overlay["probes"][0]["id"] = "P-ALLOW"
        with self.assertRaisesRegex(ExperimentError, "override a base probe"):
            merge_feature_overlay(json.loads(BASE.read_text()), overlay)
        overlay = json.loads(OVERLAY.read_text())
        overlay["type"] = "unknown"
        with self.assertRaises(UnsupportedExperiment):
            merge_feature_overlay(json.loads(BASE.read_text()), overlay)


class MedOracleTests(RouteSetOracleTests):
    @classmethod
    def setUpClass(cls):
        cls.materialized = compile_experiment(merged_example())["materialized"]
        cls.constraints = extract_constraints(
            cls.materialized, daemon_evidence(cls.materialized), prefix_texts())

    def install(self, snapshot, probe_id, **kwargs):
        snapshot = super().install(snapshot, probe_id, **kwargs)
        probe = self.probe(probe_id)
        if "med" not in probe:
            return snapshot
        prefix = probe["prefix"]
        expected_med = 200 if probe_id == "P-MED-ALLOW" else probe["med"]
        for path in snapshot["nodes"]["X"]["adj_in"]["10.0.12.1"].get(prefix, []):
            path["med"] = probe["med"]
        for path in snapshot["nodes"]["X"]["rib"].get(prefix, []):
            path["med"] = expected_med
        for path in snapshot["nodes"]["X"]["adj_out"]["10.0.23.2"].get(prefix, []):
            path["med"] = expected_med
        for path in snapshot["nodes"]["N"]["adj_in"]["10.0.23.1"].get(prefix, []):
            path["med"] = expected_med
        for path in snapshot["nodes"]["N"]["rib"].get(prefix, []):
            path["med"] = expected_med
        return snapshot

    def test_med_allow_transforms_and_preserves(self):
        result = self.evaluate("P-MED-ALLOW", self.install(
            self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
            advertised=True, downstream=True))
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
        self.assertEqual(statuses["R4:PARSE_MED"], "SATISFIED")
        self.assertEqual(statuses["R3:IMPORT_MED"], "SATISFIED")
        self.assertEqual(statuses["R3:EXPORT_MED:10.0.23.2"], "SATISFIED")
        self.assertEqual(statuses["R5:DOWNSTREAM_MED:10.0.23.2"], "SATISFIED")

    def test_med_deny_filter(self):
        result = self.evaluate("P-MED-DENY", self.install(
            self.snapshot("P-MED-DENY", "after"), "P-MED-DENY", rib=False))
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertIn("import.deny", result["witnesses"])

    def test_med_parse_value_mismatch(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["adj_in"]["10.0.12.1"]["203.0.113.0/25"][0]["med"] = 101
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R4:PARSE_MED" for issue in result["issues"]))

    def test_med_import_transform_mismatch(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["rib"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R3:IMPORT_MED" for issue in result["issues"]))

    def test_med_export_mismatch(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["adj_out"]["10.0.23.2"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R3:EXPORT_MED:10.0.23.2" for issue in result["issues"]))

    def test_med_downstream_mismatch(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["rib"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R5:DOWNSTREAM_MED:10.0.23.2" for issue in result["issues"]))

    def test_downstream_import_transform_is_applied_before_rib_comparison(self):
        from bgptopofuzz.oracle import evaluate_seed
        constraints = copy.deepcopy(self.constraints)
        assignment = constraints["nodes"]["N"]["peers"]["10.0.23.1"]["import"]
        assignment["policies"] = [{"name": "DOWNSTREAM_SET", "statements": [{
            "action": "accept", "conditions": [], "name": "10", "sequence": 10,
            "set_clauses": ["metric 300"],
        }]}]
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["rib"]["203.0.113.0/25"][0]["med"] = 300
        result = evaluate_seed(self.snapshot("P-MED-ALLOW", "before"), after,
                               constraints, self.materialized, "P-MED-ALLOW")
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        rule = next(rule for rule in result["rules"] if rule["rule"] == "R5:DOWNSTREAM_MED:10.0.23.2")
        self.assertEqual(rule["expected"]["med"], 300)

    def test_downstream_session_down_cannot_use_stale_attributes_for_finding(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["neighbors"][0]["session_state"] = "idle"
        after["nodes"]["N"]["adj_in"]["10.0.23.1"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_injection_session_down_cannot_use_stale_attributes_for_finding(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["neighbors"][0]["session_state"] = "idle"
        after["nodes"]["X"]["adj_in"]["10.0.12.1"]["203.0.113.0/25"][0]["med"] = 101
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_ebgp_default_med_removal_requires_independent_unchanged_evidence(self):
        from bgptopofuzz.oracle import evaluate_seed
        for actual_med, expected_verdict in ((200, "CONSTRAINT_VIOLATION"), (None, "NO_VIOLATION")):
            with self.subTest(actual_med=actual_med):
                constraints = copy.deepcopy(self.constraints)
                constraints["nodes"]["X"]["peers"]["10.0.23.2"]["attribute_unchanged_med"] = False
                after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                                     advertised=True, downstream=True)
                for node, table, peer in (("X", "adj_out", "10.0.23.2"),
                                          ("N", "adj_in", "10.0.23.1"), ("N", "rib", None)):
                    paths = after["nodes"][node][table] if peer is None else after["nodes"][node][table][peer]
                    paths["203.0.113.0/25"][0]["med"] = actual_med
                result = evaluate_seed(self.snapshot("P-MED-ALLOW", "before"), after,
                                       constraints, self.materialized, "P-MED-ALLOW")
                self.assertEqual(result["verdict"], expected_verdict)

    def test_med_downstream_receive_mismatch_is_violation(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["adj_in"]["10.0.23.1"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R5:RECEIVE_MED:10.0.23.2"
                            for issue in result["issues"]))

    def test_advertised_route_with_missing_downstream_is_incomplete(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=False)
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
        self.assertEqual(statuses["R5:DOWNSTREAM_IMPORT_ROUTE_SET:10.0.23.2"], "INCOMPLETE")
        self.assertEqual(statuses["R5:DOWNSTREAM_MED:10.0.23.2"], "INCOMPLETE")

    def test_med_deny_in_rib_is_route_set_violation(self):
        result = self.evaluate("P-MED-DENY", self.install(
            self.snapshot("P-MED-DENY", "after"), "P-MED-DENY", rib=True))
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")

    def test_med_missing_attribute_is_not_unobserved(self):
        after = self.install(self.snapshot("P-MED-ALLOW", "after"), "P-MED-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["rib"]["203.0.113.0/25"][0]["med"] = None
        result = self.evaluate("P-MED-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "ATTRIBUTE_UNEXPECTED_ABSENT" for issue in result["issues"]))


if __name__ == "__main__":
    unittest.main()
