import json
from pathlib import Path
import tempfile
import unittest

from bgptopofuzz.constraints import extract_constraints
from bgptopofuzz.features import merge_feature_overlay
from bgptopofuzz.frr import render_frr
from bgptopofuzz.frr_runtime import selection_origin_checks, write_plan
from bgptopofuzz.model import compile_experiment
from bgptopofuzz.runner import baseline_issues_for_probe
from fixture_support import daemon_evidence, prefix_texts
from test_oracle import RouteSetOracleTests, path as make_path


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "selection-base.json"
OVERLAY = ROOT / "examples" / "selection-overlay.json"
T1 = "10.0.12.1"
T2 = "10.0.42.1"
N = "10.0.23.2"
X_N = "10.0.23.1"


def merged_example():
    return merge_feature_overlay(json.loads(BASE.read_text()), json.loads(OVERLAY.read_text()))


class SelectionModelTests(unittest.TestCase):
    def test_candidates_and_static_origins_are_materialized(self):
        artifacts = compile_experiment(merged_example())
        for probe in artifacts["materialized"]["injection"]["probes"]:
            if "selection" not in probe:
                continue
            candidates = probe["selection"]["candidates"]
            self.assertEqual(candidates["T1"]["next_hop"], T1)
            self.assertEqual(candidates["T2"]["next_hop"], T2)
            self.assertEqual(probe["med"], candidates["T1"]["med"])
        config = render_frr(artifacts["materialized"])[0]["frr/T2.conf"]
        self.assertIn("ip route 203.0.113.0/25 Null0", config)
        self.assertIn("network 203.0.113.0/25 route-map ORIGIN_MED_P-SELECT-T2_T2", config)
        self.assertIn("route-map ORIGIN_MED_P-SELECT-T2_T2 permit 10", config)
        self.assertIn("set metric 10", config)
        self.assertIn("ip route 198.51.100.0/25 Null0", config)
        self.assertIn("set metric 100", config)

    def test_static_routes_are_assigned_to_staticd_config_not_zebra(self):
        materialized = compile_experiment(merged_example())["materialized"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            compiled = root / "compiled"
            (compiled / "frr").mkdir(parents=True)
            for filename, config in render_frr(materialized)[0].items():
                (compiled / filename).write_text(config, encoding="utf-8")
            plan = write_plan(compiled, materialized, root / "plan-output")
            zebra = (plan / "configs/T2-zebra.conf").read_text(encoding="utf-8")
            static = (plan / "configs/T2-static.conf").read_text(encoding="utf-8")
        self.assertNotIn("ip route ", zebra)
        self.assertIn("ip route 203.0.113.0/25 Null0", static)
        self.assertIn("ip route 198.51.100.0/25 Null0", static)

    def test_lowest_med_rejects_different_neighboring_autonomous_systems(self):
        changed = merged_example()
        next(node for node in changed["topology"]["nodes"] if node["id"] == "T2")["as"] = 65041
        with self.assertRaisesRegex(ValueError, "same neighboring AS"):
            compile_experiment(changed)


class SelectionOriginEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.materialized = compile_experiment(merged_example())["materialized"]

    def raw_rib(self):
        routes = {}
        for probe in self.materialized["injection"]["probes"]:
            if "selection" not in probe:
                continue
            candidate = next(candidate for candidate in probe["selection"]["candidates"].values()
                             if candidate["originate"])
            routes[probe["prefix"]] = [{
                "peerId": candidate["next_hop"],
                "valid": True,
                "bestpath": True,
                "metric": candidate["med"],
                "path": " ".join(str(asn) for asn in candidate["as_path"]),
                "origin": candidate["origin"],
                "nexthops": [{"ip": candidate["next_hop"]}],
            }]
        return {"routes": routes}

    def test_static_origin_candidates_match_actual_dut_rib(self):
        checks = selection_origin_checks(self.materialized, self.raw_rib())
        self.assertEqual(len(checks), 2)
        self.assertTrue(all(check["status"] == "SATISFIED" for check in checks))

    def test_missing_static_origin_is_incomplete(self):
        raw = self.raw_rib()
        raw["routes"].pop("203.0.113.0/25")
        checks = selection_origin_checks(self.materialized, raw)
        selected = next(check for check in checks if check["probe"] == "P-SELECT-T2")
        self.assertEqual(selected["status"], "INCOMPLETE")

    def test_ambiguous_static_origin_is_incomplete(self):
        raw = self.raw_rib()
        prefix = "203.0.113.0/25"
        raw["routes"][prefix].append(dict(raw["routes"][prefix][0]))
        checks = selection_origin_checks(self.materialized, raw)
        selected = next(check for check in checks if check["probe"] == "P-SELECT-T2")
        self.assertEqual(selected["status"], "INCOMPLETE")

    def test_wrong_static_origin_attributes_are_config_mismatch(self):
        raw = self.raw_rib()
        raw["routes"]["203.0.113.0/25"][0]["metric"] = 100
        checks = selection_origin_checks(self.materialized, raw)
        selected = next(check for check in checks if check["probe"] == "P-SELECT-T2")
        self.assertEqual(selected["status"], "CONFIG_MISMATCH")
        self.assertEqual(selected["expected"]["med"], 10)
        self.assertEqual(selected["actual"]["med"], 100)


class SelectionOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.materialized = compile_experiment(merged_example())["materialized"]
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
            "evidence_refs": ["fixture://selection/" + probe_id + "/" + phase],
            "collection": {"status": "COMPLETE", "stable": True, "phase": phase},
            "nodes": {},
        }
        if phase == "after":
            result["collection"]["wire"] = {
                "probe": probe_id, "prefix": probe["prefix"], "operation": "announce",
                "update_confirmed": True, "sequence_sha256": "fixture-selection-sequence",
            }
        for node in ("X", "N"):
            peers = (T1, N, T2) if node == "X" else (X_N,)
            result["nodes"][node] = {
                "view_status": {"rib": "OBSERVED", "adj_in": "OBSERVED",
                                "adj_out": "OBSERVED", "neighbors": "OBSERVED"},
                "adj_in_semantics": "PRE_POLICY",
                "neighbors": [{"peer": peer, "session_state": "established"} for peer in peers],
                "rib_default_local_pref": 100,
                "rib": {}, "adj_in": {peer: {} for peer in peers},
                "adj_out": {peer: {} for peer in peers},
            }
        return result

    def evaluate(self, probe_id, after, before=None):
        before = before or self.snapshot(probe_id, "before")
        from bgptopofuzz.oracle import evaluate_seed
        return evaluate_seed(before, after, self.constraints, self.materialized, probe_id)

    def install(self, snapshot, probe_id, **kwargs):
        snapshot = RouteSetOracleTests.install(self, snapshot, probe_id, **kwargs)
        if "selection" not in self.probe(probe_id):
            return snapshot
        selection = self.probe(probe_id)["selection"]
        prefix = self.probe(probe_id)["prefix"]
        expected = selection["expected_best"]
        speaker = self.materialized["injection"]["speaker"]
        for path in snapshot["nodes"]["X"]["adj_in"][T1].get(prefix, []):
            path["med"] = selection["candidates"][speaker]["med"]
        for path in snapshot["nodes"]["X"]["rib"].get(prefix, []):
            if path["peer"] == selection["candidates"][speaker]["next_hop"]:
                path["med"] = selection["candidates"][speaker]["med"]
                path["best"] = speaker == expected
        for candidate_id, configured in selection["candidates"].items():
            if candidate_id == self.materialized["injection"]["speaker"]:
                continue
            peer = configured["next_hop"]
            candidate = make_path(prefix, peer, "rib", best=candidate_id == expected)
            candidate["med"] = configured["med"]
            candidate["as_path"] = [{"type": 2, "asns": configured["as_path"]}]
            snapshot["nodes"]["X"]["rib"].setdefault(prefix, []).append(candidate)
        best_med = selection["candidates"][expected]["med"]
        for path in snapshot["nodes"]["X"]["adj_out"][N].get(prefix, []):
            path["med"] = best_med
        for path in snapshot["nodes"]["N"]["adj_in"][X_N].get(prefix, []):
            path["med"] = best_med
        for path in snapshot["nodes"]["N"]["rib"].get(prefix, []):
            path["med"] = best_med
        return snapshot

    def test_both_expected_best_candidates(self):
        for probe_id in ("P-SELECT-T1", "P-SELECT-T2"):
            with self.subTest(probe=probe_id):
                result = self.evaluate(probe_id, self.install(
                    self.snapshot(probe_id, "after"), probe_id, advertised=True, downstream=True))
                self.assertEqual(result["verdict"], "NO_VIOLATION")
                statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
                self.assertEqual(statuses["R6:BEST_PATH"], "SATISFIED")
                self.assertEqual(statuses["R6:EXPORT_BEST_PATH:10.0.23.2"], "SATISFIED")

    def test_frr_omitted_non_best_flag_is_false_in_complete_rib(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"]:
            if path["peer"] == T1:
                path["best"] = None
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        selected = next(rule for rule in result["rules"] if rule["rule"] == "R6:BEST_PATH")
        self.assertEqual(selected["status"], "SATISFIED")
        for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"]:
            path["best"] = None
        self.assertEqual(self.evaluate("P-SELECT-T2", after)["verdict"], "INCOMPLETE")

    def test_wrong_actual_best_is_violation(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"]:
            path["best"] = path["peer"] == T1
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "BEST_PATH_CONSTRAINT" for issue in result["issues"]))

    def test_export_cannot_create_violation_when_best_prerequisites_are_incomplete(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        after["nodes"]["X"].pop("rib_default_local_pref")
        after["nodes"]["X"]["adj_out"]["10.0.23.2"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
        self.assertEqual(statuses["R6:BEST_PATH"], "INCOMPLETE")
        self.assertEqual(statuses["R6:EXPORT_BEST_PATH:10.0.23.2"], "NOT_APPLICABLE")

    def test_wrong_export_med_is_violation(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["adj_out"]["10.0.23.2"]["203.0.113.0/25"][0]["med"] = 100
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R6:EXPORT_BEST_PATH:10.0.23.2"
                            for issue in result["issues"]))

    def test_candidate_session_down_is_incomplete(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        neighbor = next(neighbor for neighbor in after["nodes"]["X"]["neighbors"]
                        if neighbor["peer"] == T2)
        neighbor["session_state"] = "idle"
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
        self.assertEqual(statuses["R6:BEST_PATH"], "INCOMPLETE")
        self.assertEqual(statuses["R6:EXPORT_BEST_PATH:10.0.23.2"], "NOT_APPLICABLE")

    def test_missing_candidate_is_incomplete(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["rib"]["203.0.113.0/25"] = [
            path for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"] if path["peer"] == T1]
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_metric_tie_is_incomplete(self):
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"]:
            path["med"] = 10
        result = self.evaluate("P-SELECT-T2", after)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_unmodeled_selection_priorities_are_incomplete(self):
        for mutation in ("local_pref", "as_path", "aigp", "missing_default_local_pref"):
            with self.subTest(mutation=mutation):
                after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                                     advertised=True, downstream=True)
                if mutation == "missing_default_local_pref":
                    after["nodes"]["X"].pop("rib_default_local_pref")
                else:
                    path = next(path for path in after["nodes"]["X"]["rib"]["203.0.113.0/25"]
                                if path["peer"] == T1)
                    if mutation == "local_pref":
                        path["local_pref"] = 200
                    elif mutation == "as_path":
                        path["as_path"].append({"type": 2, "asns": [65010]})
                    else:
                        path["aigp"] = [{"type": 1, "metric": 1}]
                result = self.evaluate("P-SELECT-T2", after)
                self.assertEqual(result["verdict"], "INCOMPLETE")
                selected = next(rule for rule in result["rules"] if rule["rule"] == "R6:BEST_PATH")
                self.assertEqual(selected["status"], "INCOMPLETE")

    def test_static_origin_baseline_is_allowed(self):
        before = self.install(self.snapshot("P-SELECT-T2", "before"), "P-SELECT-T2",
                              received=False, rib=False)
        self.assertEqual(baseline_issues_for_probe(before, self.materialized, "P-SELECT-T2"), [])
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        result = self.evaluate("P-SELECT-T2", after, before)
        self.assertEqual(result["verdict"], "NO_VIOLATION")

    def test_static_origin_baseline_is_allowed_but_t1_residual_is_invalid(self):
        before = self.install(self.snapshot("P-SELECT-T2", "before"), "P-SELECT-T2", rib=False)
        t1_path = make_path("203.0.113.0/25", T1, "rib", best=True)
        t1_path["med"] = 100
        before["nodes"]["X"]["rib"]["203.0.113.0/25"] = [t1_path]
        self.assertTrue(any(problem["code"] == "INVALID_BASELINE" for problem in
                            baseline_issues_for_probe(before, self.materialized, "P-SELECT-T2")))
        after = self.install(self.snapshot("P-SELECT-T2", "after"), "P-SELECT-T2",
                             advertised=True, downstream=True)
        result = self.evaluate("P-SELECT-T2", after, before)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertTrue(any(issue["code"] == "INVALID_BASELINE" for issue in result["issues"]))


if __name__ == "__main__":
    unittest.main()
