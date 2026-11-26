import json
from pathlib import Path
import tempfile
import unittest

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.constraints import extract_constraints
from bgptopofuzz.features import merge_feature_overlay
from bgptopofuzz.frr import render_frr
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.model import compile_experiment
from fixture_support import daemon_evidence, prefix_texts
from test_oracle import RouteSetOracleTests


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "import-export-base.json"
OVERLAY = ROOT / "examples" / "aigp-overlay.json"


def merged_example():
    return merge_feature_overlay(json.loads(BASE.read_text()), json.loads(OVERLAY.read_text()))


class AigpFeatureModelTests(unittest.TestCase):
    def test_aigp_configuration_and_projection(self):
        artifacts = compile_experiment(merged_example())
        self.assertEqual(len(artifacts["materialized"]["injection"]["probes"]), 4)
        self.assertEqual(artifacts["fuzzer_binding"]["seeds"][-1]["aigp"], 100)
        config = render_frr(artifacts["materialized"])[0]["frr/X.conf"]
        self.assertEqual(config.count(" aigp\n"), 2)
        self.assertIn("neighbor 10.0.12.1 aigp", config)
        self.assertIn("neighbor 10.0.23.2 aigp", config)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            compile_path(BASE, root / "compiled", feature=OVERLAY)
            manifest = project_fuzzer(root / "compiled", root / "projection")
            self.assertEqual(len(manifest["ordered_seeds"]), 4)
            wire = read_json(root / "projection/seeds/P-AIGP-ALLOW/wire.json")
            update = wire["packets"][2]["update"]
            self.assertEqual(update["aigp"], 100)
            self.assertEqual(update["prefix"], "192.0.2.0/25")
            attribute = update["attributes"][-1]
            self.assertEqual(attribute["type"], 26)
            self.assertEqual(attribute["value"], "01 00 0b 00 00 00 00 00 00 00 64")
            self.assertIsNone(read_json(root / "projection/seeds/P-ALLOW/wire.json")[
                "packets"][2]["update"]["aigp"])
            reference = (root / "projection/reference.xml").read_text()
            self.assertIn("AccumulatedIGPMetric", reference)


class AigpOracleTests(RouteSetOracleTests):
    @classmethod
    def setUpClass(cls):
        cls.materialized = compile_experiment(merged_example())["materialized"]
        cls.constraints = extract_constraints(
            cls.materialized, daemon_evidence(cls.materialized), prefix_texts())

    def install(self, snapshot, probe_id, **kwargs):
        snapshot = super().install(snapshot, probe_id, **kwargs)
        if "aigp" not in self.probe(probe_id):
            return snapshot
        prefix = self.probe(probe_id)["prefix"]
        for path in snapshot["nodes"]["X"]["adj_in"]["10.0.12.1"].get(prefix, []):
            path["aigp"] = [{"type": 1, "metric": 100}]
        for path in snapshot["nodes"]["X"]["rib"].get(prefix, []):
            path["aigp"] = [{"type": 1, "metric": 100}]
        for path in snapshot["nodes"]["X"]["adj_out"]["10.0.23.2"].get(prefix, []):
            path["aigp"] = [{"type": 1, "metric": 100}]
        for path in snapshot["nodes"]["N"]["adj_in"]["10.0.23.1"].get(prefix, []):
            path["aigp"] = [{"type": 1, "metric": 100}]
        for path in snapshot["nodes"]["N"]["rib"].get(prefix, []):
            path["aigp"] = [{"type": 1, "metric": 100}]
        return snapshot

    def test_aigp_is_parsed_and_preserved(self):
        result = self.evaluate("P-AIGP-ALLOW", self.install(
            self.snapshot("P-AIGP-ALLOW", "after"), "P-AIGP-ALLOW",
            advertised=True, downstream=True))
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        statuses = {rule["rule"]: rule["status"] for rule in result["rules"]}
        self.assertEqual(statuses["R4:PARSE_AIGP"], "SATISFIED")
        self.assertEqual(statuses["R3:IMPORT_AIGP"], "SATISFIED")
        self.assertEqual(statuses["R3:EXPORT_AIGP:10.0.23.2"], "SATISFIED")
        self.assertEqual(statuses["R5:DOWNSTREAM_AIGP:10.0.23.2"], "SATISFIED")

    def test_aigp_parse_mismatch(self):
        after = self.install(self.snapshot("P-AIGP-ALLOW", "after"), "P-AIGP-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["adj_in"]["10.0.12.1"]["192.0.2.0/25"][0]["aigp"] = [
            {"type": 1, "metric": 101}]
        result = self.evaluate("P-AIGP-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R4:PARSE_AIGP" for issue in result["issues"]))

    def test_aigp_import_missing_is_not_unobserved(self):
        after = self.install(self.snapshot("P-AIGP-ALLOW", "after"), "P-AIGP-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["X"]["rib"]["192.0.2.0/25"][0]["aigp"] = None
        result = self.evaluate("P-AIGP-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "ATTRIBUTE_UNEXPECTED_ABSENT" for issue in result["issues"]))

    def test_aigp_downstream_receive_mismatch(self):
        after = self.install(self.snapshot("P-AIGP-ALLOW", "after"), "P-AIGP-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["adj_in"]["10.0.23.1"]["192.0.2.0/25"][0]["aigp"] = [
            {"type": 1, "metric": 101}]
        result = self.evaluate("P-AIGP-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R5:RECEIVE_AIGP:10.0.23.2"
                            for issue in result["issues"]))

    def test_aigp_downstream_mismatch(self):
        after = self.install(self.snapshot("P-AIGP-ALLOW", "after"), "P-AIGP-ALLOW",
                             advertised=True, downstream=True)
        after["nodes"]["N"]["rib"]["192.0.2.0/25"][0]["aigp"] = [{"type": 1, "metric": 101}]
        result = self.evaluate("P-AIGP-ALLOW", after)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["rule"] == "R5:DOWNSTREAM_AIGP:10.0.23.2"
                            for issue in result["issues"]))


if __name__ == "__main__":
    unittest.main()
