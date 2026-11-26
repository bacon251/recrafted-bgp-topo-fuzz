import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bgptopofuzz.campaign import load_campaign, run_campaign
from bgptopofuzz.compiler import compile_path
from bgptopofuzz.constraints import extract_constraints
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json, write_json
from fixture_support import daemon_evidence, prefix_texts

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "import-export-base.json"
MED = ROOT / "examples" / "med-filter-overlay.json"


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.frr_root = self.root / "frr-root"
        self.frr_root.mkdir()
        self.protofuzzer = self.root / "protofuzzer"
        self.protofuzzer.write_text("fixture-binary", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def make_group(self, group_id, feature=None):
        compiled = self.root / (group_id + "-compiled")
        projection = self.root / (group_id + "-projection")
        compile_path(BASE, compiled, frr=True, feature=feature)
        project_fuzzer(compiled, projection)
        materialized = read_json(compiled / "materialized.json")
        constraints = extract_constraints(
            materialized, daemon_evidence(materialized), prefix_texts())
        constraints_path = self.root / (group_id + "-constraints.json")
        write_json(constraints_path, constraints)
        return {
            "id": group_id,
            "compiled": str(compiled),
            "projection": str(projection),
            "constraints": str(constraints_path),
        }

    def write_manifest(self, groups):
        path = self.root / "campaign.json"
        write_json(path, {
            "schema_version": "bgptopofuzz.campaign/v1",
            "name": "campaign-test",
            "groups": groups,
        })
        return path

    def execute(self, manifest, statuses):
        calls = []

        def fake_runner(compiled, projection, constraints, frr_root, protofuzzer, output, replays):
            group_id = Path(compiled).name.removesuffix("-compiled")
            calls.append({"id": group_id, "output": str(output), "replays": replays})
            Path(output).mkdir(parents=True)
            verdict = statuses[group_id]
            result = {
                "verdict": verdict,
                "attempts": [],
                "comparison": {"compared": True, "equal": verdict != "INCOMPLETE"},
            }
            write_json(Path(output) / "group-result.json", result)
            return result

        with patch("bgptopofuzz.campaign.binary_metadata", return_value={"version": "bgpd version 10.7.1"}), \
                patch("bgptopofuzz.campaign.sha256_file", side_effect=lambda path:
                      hashlib.sha256(Path(path).read_bytes()).hexdigest()):
            result = run_campaign(manifest, self.frr_root, self.protofuzzer,
                                  self.root / "campaign-output", replays=2,
                                  group_runner=fake_runner)
        return result, calls

    def test_two_groups_run_sequentially_with_independent_outputs(self):
        groups = [self.make_group("base"), self.make_group("med", str(MED))]
        manifest = self.write_manifest(groups)
        result, calls = self.execute(manifest, {"base": "NO_VIOLATION", "med": "NO_VIOLATION"})
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertEqual([call["id"] for call in calls], ["base", "med"])
        self.assertEqual(len({call["output"] for call in calls}), 2)
        self.assertTrue(all(call["replays"] == 2 for call in calls))
        self.assertFalse(result["feedback_enabled"])
        progress = read_json(self.root / "campaign-output/campaign-progress.json")
        self.assertEqual(progress["pending"], [])
        self.assertEqual(len(progress["completed"]), 2)
        preflight = read_json(self.root / "campaign-output/campaign-preflight.json")
        self.assertEqual(len({group["fingerprint_sha256"] for group in preflight["groups"]}), 2)

    def test_duplicate_semantic_group_is_rejected(self):
        group = self.make_group("base")
        duplicate = dict(group, id="base-copy")
        manifest = self.write_manifest([group, duplicate])
        with self.assertRaisesRegex(ExperimentError, "duplicate ConfigurationGroup"):
            load_campaign(manifest)

    def test_projection_binding_mismatch_is_rejected_before_execution(self):
        base = self.make_group("base")
        med = self.make_group("med", str(MED))
        med["projection"] = base["projection"]
        manifest = self.write_manifest([med])
        with self.assertRaisesRegex(ExperimentError, "projection and FuzzerBinding hashes differ"):
            load_campaign(manifest)

    def test_tampered_configuration_file_is_rejected(self):
        group = self.make_group("base")
        config = Path(group["compiled"]) / "frr/X.conf"
        config.write_text(config.read_text(encoding="utf-8") + "! tampered\n", encoding="utf-8")
        manifest = self.write_manifest([group])
        with self.assertRaisesRegex(ExperimentError, "config file hash differs"):
            load_campaign(manifest)

    def test_wrong_frr_version_is_rejected_before_output_or_execution(self):
        manifest = self.write_manifest([self.make_group("base")])
        output = self.root / "campaign-output"
        with patch("bgptopofuzz.campaign.binary_metadata",
                   return_value={"version": "bgpd version 9.9"}), \
                patch("bgptopofuzz.campaign.sha256_file", side_effect=lambda path:
                      hashlib.sha256(Path(path).read_bytes()).hexdigest()):
            with self.assertRaisesRegex(ExperimentError, "FRR runtime version differs"):
                run_campaign(manifest, self.frr_root, self.protofuzzer, output,
                             group_runner=lambda *args: self.fail("runner must not execute"))
        self.assertFalse(output.exists())

    def test_violation_is_not_hidden_by_another_incomplete_group(self):
        groups = [self.make_group("base"), self.make_group("med", str(MED))]
        manifest = self.write_manifest(groups)
        result, calls = self.execute(manifest, {
            "base": "INCOMPLETE", "med": "CONSTRAINT_VIOLATION",
        })
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(len(calls), 2)
        self.assertEqual([group["verdict"] for group in result["groups"]],
                         ["INCOMPLETE", "CONSTRAINT_VIOLATION"])


if __name__ == "__main__":
    unittest.main()
