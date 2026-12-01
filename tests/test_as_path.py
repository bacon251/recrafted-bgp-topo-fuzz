import copy
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from bgptopofuzz.as_path import (
    decode_segments, encode_segments, normalize_declared_segments, observed_segments,
    policy_text, seed_segments,
)
from bgptopofuzz.compiler import compile_path
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.fuzzer import project_fuzzer, wire_records
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.model import compile_experiment

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples/import-export-base.json"
POLICY = ROOT / "examples/aspath-policy-base.json"


class TypedASPathTests(unittest.TestCase):
    def test_declared_segments_round_trip_and_policy_text(self):
        segments = normalize_declared_segments([
            {"type": "AS_SET", "asns": [65100, 65010]},
            {"type": "AS_SEQUENCE", "asns": [65020, 65010]},
            {"type": "AS_CONFED_SEQUENCE", "asns": [65030]},
            {"type": "AS_CONFED_SET", "asns": [65050, 65040]},
        ], "probe.as_path_segments")
        self.assertEqual(segments[0], {"type": 1, "asns": [65010, 65100]})
        self.assertEqual(segments[3], {"type": 4, "asns": [65040, 65050]})
        self.assertEqual(policy_text(segments), "{65010,65100} 65020 65010 (65030) [65040,65050]")
        encoded = encode_segments(segments, 2)
        self.assertEqual(encoded[:6], bytes.fromhex("01 02 fd f2 fe 4c"))
        self.assertEqual(decode_segments(encoded, 2), segments)
        four_octet = encode_segments(segments, 4)
        self.assertEqual(len(four_octet), 10 + 10 + 6 + 10)
        self.assertEqual(decode_segments(four_octet, 4), segments)

    def test_legacy_seed_and_observer_share_structure_without_flattening_sets(self):
        self.assertEqual(seed_segments({"as_path": [65010, 65020]}),
                         [{"type": 2, "asns": [65010, 65020]}])
        observed = {"attrs": [{"type": 2, "as_paths": [
            {"segment_type": 1, "num": 2, "asns": [65020, 65010]},
        ]}]}
        self.assertEqual(observed_segments(observed), [{"type": 1, "asns": [65010, 65020]}])
        with self.assertRaisesRegex(ExperimentError, "segment evidence"):
            observed_segments({"attrs": [{"type": 2, "as_paths": [
                {"segment_type": 1, "asns": [65010]}]}]})
        with self.assertRaisesRegex(ExperimentError, "mutually exclusive"):
            seed_segments({"as_path": [65010], "as_path_segments": [
                {"type": 1, "asns": [65010]}]})

    def test_legal_seed_rejects_as0_empty_segments_and_bad_declarations(self):
        for segments in (
                [], [{"type": "AS_SET", "asns": []}],
                [{"type": "AS_SET", "asns": [0]}],
                [{"type": "AS_SET", "asns": [True]}],
                [{"type": "AS_SET", "asns": list(range(1, 257))}],
                [{"type": "AS_SET", "asns": [65010], "extra": 1}],
                {"type": "AS_SET", "asns": [65010]}):
            with self.subTest(segments=segments), self.assertRaises(ExperimentError):
                normalize_declared_segments(segments, "probe.as_path_segments")
        with self.assertRaisesRegex(ExperimentError, "truncated"):
            decode_segments(bytes.fromhex("01 02 fd f2"), 2)
        with self.assertRaisesRegex(ExperimentError, "segment type"):
            decode_segments(bytes.fromhex("05 01 fd f2"), 2)

    def test_model_keeps_typed_probe_as_single_source_of_truth(self):
        raw = json.loads(POLICY.read_text(encoding="utf-8"))
        probe = raw["injection"]["probes"][1]
        probe["as_path_segments"] = [{"type": "AS_SET", "asns": [65010]}]
        artifacts = compile_experiment(raw)
        materialized_probe = artifacts["materialized"]["injection"]["probes"][1]
        self.assertEqual(materialized_probe["as_path_segments"], [{"type": 1, "asns": [65010]}])
        self.assertNotIn("as_path", materialized_probe)
        binding = artifacts["fuzzer_binding"]["seeds"][1]
        self.assertEqual(binding["as_path_segments"], materialized_probe["as_path_segments"])
        self.assertNotIn("as_path", binding)
        rule = next(rule for rule in artifacts["constraints"]["rules"]
                    if rule["probe"] == "P-IMPORT" and rule["direction"] == "import")
        self.assertEqual(rule["expected"]["decision"], "reject")
        from bgptopofuzz.model import normalize_experiment
        normalized = normalize_experiment(raw)
        self.assertEqual(compile_experiment(normalized)["materialized"], artifacts["materialized"])
        self.assertEqual(normalize_declared_segments([{"type": 1, "asns": [65010]}], "canonical"),
                         [{"type": 1, "asns": [65010]}])
        both = copy.deepcopy(raw)
        both["injection"]["probes"][1]["as_path"] = [65010]
        with self.assertRaisesRegex(ExperimentError, "mutually exclusive"):
            compile_experiment(both)


class StructuredProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)

    def project(self, segments, four_octet=False):
        raw = json.loads(POLICY.read_text(encoding="utf-8"))
        raw["injection"]["probes"][1]["as_path_segments"] = segments
        if four_octet:
            raw["topology"]["nodes"][0]["as"] = 4200000000
            for probe in raw["injection"]["probes"]:
                probe.pop("as_path", None)
                probe["as_path_segments"] = copy.deepcopy(segments)
        source = self.root / "experiment.json"
        source.write_text(json.dumps(raw), encoding="utf-8")
        compiled = self.root / "compiled"
        projection = self.root / "projection"
        compile_path(source, compiled)
        project_fuzzer(compiled, projection)
        return compiled, projection

    def test_full_catalog_projects_as_set_without_raw_attribute_case(self):
        compiled, projection = self.project([{"type": "AS_SET", "asns": [65010]}])
        wire = read_json(projection / "seeds/P-IMPORT/wire.json")
        update = wire["packets"][2]["update"]
        attribute = next(item for item in update["attributes"] if item["type"] == 2)
        self.assertEqual(attribute["value"], "01 01 fd f2")
        self.assertEqual(attribute["flags"], 64)
        self.assertEqual(update["as_path_segments"], [{"type": 1, "asns": [65010]}])
        seed = read_json(compiled / "fuzzer-binding.json")["seeds"][1]
        resolved = ET.parse(projection / "seeds/P-IMPORT/resolved.xml").getroot()
        segment_type = next(element for element in resolved.iter("Data")
                            if element.get("type") == "SegmentType")
        segment_type.set("value", "02")
        with self.assertRaisesRegex(ExperimentError, "structured AS_PATH"):
            wire_records(resolved, read_json(compiled / "fuzzer-binding.json"), seed)

    def test_extended_length_and_four_octet_segments_are_projected(self):
        compiled, projection = self.project(
            [{"type": "AS_SEQUENCE", "asns": [4200000000] * 100}], four_octet=True)
        update = read_json(projection / "seeds/P-IMPORT/wire.json")["packets"][2]["update"]
        attribute = next(item for item in update["attributes"] if item["type"] == 2)
        self.assertEqual(attribute["flags"], 80)
        self.assertEqual(len(bytes.fromhex(attribute["value"])), 402)
        self.assertEqual(update["as_path_segments"],
                         [{"type": 2, "asns": [4200000000] * 100}])
        self.assertEqual(read_json(compiled / "fuzzer-binding.json")["open"]["my_as"], 23456)

    def test_too_many_segments_cannot_create_an_oversized_valid_update(self):
        with self.assertRaisesRegex(ExperimentError, "maximum message length"):
            self.project([{"type": "AS_SEQUENCE", "asns": [65010] * 255}
                          for _ in range(4)], four_octet=True)

    def test_mixed_attribute_length_encodings_require_another_group(self):
        with self.assertRaisesRegex(ExperimentError, "incompatible encodings"):
            self.project([{"type": "AS_SEQUENCE", "asns": [65010] * 200}])


if __name__ == "__main__":
    unittest.main()
