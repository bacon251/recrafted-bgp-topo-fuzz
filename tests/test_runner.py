import copy
import hashlib
import ipaddress
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bgptopofuzz.__main__ import main as cli_main
from bgptopofuzz.compiler import compile_path
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.runner import enforce_seed_witnesses, validate_pcap_rows

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "import-export-base.json"
MED = ROOT / "examples" / "med-filter-overlay.json"
AIGP = ROOT / "examples" / "aigp-overlay.json"


class WireEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def projection(self, probe_id, feature=None):
        label = feature or "base"
        compiled = self.root / (label + "-compiled")
        projection = self.root / (label + "-projection")
        feature_path = None if feature is None else str(ROOT / "examples" / (feature + ".json"))
        compile_path(BASE, compiled, frr=True, feature=feature_path)
        project_fuzzer(compiled, projection)
        binding = read_json(compiled / "fuzzer-binding.json")
        seed = next(seed for seed in binding["seeds"] if seed["id"] == probe_id)
        wire = read_json(projection / "seeds" / probe_id / "wire.json")
        return binding, seed, wire

    def rows(self, binding, wire):
        packets = [bytes.fromhex(packet["hex"]) for packet in wire["packets"]]
        dut_open = bytearray(packets[0])
        dut_open[20:22] = binding["dut"]["as"].to_bytes(2, "big")
        dut_open[24:28] = ipaddress.IPv4Address(binding["dut"]["router_id"]).packed
        source = binding["transport"]["source_ip"]
        target = binding["transport"]["target_ip"]
        payloads = [
            (source, target, packets[0]),
            (target, source, bytes(dut_open)),
            (source, target, packets[1] + packets[2]),
        ]
        return [{
            "frame.number": str(index + 1),
            "tcp.stream": "1",
            "ip.src": src,
            "ip.dst": dst,
            "tcp.payload": payload.hex(),
        } for index, (src, dst, payload) in enumerate(payloads)]

    def mutate_update(self, wire, old, new):
        changed = copy.deepcopy(wire)
        packet = changed["packets"][2]
        data = bytes.fromhex(packet["hex"]).replace(old, new, 1)
        self.assertNotEqual(data, bytes.fromhex(packet["hex"]))
        packet["hex"] = data.hex(" ")
        packet["sha256"] = hashlib.sha256(data).hexdigest()
        changed["sequence_sha256"] = hashlib.sha256(b"".join(
            bytes.fromhex(item["hex"]) for item in changed["packets"])).hexdigest()
        return changed

    def test_valid_coalesced_sequence_matches_bytes_and_identity(self):
        binding, seed, wire = self.projection("P-ALLOW")
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                    wire["sequence_sha256"])
        self.assertTrue(result["update_confirmed"], result.get("error"))
        self.assertTrue(all(result["checks"].values()))
        self.assertEqual(result["sequence_sha256"], wire["sequence_sha256"])

    def test_declared_sequence_hash_is_not_copied(self):
        binding, seed, wire = self.projection("P-ALLOW")
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire, "0" * 64)
        self.assertFalse(result["update_confirmed"])
        self.assertIn("sequence hash mismatch", result["error"])

    def test_med_mismatch_is_detected_even_with_consistent_mutated_hashes(self):
        binding, seed, original = self.projection("P-MED-ALLOW", "med-filter-overlay")
        wire = self.mutate_update(original, (100).to_bytes(4, "big"), (101).to_bytes(4, "big"))
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                    wire["sequence_sha256"])
        self.assertFalse(result["update_confirmed"])
        self.assertTrue(result["checks"]["speaker_sequence_bytes"])
        self.assertFalse(result["checks"]["speaker_med"])

    def test_aigp_mismatch_is_detected_even_with_consistent_mutated_hashes(self):
        binding, seed, original = self.projection("P-AIGP-ALLOW", "aigp-overlay")
        wire = self.mutate_update(original, (100).to_bytes(8, "big"), (101).to_bytes(8, "big"))
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                    wire["sequence_sha256"])
        self.assertFalse(result["update_confirmed"])
        self.assertTrue(result["checks"]["speaker_sequence_bytes"])
        self.assertFalse(result["checks"]["speaker_aigp"])

    def test_wrong_dut_open_is_detected(self):
        binding, seed, wire = self.projection("P-ALLOW")
        rows = self.rows(binding, wire)
        payload = bytearray.fromhex(rows[1]["tcp.payload"])
        payload[20:22] = (65021).to_bytes(2, "big")
        rows[1]["tcp.payload"] = payload.hex()
        result = validate_pcap_rows(rows, binding, seed, wire, wire["sequence_sha256"])
        self.assertFalse(result["update_confirmed"])
        self.assertFalse(result["checks"]["dut_open_as"])

    def test_each_seed_must_cover_its_declared_witnesses(self):
        self.projection("P-ALLOW")
        declared = read_json(self.root / "base-compiled/constraints.json")
        oracle = {"verdict": "NO_VIOLATION", "witnesses": [], "issues": []}
        enforce_seed_witnesses(oracle, declared, "P-ALLOW")
        self.assertEqual(oracle["verdict"], "INCOMPLETE")
        self.assertEqual(oracle["coverage_missing_witnesses"], ["export.permit", "import.permit"])
        deny = {"verdict": "NO_VIOLATION", "witnesses": ["import.permit"], "issues": []}
        enforce_seed_witnesses(deny, declared, "P-IMPORT")
        self.assertEqual(deny["coverage_missing_witnesses"], ["import.deny"])
        violation = {"verdict": "CONSTRAINT_VIOLATION", "witnesses": [], "issues": []}
        enforce_seed_witnesses(violation, declared, "P-ALLOW")
        self.assertEqual(violation["verdict"], "CONSTRAINT_VIOLATION")
        self.assertIn("coverage_missing_witnesses", violation)

    def test_offline_cli_enforces_seed_witnesses(self):
        self.projection("P-ALLOW")
        for name in ("before.json", "after.json", "extracted.json"):
            (self.root / name).write_text("{}\n", encoding="utf-8")
        output = self.root / "verdict.json"
        with patch("bgptopofuzz.oracle.evaluate_seed", return_value={
                "verdict": "NO_VIOLATION", "witnesses": [], "issues": [], "rules": []}):
            return_code = cli_main([
                "evaluate-observation", str(self.root / "before.json"),
                str(self.root / "after.json"), str(self.root / "extracted.json"),
                str(self.root / "base-compiled"), "P-ALLOW", "--output", str(output),
            ])
        self.assertEqual(return_code, 3)
        result = read_json(output)
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertEqual(result["coverage_missing_witnesses"], ["export.permit", "import.permit"])


if __name__ == "__main__":
    unittest.main()
