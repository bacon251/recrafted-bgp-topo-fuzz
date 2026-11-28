import copy
import hashlib
import ipaddress
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bgptopofuzz.__main__ import main as cli_main
from bgptopofuzz.attributes import declared_attribute_wire_rule
from bgptopofuzz.compiler import compile_path
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.malformed import project_malformed_case
from bgptopofuzz.model import compile_experiment
from bgptopofuzz.oracle import check_common
from bgptopofuzz.runner import (
    enforce_seed_witnesses, oracle_malformed_case, pcap_update_messages, record_oracles,
    replay_semantics, selected_export_session, validate_pcap_rows)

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

    def test_declared_attribute_preservation_is_generic_and_fail_closed(self):
        _, seed, _ = self.projection("P-ALLOW")
        case = {
            "id": "preserve-attribute", "seed": "P-ALLOW", "disposition": "valid",
            "include_base_attributes": True, "preserve_path_attributes": [242],
            "raw_attributes": [{"flags": 0xc0, "type": 242, "value": "de ad be ef"}],
        }
        output = self.root / "attribute-projection"
        project_malformed_case(self.root / "base-compiled", self.root / "base-projection",
                               case, output)
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        raw = bytes.fromhex(wire["packets"][2]["hex"])
        self.assertEqual(declared_attribute_wire_rule(case, [raw, raw], [raw], seed["prefix"])["status"],
                         "SATISFIED")
        changed = raw.replace(bytes.fromhex("de ad be ef"), bytes.fromhex("de ad be ee"), 1)
        self.assertNotEqual(changed, raw)
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [changed], seed["prefix"])["status"],
                         "CONSTRAINT_VIOLATION")
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [], seed["prefix"])["status"],
                         "INCOMPLETE")
        self.assertIsNone(declared_attribute_wire_rule({}, [raw], [raw], seed["prefix"]))
        with self.assertRaises(ExperimentError):
            project_malformed_case(self.root / "base-compiled", self.root / "base-projection",
                                   dict(case, disposition="attribute-discard"),
                                   self.root / "invalid-preservation")
        partial = raw.replace(b"\xc0\xf2", b"\xe0\xf2", 1)
        self.assertNotEqual(partial, raw)
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [partial], seed["prefix"])["status"],
                         "CONSTRAINT_VIOLATION")
        allowed = dict(case, allow_partial_change=[242])
        self.assertEqual(declared_attribute_wire_rule(allowed, [raw], [partial], seed["prefix"])["status"],
                         "SATISFIED")
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [changed, raw], seed["prefix"])["status"],
                         "INCOMPLETE")
        duplicate = raw.replace(b"\x40\x03", b"\xc0\xf2", 1)
        self.assertNotEqual(duplicate, raw)
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [duplicate], seed["prefix"])["status"],
                         "INCOMPLETE")
        project_malformed_case(self.root / "base-compiled", self.root / "base-projection",
                               dict(case, raw_attributes=[]), self.root / "attribute-absent")
        absent_wire = read_json(self.root / "attribute-absent/seeds/P-ALLOW/wire.json")
        absent = bytes.fromhex(absent_wire["packets"][2]["hex"])
        self.assertEqual(declared_attribute_wire_rule(case, [raw], [absent], seed["prefix"])["status"],
                         "CONSTRAINT_VIOLATION")

    def test_pcap_attribute_reader_reassembles_and_deduplicates(self):
        binding, _, wire = self.projection("P-ALLOW")
        update = bytes.fromhex(wire["packets"][2]["hex"])
        source = binding["transport"]["source_ip"]
        target = binding["transport"]["target_ip"]
        split = len(update) // 2
        rows = [
            {"frame.number": "1", "tcp.stream": "7", "tcp.seq": "1",
             "ip.src": source, "ip.dst": target, "tcp.payload": update[:split].hex()},
            {"frame.number": "2", "tcp.stream": "7", "tcp.seq": str(split + 1),
             "ip.src": source, "ip.dst": target, "tcp.payload": update[split:].hex()},
            {"frame.number": "3", "tcp.stream": "7", "tcp.seq": str(split + 1),
             "ip.src": source, "ip.dst": target, "tcp.payload": update[split:].hex()},
        ]
        with patch("bgptopofuzz.runner.pcap_rows", return_value=rows):
            self.assertEqual(pcap_update_messages("unused", source, target), [update])
        rows[0].pop("tcp.seq")
        with patch("bgptopofuzz.runner.pcap_rows", return_value=rows), \
                self.assertRaises(ExperimentError):
            pcap_update_messages("unused", source, target)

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

    def test_replays_require_every_stream_and_sequence(self):
        binding, seed, wire = self.projection("P-ALLOW")
        seed["replays"] = 2
        rows = self.rows(binding, wire)
        rows += [dict(row, **{"tcp.stream": "2"}) for row in rows]
        result = validate_pcap_rows(rows, binding, seed, wire, wire["sequence_sha256"])
        self.assertTrue(result["update_confirmed"], result.get("error"))
        self.assertEqual(result["replay_count"], 2)
        missing = [row for row in rows if row["tcp.stream"] != "2" or
                   row["ip.src"] != binding["transport"]["source_ip"] or
                   not row["tcp.payload"].endswith(bytes.fromhex(wire["packets"][2]["hex"]).hex())]
        result = validate_pcap_rows(missing, binding, seed, wire, wire["sequence_sha256"])
        self.assertFalse(result["update_confirmed"])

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


class MultiNlriRunnerTests(unittest.TestCase):
    def test_each_probe_is_bound_to_the_same_multi_nlri_wire(self):
        materialized = compile_experiment(read_json(BASE))["materialized"]
        probes = {item["id"]: item for item in materialized["injection"]["probes"]}
        prefixes = {name: probes[name]["prefix"] for name in ("P-ALLOW", "P-IMPORT")}
        snapshot = {
            "schema_version": "bgptopofuzz.observation/v1",
            "experiment_sha256": materialized["experiment_sha256"],
            "evidence_refs": ["multi.pcap"],
            "collection": {"status": "COMPLETE", "stable": True, "wire": {
                "update_confirmed": True, "operation": "announce", "sequence_sha256": "a" * 64,
                "nlri_probes": list(prefixes), "nlri_prefixes": prefixes,
            }},
        }
        self.assertEqual(check_common(snapshot, materialized, probes["P-IMPORT"], True), [])
        snapshot["collection"]["wire"]["nlri_prefixes"]["P-IMPORT"] = "192.0.2.0/24"
        self.assertEqual(check_common(snapshot, materialized, probes["P-IMPORT"], True)[0]["code"],
                         "WIRE_PROBE_MISMATCH")

    def test_additional_probe_verdicts_participate_in_replay_semantics(self):
        primary = {"verdict": "NO_VIOLATION", "witnesses": ["import.permit"]}
        additional = {"verdict": "CONSTRAINT_VIOLATION", "witnesses": []}
        record = {"probe": "P-ALLOW", "sequence_sha256": "a" * 64,
                  "before": {"nodes": {}}, "after": {"nodes": {}}, "cleaned": {"nodes": {}},
                  "oracle": primary, "additional_oracles": {"P-IMPORT": additional},
                  "cleanup": {"status": "SATISFIED"}}
        self.assertEqual(record_oracles(record), [primary, additional])
        semantics = replay_semantics({"seeds": [record]})
        self.assertEqual(semantics["P-ALLOW"]["additional_oracles"]["P-IMPORT"]["verdict"],
                         "CONSTRAINT_VIOLATION")

    def test_valid_raw_case_uses_normal_attribute_oracle(self):
        valid = {"disposition": "valid", "raw_attributes": []}
        self.assertIsNone(oracle_malformed_case({"malformed": valid}))
        malformed = {"disposition": "attribute-discard", "raw_attributes": []}
        self.assertEqual(oracle_malformed_case({"malformed": malformed}), malformed)
        self.assertIsNone(oracle_malformed_case({}))

    def test_selection_uses_the_non_candidate_export_session(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiled = Path(temporary) / "compiled"
            compile_path(ROOT / "examples/selection-base.json", compiled,
                         feature=str(ROOT / "examples/selection-overlay.json"))
            materialized = read_json(compiled / "materialized.json")
            self.assertEqual(selected_export_session(materialized)["id"], "X-N-v4")


if __name__ == "__main__":
    unittest.main()
