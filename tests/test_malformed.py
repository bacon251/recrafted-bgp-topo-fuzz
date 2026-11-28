import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.fuzzer import project_fuzzer
from bgptopofuzz.jsonutil import read_json
from bgptopofuzz.malformed import project_malformed_case
from bgptopofuzz.oracle import malformed_disposition
from bgptopofuzz.runner import validate_pcap_rows
from test_aigp_feature import AigpOracleTests

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "examples" / "import-export-base.json"
AIGP = ROOT / "examples" / "aigp-overlay.json"


class MalformedProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def prepare(self, feature=None):
        compiled = self.root / "compiled"
        projection = self.root / "projection"
        compile_path(BASE, compiled, frr=True, feature=feature)
        project_fuzzer(compiled, projection)
        return compiled, projection

    def rows(self, binding, wire):
        packets = [bytes.fromhex(packet["hex"]) for packet in wire["packets"]]
        dut_open = bytearray(packets[0])
        dut_open[20:22] = binding["dut"]["as"].to_bytes(2, "big")
        dut_open[24:28] = ipaddress.IPv4Address(binding["dut"]["router_id"]).packed
        source = binding["transport"]["source_ip"]
        target = binding["transport"]["target_ip"]
        payloads = [(source, target, packets[0]), (target, source, bytes(dut_open)),
                    (source, target, packets[1] + packets[2])]
        return [{"frame.number": str(index + 1), "tcp.stream": "1", "ip.src": src,
                 "ip.dst": dst, "tcp.payload": payload.hex()}
                for index, (src, dst, payload) in enumerate(payloads)]

    def test_aigp_transitive_flag_is_projected_and_accepted_as_expected_malformed_input(self):
        compiled, projection = self.prepare(str(AIGP))
        case = {
            "id": "aigp-flag-trans",
            "seed": "P-AIGP-ALLOW",
            "disposition": "attribute-discard",
            "include_base_attributes": True,
            "raw_attributes": [{"flags": 0xC0, "type": 26,
                                "value": "01 00 0b 00 00 00 00 00 00 00 64"}],
        }
        output = self.root / "malformed"
        project_malformed_case(compiled, projection, case, output)
        wire = read_json(output / "seeds/P-AIGP-ALLOW/wire.json")
        binding = read_json(compiled / "fuzzer-binding.json")
        seed = next(seed for seed in binding["seeds"] if seed["id"] == "P-AIGP-ALLOW")
        seed["malformed"] = case
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                    wire["sequence_sha256"])
        self.assertTrue(result["update_confirmed"], result.get("error"))
        self.assertTrue(result["checks"]["speaker_malformed_attributes"])
        self.assertEqual(wire["packets"][2]["length"], 60)

    def test_malformed_probe_can_retain_base_witnesses(self):
        compiled, projection = self.prepare(str(AIGP))
        case = {
            "id": "aigp-flag-trans",
            "seed": "P-AIGP-ALLOW",
            "disposition": "attribute-discard",
            "include_base_probes": True,
            "raw_attributes": [{"flags": 0xC0, "type": 26, "value": ""}],
        }
        output = self.root / "malformed-group"
        manifest = project_malformed_case(compiled, projection, case, output)
        self.assertEqual([item["probe"] for item in manifest["ordered_seeds"]],
                         ["P-ALLOW", "P-IMPORT", "P-EXPORT", "P-AIGP-ALLOW"])
        self.assertNotIn("malformed", manifest["ordered_seeds"][0])
        self.assertEqual(manifest["ordered_seeds"][-1]["malformed"], case)

    def test_as4_path_poc_has_no_nlri_and_exact_message_length(self):
        compiled, projection = self.prepare()
        case = {
            "id": "as4-path-index",
            "disposition": "attribute-discard",
            "raw_attributes": [
                {"flags": 0x40, "type": 17, "value": "02"},
                {"flags": 0x40, "type": 2, "value": "ff ff de ad"},
            ],
            "nlri_hex": None,
        }
        output = self.root / "as4"
        project_malformed_case(compiled, projection, case, output)
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        update = bytes.fromhex(wire["packets"][2]["hex"])
        self.assertEqual(len(update), 0x22)
        self.assertEqual(update.hex(), (
            "ffffffffffffffffffffffffffffffff0022020000000b40110102400204ffffdead"))
        self.assertEqual(wire["packets"][2]["update"]["nlri_hex"], "")

    def test_multi_nlri_combines_binding_prefixes_in_declared_order(self):
        compiled, projection = self.prepare()
        case = {
            "id": "multi-prefix-policy", "seed": "P-ALLOW", "disposition": "valid",
            "include_base_attributes": True, "raw_attributes": [],
            "nlri_probes": ["P-ALLOW", "P-IMPORT"],
        }
        output = self.root / "multi-nlri"
        project_malformed_case(compiled, projection, case, output)
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        self.assertEqual(wire["packets"][2]["update"]["nlri_hex"],
                         "18 cb 00 71 18 c6 33 64")
        binding = read_json(compiled / "fuzzer-binding.json")
        seed = next(item for item in binding["seeds"] if item["id"] == "P-ALLOW")
        seed["malformed"] = read_json(output / "case.json")
        result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                    wire["sequence_sha256"])
        self.assertTrue(result["update_confirmed"], result.get("error"))
        self.assertTrue(result["checks"]["speaker_malformed_nlri"])
        for invalid in (["P-ALLOW", "P-ALLOW"], ["P-IMPORT", "P-EXPORT"], ["P-ALLOW", "MISSING"]):
            with self.subTest(probes=invalid), self.assertRaises(ExperimentError):
                project_malformed_case(compiled, projection, dict(case, nlri_probes=invalid),
                                       self.root / ("invalid-" + invalid[-1]))
        with self.assertRaises(ExperimentError):
            project_malformed_case(compiled, projection,
                                   dict(case, disposition="attribute-discard"),
                                   self.root / "invalid-disposition")

    def test_base_projection_replaces_instead_of_retaining_custom_attributes(self):
        compiled, projection = self.prepare()
        case = {
            "id": "replace-community", "seed": "P-ALLOW", "disposition": "valid",
            "include_base_attributes": True,
            "raw_attributes": [{"flags": 0xC0, "type": 8, "value": "fd e8 00 01"}],
        }
        seeded = self.root / "seeded"
        project_malformed_case(compiled, projection, case, seeded)
        output = self.root / "without-community"
        project_malformed_case(compiled, seeded, dict(case, raw_attributes=[]), output)
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        self.assertEqual([item["type"] for item in wire["packets"][2]["update"]["attributes"]],
                         [1, 2, 3])
        origin_case = dict(case, raw_attributes=[{"flags": 0x40, "type": 1, "value": "02"}])
        seeded_origin = self.root / "seeded-origin"
        project_malformed_case(compiled, projection, origin_case, seeded_origin)
        restored = self.root / "restored-origin"
        project_malformed_case(compiled, seeded_origin, dict(origin_case, raw_attributes=[]), restored)
        restored_wire = read_json(restored / "seeds/P-ALLOW/wire.json")
        attributes = restored_wire["packets"][2]["update"]["attributes"]
        origin = next(item for item in attributes if item["type"] == 1)
        self.assertEqual(origin["value"], "00")

    def test_raw_update_preserves_bytes_and_explicit_parse_errors(self):
        compiled, projection = self.prepare()
        base = read_json(projection / "seeds/P-ALLOW/wire.json")
        original = bytes.fromhex(base["packets"][2]["hex"])
        for name, raw, expect_error in (
                ("valid", original, False),
                ("partial", original[:25] + b"\x20" + original[26:], True)):
            case = {"id": "raw-" + name, "disposition": "treat-as-withdraw",
                    "raw_update_hex": raw.hex(" ")}
            output = self.root / ("raw-" + name)
            project_malformed_case(compiled, projection, case, output)
            wire = read_json(output / "seeds/P-ALLOW/wire.json")
            self.assertEqual(bytes.fromhex(wire["packets"][2]["hex"]), raw)
            self.assertEqual(wire["packets"][2]["update"]["complete"], not expect_error)
            binding = read_json(compiled / "fuzzer-binding.json")
            seed = next(item for item in binding["seeds"] if item["id"] == "P-ALLOW")
            seed["malformed"] = case
            result = validate_pcap_rows(self.rows(binding, wire), binding, seed, wire,
                                        wire["sequence_sha256"])
            self.assertTrue(result["update_confirmed"], result.get("error"))
            self.assertTrue(result["checks"]["speaker_malformed_parse_errors"])


class MalformedDispositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        AigpOracleTests.setUpClass()
        cls.helper = AigpOracleTests()
        cls.case = {"id": "aigp-flag-trans", "disposition": "attribute-discard"}

    def test_fixed_behavior_accepts_route_without_aigp(self):
        after = self.helper.install(self.helper.snapshot("P-AIGP-ALLOW", "after"),
                                    "P-AIGP-ALLOW", advertised=True, downstream=True)
        for node in after["nodes"].values():
            for table_name in ("adj_in", "rib"):
                for table in (node[table_name].values() if table_name in ("adj_in", "adj_out") else [node[table_name]]):
                    for paths in table.values():
                        for path in paths:
                            path["aigp"] = None
        result = malformed_disposition(self.helper.snapshot("P-AIGP-ALLOW", "before"), after,
                                       self.helper.constraints, self.helper.materialized,
                                       self.helper.probe("P-AIGP-ALLOW"), self.case)
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertEqual(result["witnesses"], ["export.permit", "import.permit"])

    def test_withdrawn_malformed_route_is_protocol_violation_not_incomplete(self):
        after = self.helper.install(self.helper.snapshot("P-AIGP-ALLOW", "after"),
                                    "P-AIGP-ALLOW", advertised=True, downstream=True)
        for node in after["nodes"].values():
            for table_name in ("adj_in", "adj_out", "rib"):
                for table in (node[table_name].values() if table_name in ("adj_in", "adj_out") else [node[table_name]]):
                    table.clear()
        result = malformed_disposition(self.helper.snapshot("P-AIGP-ALLOW", "before"), after,
                                       self.helper.constraints, self.helper.materialized,
                                       self.helper.probe("P-AIGP-ALLOW"), self.case)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertTrue(any(issue["code"] == "MALFORMED_ROUTE_WITHDRAWN"
                            for issue in result["issues"]))


if __name__ == "__main__":
    unittest.main()
