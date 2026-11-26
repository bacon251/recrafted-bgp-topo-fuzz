import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from bgptopofuzz.compiler import compile_path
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
