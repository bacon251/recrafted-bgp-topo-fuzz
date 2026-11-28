import copy
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from bgptopofuzz.compiler import compile_path
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.fuzzer import make_withdraw, parse_malformed_update, project_fuzzer, resolve_init_globals, wire_records
from bgptopofuzz.jsonutil import read_json


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class FuzzerProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.counter = 0
        self.compiled, self.manifest = self.compile_and_project()

    def tearDown(self):
        self.temporary.cleanup()

    def compile_and_project(self, raw=None):
        self.counter += 1
        compiled = self.root / ("compiled-%d" % self.counter)
        output = self.root / ("projection-%d" % self.counter)
        if raw is not None:
            (self.root / "changed.json").write_text(json.dumps(raw), encoding="utf-8")
        source = EXAMPLE if raw is None else self.root / "changed.json"
        compile_path(source, compiled)
        manifest = project_fuzzer(compiled, output)
        return compiled, manifest

    def output(self, manifest=None):
        manifest = manifest or self.manifest
        return self.root / ("projection-%d" % (1 if manifest is self.manifest else self.counter))

    def test_base_projection_has_valid_identity_and_wire(self):
        output = self.output()
        self.assertEqual(len(self.manifest["ordered_seeds"]), 3)
        self.assertFalse(self.manifest["mutation_enabled"])
        self.assertFalse(self.manifest["live_pcap_validated"])
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        self.assertEqual([packet["type"] for packet in wire["packets"]], [1, 4, 2])
        open_record = wire["packets"][0]["open"]
        self.assertEqual(open_record["my_as"], 65010)
        self.assertEqual(open_record["bgp_identifier"], "10.255.0.10")
        self.assertEqual(open_record["hold_time"], 90)
        self.assertEqual(open_record["capabilities"], [])
        self.assertEqual(open_record["optional_parameter_length"], 0)
        update = wire["packets"][2]["update"]
        self.assertEqual(update["as_path"], [65010])
        self.assertEqual(update["next_hop"], "10.0.12.1")
        self.assertEqual(update["prefix"], "203.0.113.0/24")
        self.assertEqual([attribute["type"] for attribute in update["attributes"]], [1, 2, 3])
        reference = ET.parse(output / "reference.xml").getroot()
        depends = {para.get("type"): para.get("depend") for para in reference.iter("Para")
                   if para.get("depend")}
        self.assertEqual(depends, {"MyAS": "SpeakerMyAS", "BGPIdentifier": "SpeakerBGPIdentifier"})
        resource = ET.parse(output / "resource.xml").getroot()
        self.assertEqual(resource.get("ip"), "10.0.12.2")
        self.assertEqual(resource.get("port"), "179")
        for seed in self.manifest["ordered_seeds"]:
            self.assertEqual({item["key"] for item in seed["global_consumption"]},
                             {"SpeakerMyAS", "SpeakerBGPIdentifier"})
        self.assertEqual(len(list((output / "templates").glob("*.xml"))), 3)

    def test_projection_is_deterministic(self):
        _, second = self.compile_and_project()
        self.assertEqual(self.manifest, second)

    def test_four_octet_open_and_as_path(self):
        changed = copy.deepcopy(self.raw)
        changed["topology"]["nodes"][0]["as"] = 4200000000
        _, manifest = self.compile_and_project(changed)
        output = self.output(manifest)
        wire = read_json(output / "seeds/P-ALLOW/wire.json")
        open_record = wire["packets"][0]["open"]
        self.assertEqual(open_record["my_as"], 23456)
        self.assertEqual(open_record["capabilities"], [
            {"code": 65, "value": "fa 56 ea 00"},
        ])
        self.assertEqual(wire["packets"][2]["update"]["as_path"], [4200000000])
        reference = ET.parse(output / "reference.xml").getroot()
        as4 = [para for para in reference.iter("Para") if para.get("type") == "AS4"]
        self.assertEqual(len(as4), 1)
        self.assertEqual(as4[0].get("depend"), "SpeakerAS4")
        self.assertEqual(as4[0].get("bitlen"), "32")

    def test_missing_depend_is_rejected(self):
        output = self.output()
        reference = ET.parse(output / "reference.xml").getroot()
        for para in reference.iter("Para"):
            if para.get("type") == "MyAS":
                del para.attrib["depend"]
        template = ET.parse(output / "seeds/P-ALLOW/template.xml").getroot()
        resource = ET.parse(output / "resource.xml").getroot()
        with self.assertRaisesRegex(ExperimentError, "unconsumed InitGlobals"):
            resolve_init_globals(template, reference, resource)

    def test_missing_global_and_overflow_are_rejected(self):
        output = self.output()
        reference = ET.parse(output / "reference.xml").getroot()
        template = ET.parse(output / "seeds/P-ALLOW/template.xml").getroot()
        resource = ET.parse(output / "resource.xml").getroot()
        globals_element = resource.find("InitGlobals")
        for item in list(globals_element):
            if item.get("key") == "SpeakerBGPIdentifier":
                globals_element.remove(item)
        with self.assertRaisesRegex(ExperimentError, "no resource Global"):
            resolve_init_globals(template, reference, resource)
        resource = ET.parse(output / "resource.xml").getroot()
        for item in resource.find("InitGlobals"):
            if item.get("key") == "SpeakerMyAS":
                item.set("value", "65536")
        with self.assertRaisesRegex(ExperimentError, "overflows"):
            resolve_init_globals(template, reference, resource)

    def test_wrong_open_identity_and_nlri_are_detected(self):
        output = self.output()
        binding = read_json(self.compiled / "fuzzer-binding.json")
        seed = binding["seeds"][0]
        resolved = ET.parse(output / "seeds/P-ALLOW/resolved.xml").getroot()
        for element in resolved.iter():
            if element.get("type") == "MyAS":
                element.set("value", "00 01")
        with self.assertRaisesRegex(ExperimentError, "MyAS mismatch"):
            wire_records(resolved, binding, seed)
        resolved = ET.parse(output / "seeds/P-ALLOW/resolved.xml").getroot()
        for element in resolved.iter():
            if element.get("type") == "Prefix":
                element.set("value", "cb 00 72")
        with self.assertRaisesRegex(ExperimentError, "NLRI differs"):
            wire_records(resolved, binding, seed)

    def test_withdraw_places_nlri_before_zero_attribute_length(self):
        withdraw = make_withdraw(bytes.fromhex("19 cb 00 71 00"))
        self.assertEqual(withdraw.hex(),
                         "ffffffffffffffffffffffffffffffff001c02000519cb0071000000")
        self.assertEqual(int.from_bytes(withdraw[19:21], "big"), 5)
        self.assertEqual(withdraw[21:26], bytes.fromhex("19 cb 00 71 00"))
        self.assertEqual(withdraw[26:28], b"\x00\x00")
        with self.assertRaises(ExperimentError):
            make_withdraw(b"\x21\x00")

    def test_parse_withdraw_uses_actual_attribute_offset(self):
        withdraw = make_withdraw(bytes.fromhex("19 cb 00 71 00"))
        decoded = parse_malformed_update(withdraw)
        self.assertTrue(decoded["complete"])
        self.assertEqual(decoded["attributes"], [])
        self.assertEqual(decoded["withdrawn_hex"], "19 cb 00 71 00")
        self.assertEqual(decoded["nlri_hex"], "")
        with self.assertRaisesRegex(ExperimentError, "withdrawn routes exceed"):
            parse_malformed_update(withdraw[:-1])

    def test_wrong_packet_order_is_detected(self):
        output = self.output()
        binding = read_json(self.compiled / "fuzzer-binding.json")
        resolved = ET.parse(output / "seeds/P-ALLOW/resolved.xml").getroot()
        packets = list(resolved.findall("Packet"))
        for packet in packets:
            resolved.remove(packet)
        for packet in (packets[0], packets[2], packets[1]):
            resolved.append(packet)
        with self.assertRaisesRegex(ExperimentError, "OPEN, KEEPALIVE, UPDATE"):
            wire_records(resolved, binding, binding["seeds"][0])


if __name__ == "__main__":
    unittest.main()
