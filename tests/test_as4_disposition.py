import unittest

from bgptopofuzz.as4_disposition import as4_path_disposition
from bgptopofuzz.fuzzer import parse_open
from bgptopofuzz.frr_observer import path_from_raw


PREFIX = "203.0.113.0/24"


def open_packet(capability=False):
    optional = bytes.fromhex("02 06 41 04 00 01 11 70") if capability else b""
    body = bytes([4]) + (23456 if capability else 65010).to_bytes(2, "big") + \
        (90).to_bytes(2, "big") + bytes.fromhex("0a ff 00 0a") + bytes([len(optional)]) + optional
    return b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x01" + body


def fixture(capability=False, zero=True, accepted=True):
    original = [70000 if capability else 65010]
    original_raw = bytes.fromhex("02 01 00 01 11 70" if capability else "02 01 fd f2")
    as4_raw = bytes.fromhex("02 01 00 00 00 00" if zero else "02 01 00 00 fd f3")
    attrs = [{"flags": 64, "type": 2, "value": original_raw.hex(" ")}]
    if zero is not None:
        attrs.append({"flags": 192, "type": 17, "value": as4_raw.hex(" ")})
    binding = {"open": {"capabilities": [{"code": 65}] if capability else [],
                        "my_as": 23456 if capability else 65010,
                        "bgp_identifier": "10.255.0.10"},
               "dut": {"node": "X"}, "transport": {"source_ip": "10.0.12.1"}}
    wire = {"packets": [{"hex": open_packet(capability).hex(" "),
                         "open": parse_open(open_packet(capability))}, {"hex": ""},
                        {"update": {"attributes": attrs}}]}
    raw = path_from_raw(PREFIX, {"peerId": "10.0.12.1", "valid": True,
                                "path": " ".join(map(str, original))}, "adj_in", "10.0.12.1")
    after = {"collection": {"status": "COMPLETE", "stable": True, "wire": {"update_confirmed": True}},
             "nodes": {"X": {"adj_in": {"10.0.12.1": {PREFIX: [raw]}},
                             "rib": {PREFIX: [raw]} if accepted else {},
                             "neighbors": [{"peer": "10.0.12.1", "session_state": "established"}]}}}
    pcap = {"update_confirmed": True, "dut_open": {"capabilities": [{"code": 65}]},
            "speaker_open": open_packet(capability), "update": {"attributes": attrs}}
    pcap["speaker_open"] = parse_open(open_packet(capability))
    before = {"collection": {"status": "COMPLETE", "stable": True},
              "nodes": {"X": {"rib": {}, "adj_in": {"10.0.12.1": {}}}}}
    return binding, wire, pcap, after, {"id": "P-ALLOW", "prefix": PREFIX}, before


class As4DispositionTests(unittest.TestCase):
    def test_legacy_as4_zero_must_not_withdraw_original_valid_path(self):
        result = as4_path_disposition(*fixture(accepted=False))
        self.assertEqual(result["status"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "MALFORMED_AS4_PATH_NOT_DISCARDED")
        self.assertEqual(result["expected"], {"accepted": True,
                                              "as_path": [{"type": 2, "asns": [65010]}]})

    def test_as4_capable_peer_discards_as4_and_retains_original_path(self):
        result = as4_path_disposition(*fixture(capability=True))
        self.assertEqual(result["status"], "NO_VIOLATION")
        self.assertEqual(result["original_as_path"], [70000])

    def test_zero_free_or_absent_as4_path_is_not_this_rule(self):
        self.assertEqual(as4_path_disposition(*fixture(zero=False))["status"], "NOT_APPLICABLE")
        self.assertEqual(as4_path_disposition(*fixture(zero=None))["status"], "NOT_APPLICABLE")

    def test_zero_in_original_path_requires_the_other_rule(self):
        binding, wire, pcap, after, probe, before = fixture()
        wire["packets"][2]["update"]["attributes"][0]["value"] = "02 01 00 00"
        self.assertEqual(as4_path_disposition(binding, wire, pcap, after, probe, before)["status"],
                         "NOT_APPLICABLE")

    def test_missing_wire_or_accepted_path_identity_is_incomplete(self):
        binding, wire, pcap, after, probe, before = fixture()
        pcap["update_confirmed"] = False
        self.assertEqual(as4_path_disposition(binding, wire, pcap, after, probe, before)["status"],
                         "INCOMPLETE")
        binding, wire, pcap, after, probe, before = fixture()
        after["nodes"]["X"]["rib"][PREFIX][0]["peer"] = "10.0.12.99"
        self.assertEqual(as4_path_disposition(binding, wire, pcap, after, probe, before)["status"],
                         "CONSTRAINT_VIOLATION")

    def test_malformed_as4_structure_and_unknown_capability_fail_closed(self):
        binding, wire, pcap, after, probe, before = fixture()
        wire["packets"][2]["update"]["attributes"][1]["value"] = "02 02 00 00 00 00"
        self.assertEqual(as4_path_disposition(binding, wire, pcap, after, probe, before)["status"],
                         "INCOMPLETE")
        binding, wire, pcap, after, probe, before = fixture(capability=True)
        pcap["dut_open"]["capabilities"] = []
        self.assertEqual(as4_path_disposition(binding, wire, pcap, after, probe, before)["status"],
                         "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
