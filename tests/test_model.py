import copy
import json
import unittest
from pathlib import Path

from bgptopofuzz.errors import ExperimentError, UnsupportedExperiment
from bgptopofuzz.model import compile_experiment, normalize_experiment


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class ExperimentModelTests(unittest.TestCase):
    def setUp(self):
        self.raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))

    def compile(self, raw=None):
        return compile_experiment(copy.deepcopy(raw if raw is not None else self.raw))

    def assert_invalid(self, mutate, message):
        raw = copy.deepcopy(self.raw)
        mutate(raw)
        with self.assertRaisesRegex(ExperimentError, message):
            compile_experiment(raw)

    def test_example_has_derived_probe_identity(self):
        artifacts = self.compile()
        probes = artifacts["materialized"]["injection"]["probes"]
        self.assertEqual([probe["id"] for probe in probes], ["P-ALLOW", "P-IMPORT", "P-EXPORT"])
        for probe in probes:
            self.assertEqual(probe["next_hop"], "10.0.12.1")
            self.assertEqual(probe["as_path"], [65010])
            self.assertEqual(probe["origin"], "IGP")
        binding = artifacts["fuzzer_binding"]
        self.assertEqual(binding["transport"], {
            "role": "active", "source_ip": "10.0.12.1", "source_port": 0,
            "target_ip": "10.0.12.2", "target_port": 179,
        })
        self.assertEqual(binding["open"]["my_as"], 65010)
        self.assertEqual(binding["open"]["bgp_identifier"], "10.255.0.10")
        self.assertEqual(binding["open"]["capabilities"], [])
        self.assertEqual(binding["init_globals"], [
            {"key": "SpeakerMyAS", "value": "65010", "bitlen": 16,
             "encoding": "unsigned-big-endian"},
            {"key": "SpeakerBGPIdentifier", "value": "184483850", "bitlen": 32,
             "encoding": "unsigned-big-endian"},
        ])

    def test_three_probe_truth_table(self):
        constraints = self.compile()["constraints"]
        self.assertEqual(len(constraints["rules"]), 6)
        rules = {(rule["probe"], rule["direction"]): rule for rule in constraints["rules"]}
        self.assertEqual(rules[("P-ALLOW", "import")]["expected"]["decision"], "accept")
        self.assertEqual(rules[("P-ALLOW", "export")]["expected"]["decision"], "accept")
        self.assertEqual(rules[("P-IMPORT", "import")]["expected"]["decision"], "reject")
        self.assertEqual(rules[("P-IMPORT", "export")]["applicability"], "NOT_APPLICABLE")
        self.assertEqual(rules[("P-EXPORT", "import")]["expected"]["decision"], "accept")
        self.assertEqual(rules[("P-EXPORT", "export")]["expected"]["decision"], "reject")
        self.assertEqual(rules[("P-IMPORT", "import")]["expected"]["statement"], "deny-P-IMPORT")
        self.assertEqual(rules[("P-EXPORT", "export")]["expected"]["statement"], "deny-P-EXPORT")
        self.assertEqual(constraints["required_witnesses"], [
            "export.deny", "export.permit", "import.deny", "import.permit",
        ])
        self.assertTrue(constraints["source"]["independent_config_evidence_required"])

    def test_nonsemantic_order_does_not_change_hash(self):
        reordered = copy.deepcopy(self.raw)
        for key in ("nodes", "links", "sessions", "policies"):
            reordered["topology"][key].reverse()
        for link in reordered["topology"]["links"]:
            link["endpoints"].reverse()
        self.assertEqual(self.compile()["materialized"], self.compile(reordered)["materialized"])

    def test_explicit_derived_defaults_do_not_change_hash(self):
        explicit = copy.deepcopy(self.raw)
        for probe in explicit["injection"]["probes"]:
            probe["next_hop"] = "10.0.12.1"
            probe["as_path"] = [65010]
        self.assertEqual(self.compile()["materialized"], self.compile(explicit)["materialized"])

    def test_statement_and_probe_order_are_semantic(self):
        changed = copy.deepcopy(self.raw)
        policy = changed["topology"]["policies"][0]
        policy["statements"].append({
            "id": "accept-P-ALLOW", "match": {"prefix": "203.0.113.0/24"}, "action": "accept",
        })
        once = self.compile(changed)["materialized"]["experiment_sha256"]
        policy["statements"].reverse()
        twice = self.compile(changed)["materialized"]["experiment_sha256"]
        self.assertNotEqual(once, twice)
        changed = copy.deepcopy(self.raw)
        changed["injection"]["probes"].reverse()
        self.assertNotEqual(self.compile()["materialized"]["experiment_sha256"],
                            self.compile(changed)["materialized"]["experiment_sha256"])

    def test_four_octet_speaker_uses_as_trans_and_as4_capability(self):
        changed = copy.deepcopy(self.raw)
        changed["topology"]["nodes"][0]["as"] = 4200000000
        artifacts = self.compile(changed)
        binding = artifacts["fuzzer_binding"]
        self.assertEqual(binding["open"]["my_as"], 23456)
        self.assertEqual(binding["open"]["capabilities"], [
            {"code": 65, "name": "four-octet-as", "as4": 4200000000},
        ])
        self.assertEqual(binding["seeds"][0]["as_path"], [4200000000])
        self.assertEqual(binding["init_globals"][-1], {
            "key": "SpeakerAS4", "value": "4200000000", "bitlen": 32,
            "encoding": "unsigned-big-endian",
        })

    def test_only_declared_witnesses_are_required(self):
        changed = copy.deepcopy(self.raw)
        changed["topology"]["policies"] = [changed["topology"]["policies"][0]]
        constraints = self.compile(changed)["constraints"]
        self.assertEqual(constraints["required_witnesses"], ["import.deny", "import.permit"])
        self.assertEqual(len(constraints["rules"]), 3)

    def test_unknown_fields_are_rejected(self):
        self.assert_invalid(lambda raw: raw.update({"comment": "no"}), "unknown fields: comment")
        self.assert_invalid(
            lambda raw: raw["topology"]["policies"][0]["statements"][0]["match"].update(
                {"aigp": 100}),
            "unknown fields: aigp",
        )

    def test_invalid_references_and_direction_are_rejected(self):
        self.assert_invalid(lambda raw: raw["topology"]["sessions"][0].update({"link": "missing"}),
                            "unknown link")
        self.assert_invalid(lambda raw: raw["topology"]["policies"][0].update({"direction": "out"}),
                            "direction must be import or export")
        self.assert_invalid(lambda raw: raw["injection"].update({"speaker": "X", "dut": "T"}),
                            "speaker must be an external_speaker")

    def test_invalid_addresses_and_duplicate_links_are_rejected(self):
        self.assert_invalid(
            lambda raw: raw["topology"]["links"][0]["endpoints"][1].update(
                {"address": "10.0.99.2/30"}),
            "one subnet",
        )
        def duplicate_link(raw):
            duplicate = copy.deepcopy(raw["topology"]["links"][0])
            duplicate["id"] = "T-X-duplicate"
            duplicate["endpoints"][0]["address"] = "10.0.12.5/30"
            duplicate["endpoints"][1]["address"] = "10.0.12.6/30"
            raw["topology"]["links"].append(duplicate)
        self.assert_invalid(duplicate_link, "duplicates an existing node pair")

    def test_disconnected_topology_is_rejected(self):
        def disconnect(raw):
            raw["topology"]["nodes"].append({
                "id": "isolated", "kind": "router", "as": 65040, "router_id": "10.255.0.40",
            })
        self.assert_invalid(disconnect, "topology must be connected")

    def test_invalid_as_path_and_prefix_are_rejected(self):
        self.assert_invalid(lambda raw: raw["injection"]["probes"][0].update({"as_path": []}),
                            "non-empty list")
        self.assert_invalid(lambda raw: raw["injection"]["probes"][0].update({"as_path": [True]}),
                            "must be an integer")
        self.assert_invalid(lambda raw: raw["injection"]["probes"][0].update(
            {"prefix": "203.0.113.1/24"}), "invalid IPv4 prefix")

    def test_feature_without_consumers_fails_closed(self):
        changed = copy.deepcopy(self.raw)
        changed["features"].append({"type": "unknown"})
        with self.assertRaises(UnsupportedExperiment):
            self.compile(changed)

    def test_missing_import_policy_cannot_supply_export_candidate_truth(self):
        self.assert_invalid(lambda raw: raw["topology"]["policies"].pop(0),
                            "explicit DUT import policy")

    def test_normalized_input_can_be_compiled_again(self):
        normalized = normalize_experiment(self.raw)
        self.assertEqual(self.compile()["materialized"], self.compile(normalized)["materialized"])


if __name__ == "__main__":
    unittest.main()
