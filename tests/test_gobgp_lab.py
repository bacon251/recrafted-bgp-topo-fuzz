import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.frr import router_sessions, session_sides
from bgptopofuzz.gobgp_lab import binary_metadata, write_plan
from bgptopofuzz.model import compile_experiment


def materialized_experiment():
    raw = {
        "schema_version": "bgptopofuzz.experiment/v1",
        "name": "self-contained-gobgp-lab",
        "topology": {
            "nodes": [
                {"id": "speaker", "kind": "external_speaker", "as": 64511,
                 "router_id": "172.31.255.11"},
                {"id": "left", "kind": "router", "as": 64512,
                 "router_id": "172.31.255.12"},
                {"id": "right", "kind": "router", "as": 64513,
                 "router_id": "172.31.255.13"},
            ],
            "links": [
                {"id": "speaker-left", "endpoints": [
                    {"node": "speaker", "address": "172.31.12.1/30"},
                    {"node": "left", "address": "172.31.12.2/30"},
                ]},
                {"id": "left-right", "endpoints": [
                    {"node": "left", "address": "172.31.23.1/30"},
                    {"node": "right", "address": "172.31.23.2/30"},
                ]},
            ],
            "sessions": [
                {"id": "speaker-left-v4", "link": "speaker-left", "left": "speaker",
                 "right": "left", "address_families": ["ipv4-unicast"]},
                {"id": "left-right-v4", "link": "left-right", "left": "left",
                 "right": "right", "address_families": ["ipv4-unicast"]},
            ],
            "policies": [
                {"id": "left-import-speaker", "node": "left",
                 "session": "speaker-left-v4", "direction": "import", "default": "accept",
                 "statements": [{"id": "deny-import", "match": {"prefix": "198.51.100.0/24"},
                                 "action": "reject"}]},
                {"id": "left-export-right", "node": "left", "session": "left-right-v4",
                 "direction": "export", "default": "accept",
                 "statements": [{"id": "deny-export", "match": {"prefix": "192.0.2.0/24"},
                                 "action": "reject"}]},
            ],
        },
        "injection": {
            "session": "speaker-left-v4", "speaker": "speaker", "dut": "left",
            "probes": [
                {"id": "P-ALLOW", "prefix": "203.0.113.0/24"},
                {"id": "P-IMPORT", "prefix": "198.51.100.0/24"},
                {"id": "P-EXPORT", "prefix": "192.0.2.0/24"},
            ],
        },
        "features": [],
    }
    return compile_experiment(raw)["materialized"]


class GoBgpLabTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.compiled = self.root / "compiled"
        self.compiled.mkdir()
        self.binary = self.root / "gobgpd"
        self.binary.write_bytes(b"self-contained GoBGP binary fixture\x00")
        self.materialized = materialized_experiment()

    def write_plan(self, name="output", confederation=None):
        return write_plan(
            self.compiled, self.materialized, self.root / name, self.binary,
            confederation=confederation)

    def routers(self):
        return [node for node in self.materialized["topology"]["nodes"]
                if node["kind"] == "router"]

    def test_topology_and_router_toml_come_from_materialized_experiment(self):
        plan = self.write_plan()
        expected_topology = []
        for node in self.materialized["topology"]["nodes"]:
            expected_topology.append("node %s %s" % (node["id"], node["kind"]))
        for link in self.materialized["topology"]["links"]:
            first, second = link["endpoints"]
            expected_topology.append("link %s %s %s %s %s %s" % (
                first["node"], first["interface"], first["address"],
                second["node"], second["interface"], second["address"]))
        self.assertEqual((plan / "topo.conf").read_text(encoding="utf-8").splitlines(),
                         expected_topology)
        self.assertEqual((plan / "gobgp-binary").read_text(encoding="utf-8"),
                         str(self.binary.resolve()) + "\n")
        self.assertEqual(
            {path.name for path in (plan / "configs").iterdir()},
            {node["id"] + "-gobgp.conf" for node in self.routers()})

        for node in self.routers():
            config = (plan / "configs" / (node["id"] + "-gobgp.conf")).read_text(
                encoding="utf-8")
            self.assertIn("[global.config]\nas = %d\nrouter-id = \"%s\"" % (
                node["as"], node["router_id"]), config)
            sessions = router_sessions(self.materialized, node["id"])
            self.assertEqual(config.count("[[neighbors]]"), len(sessions))
            self.assertEqual(config.count("[neighbors.transport.config]\npassive-mode = true"),
                             len(sessions))
            for session in sessions:
                _, remote = session_sides(session, node["id"])
                self.assertIn('neighbor-address = "%s"\npeer-as = %d' % (
                    remote["ip"], remote["as"]), config)
                self.assertEqual(config.count('afi-safi-name = "ipv4-unicast"'),
                                 sum(len(item["address_families"]) for item in sessions))

    def test_prefix_policies_are_rendered_and_unsupported_fields_fail_closed(self):
        plan = self.write_plan("policy")
        config = (plan / "configs/left-gobgp.conf").read_text(encoding="utf-8")
        self.assertIn('ip-prefix = "198.51.100.0/24"', config)
        self.assertIn('ip-prefix = "192.0.2.0/24"', config)
        self.assertIn('import-policy-list = ["left-import-speaker"]', config)
        self.assertIn('export-policy-list = ["left-export-right"]', config)
        self.assertIn('route-disposition = "reject-route"', config)
        self.assertIn('name = "left-import-speaker__default"', config)
        self.assertIn('name = "left-export-right__default"', config)
        policy = next(policy for policy in self.materialized["topology"]["policies"]
                      if policy["id"] == "left-import-speaker")
        policy["statements"][0]["match"]["metric"] = 100
        with self.assertRaisesRegex(ExperimentError, "unsupported GoBGP policy"):
            self.write_plan("unsupported-policy")

    def test_multiple_same_direction_bindings_fail_closed(self):
        policy = next(policy for policy in self.materialized["topology"]["policies"]
                      if policy["id"] == "left-export-right")
        policy["direction"] = "import"
        with self.assertRaisesRegex(ExperimentError, "one import policy"):
            self.write_plan("multiple-import-policies")

    def test_confederation_is_omitted_unless_requested(self):
        baseline = self.write_plan("baseline")
        confederation = 64600
        enabled = self.write_plan("confederation", confederation=confederation)
        for node in self.routers():
            filename = node["id"] + "-gobgp.conf"
            baseline_config = (baseline / "configs" / filename).read_text(encoding="utf-8")
            enabled_config = (enabled / "configs" / filename).read_text(encoding="utf-8")
            self.assertNotIn("global.confederation.config", baseline_config)
            self.assertIn(
                "[global.confederation.config]\nenabled = true\nidentifier = %d\nmember-as-list = [64511]" % confederation,
                enabled_config)
        with self.assertRaisesRegex(ExperimentError, "confederation"):
            self.write_plan("invalid", confederation=True)

    def test_manifest_hashes_the_frozen_config_bytes(self):
        plan = self.write_plan()
        manifest = json.loads((plan / "config-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "bgptopofuzz.gobgp-config-manifest/v1")
        self.assertEqual(manifest["experiment_sha256"], self.materialized["experiment_sha256"])
        self.assertEqual(manifest["materialized_sha256"], self.materialized["materialized_sha256"])
        self.assertEqual(set(manifest["files"]), {
            "configs/" + node["id"] + "-gobgp.conf" for node in self.routers()})
        frozen = {}
        for filename, expected in manifest["files"].items():
            content = (plan / filename).read_bytes()
            frozen[filename] = content
            self.assertEqual(hashlib.sha256(content).hexdigest(), expected)

        self.routers()[0]["as"] += 1
        for filename, content in frozen.items():
            self.assertEqual((plan / filename).read_bytes(), content)

    def test_binary_metadata_contains_version_and_binary_sha256(self):
        with patch("bgptopofuzz.gobgp_lab.subprocess.check_output",
                   return_value="gobgpd version fixture\n") as check_output:
            metadata = binary_metadata(self.binary)
        self.assertEqual(metadata, {
            "version": "gobgpd version fixture",
            "sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
        })
        check_output.assert_called_once_with(
            [str(self.binary.resolve()), "--version"], text=True,
            stderr=subprocess.STDOUT, timeout=15)


if __name__ == "__main__":
    unittest.main()
