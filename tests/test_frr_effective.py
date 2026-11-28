import json
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

from bgptopofuzz.frr_effective import (
    directive_check,
    effective_peer_checks,
    running_config_records,
    route_map_check,
    session_check,
    summary_peers,
)
from bgptopofuzz.frr import render_frr
from bgptopofuzz.model import compile_experiment
from bgptopofuzz.vty import connection_name


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class FrrEffectiveTests(unittest.TestCase):
    def setUp(self):
        raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.materialized = compile_experiment(raw)["materialized"]
        self.config = render_frr(self.materialized)[0]["frr/X.conf"]

    def test_running_config_recovers_all_peer_bindings(self):
        records = running_config_records("X", self.config)
        self.assertEqual(len(records), 2)
        checks = effective_peer_checks(self.materialized, "X", self.config)
        self.assertEqual(len(checks), 2)
        self.assertTrue(all(check["status"] == "SATISFIED" for check in checks))

    def test_running_config_wrong_as_and_direction_are_mismatch(self):
        changed = self.config.replace("neighbor 10.0.12.1 remote-as 65010",
                                      "neighbor 10.0.12.1 remote-as 65011")
        changed = changed.replace(
            "neighbor 10.0.12.1 route-map X-import-T in\n"
            "  neighbor 10.0.12.1 route-map ACCEPT_ALL out",
            "neighbor 10.0.12.1 route-map ACCEPT_ALL in\n"
            "  neighbor 10.0.12.1 route-map X-import-T out")
        checks = effective_peer_checks(self.materialized, "X", changed)
        self.assertEqual([check["status"] for check in checks],
                         ["CONFIG_MISMATCH", "SATISFIED"])
        self.assertIn("Remote_AS", checks[0]["differences"])
        self.assertIn("Import_Policy", checks[0]["differences"])
        self.assertIn("Export_Policy", checks[0]["differences"])

    def test_attribute_unchanged_med_is_extracted_from_running_config(self):
        changed = self.config.replace(
            "neighbor 10.0.23.2 soft-reconfiguration inbound",
            "neighbor 10.0.23.2 attribute-unchanged med\n"
            "  neighbor 10.0.23.2 soft-reconfiguration inbound")
        records = running_config_records("X", changed)
        n = next(record for record in records if record["Remote_IP"] == "10.0.23.2")
        t = next(record for record in records if record["Remote_IP"] == "10.0.12.1")
        self.assertTrue(n["Attribute_Unchanged_Med"])
        self.assertFalse(t["Attribute_Unchanged_Med"])

    def test_every_intended_directive_must_be_running(self):
        satisfied = directive_check("X", self.config, self.config + "\nlog syslog informational\n")
        self.assertEqual(satisfied["status"], "SATISFIED")
        changed = self.config.replace("route-map X-import-T permit 65535",
                                      "route-map X-import-T deny 65535")
        missing_default = directive_check("X", self.config, changed)
        self.assertEqual(missing_default["status"], "CONFIG_MISMATCH")
        self.assertIn("route-map X-import-T permit 65535", missing_default["missing"])

    def test_version_comment_does_not_hide_missing_routing_directives(self):
        changed = self.config.replace("frr version 10.7.1", "frr version 10.9.0-dev")
        self.assertEqual(directive_check("X", self.config, changed)["status"], "SATISFIED")
        changed = changed.replace("route-map X-import-T permit 65535",
                                  "route-map X-import-T deny 65535")
        result = directive_check("X", self.config, changed)
        self.assertEqual(result["status"], "CONFIG_MISMATCH")
        self.assertIn("route-map X-import-T permit 65535", result["missing"])

    def test_route_map_ast_checks_sequence_match_and_default(self):
        policy = self.materialized["topology"]["policies"][0]
        raw = {policy["id"]: {"rules": [
            {"sequenceNumber": 10, "type": "deny",
             "matchClauses": ["ip address prefix-list PL_X-import-T_deny-P-IMPORT"],
             "setClauses": []},
            {"sequenceNumber": 65535, "type": "permit", "matchClauses": [], "setClauses": []},
        ]}}
        self.assertEqual(route_map_check(policy, raw)["status"], "SATISFIED")
        raw[policy["id"]]["rules"][1]["type"] = "deny"
        self.assertEqual(route_map_check(policy, raw)["status"], "CONFIG_MISMATCH")
        raw[policy["id"]]["rules"][1]["type"] = "permit"
        raw[policy["id"]]["rules"][0]["sequenceNumber"] = 20
        self.assertEqual(route_map_check(policy, raw)["status"], "CONFIG_MISMATCH")

    def test_summary_supports_nested_address_family(self):
        summary = {"ipv4Unicast": {"peers": {"10.0.23.2": {"bgpState": "Established"}}}}
        self.assertEqual(summary_peers(summary), summary["ipv4Unicast"]["peers"])
        check = session_check("X", "N", "10.0.23.2", summary)
        self.assertEqual(check["status"], "SATISFIED")
        summary["ipv4Unicast"]["peers"]["10.0.23.2"]["bgpState"] = "Active"
        self.assertEqual(session_check("X", "N", "10.0.23.2", summary)["status"],
                         "CONFIG_MISMATCH")

    def test_empty_summary_is_not_an_established_session(self):
        with self.assertRaises(ValueError):
            summary_peers({})

    def test_long_absolute_vty_path_uses_short_relative_form(self):
        path = ROOT / "build" / ("x" * 50) / "run/frr/lab/staticd.vty"
        self.assertGreaterEqual(len(str(path)), 108)
        connected = connection_name(path)
        self.assertFalse(connected.startswith("/"))
        self.assertLess(len(connected), 108)

    def test_configuration_commands_share_one_connection(self):
        from bgptopofuzz.vty import configure
        client = Mock()
        with patch("bgptopofuzz.vty.socket.socket", return_value=client), \
                patch("bgptopofuzz.vty.execute", return_value=b"\0\0\0\0") as execute:
            replies = configure("socket", ["configure terminal", "bgp community-list standard L permit 65000:2"])
        self.assertEqual([call.args[1] for call in execute.call_args_list],
                         ["enable", "configure terminal", "bgp community-list standard L permit 65000:2"])
        self.assertTrue(all(reply["status"] == 0 for reply in replies))
        client.close.assert_called_once_with()

    def test_unusable_vty_path_fails_before_connect(self):
        with self.assertRaisesRegex(RuntimeError, "AF_UNIX path limit"):
            connection_name("x" * 108)


if __name__ == "__main__":
    unittest.main()
