from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.gobgp_experiment import (
    evaluate_case, observe_neighbor, observe_rib, validate_policy_evidence)
from test_gobgp_lab import materialized_experiment


class GoBgpCaseOracleTests(unittest.TestCase):
    def test_missing_wire_is_incomplete(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, False, "",
                               {"update_confirmed": False})
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_panic_with_wire_is_a_violation(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, False,
                               '{"msg":"Peer Up"}\npanic: runtime error: index out of range',
                               {"update_confirmed": True})
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "GOBGP_PROCESS_PANIC")

    def test_panic_before_established_is_incomplete(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, False,
                               "panic: runtime error: index out of range",
                               {"update_confirmed": True})
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_alive_alone_is_not_a_pass(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, True,
                               '{"msg":"Peer Up"}', {"update_confirmed": True},
                               {"status": "COMPLETE", "route_present": False},
                               {"status": "COMPLETE", "route_present": False})
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "MALFORMED_DISPOSITION_MISMATCH")

    def test_missing_established_is_incomplete(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, True, "",
                               {"update_confirmed": True})
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_treat_as_withdraw_requires_the_daemon_disposition(self):
        log = '{"msg":"Peer Up"}\n{"msg":"the received Update message was treated as withdraw"}'
        result = evaluate_case({"disposition": "treat-as-withdraw"}, True, log,
                               {"update_confirmed": True},
                               {"status": "COMPLETE", "route_present": False},
                               {"status": "COMPLETE", "route_present": False})
        self.assertEqual(result["verdict"], "NO_VIOLATION")

    def test_notification_must_match_code_and_subcode(self):
        case = {"disposition": "notification", "notification": {"error": 3, "subcode": 11}}
        pcap = {"update_confirmed": True, "rows": [{
            "bgp.notify.major_error": "3", "bgp.notify.minor_error_update": "11"}]}
        result = evaluate_case(case, True, '{"msg":"Peer Up"}', pcap,
                               {"status": "COMPLETE", "route_present": False},
                               {"status": "COMPLETE", "route_present": False})
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        pcap["rows"][0]["bgp.notify.minor_error_update"] = "2"
        result = evaluate_case(case, True, '{"msg":"Peer Up"}', pcap,
                               {"status": "COMPLETE", "route_present": False},
                               {"status": "COMPLETE", "route_present": False})
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")

    def test_empty_object_is_a_complete_empty_rib(self):
        response = SimpleNamespace(returncode=0, stdout="{}\n", stderr="")
        with patch("bgptopofuzz.gobgp_experiment.subprocess.run", return_value=response):
            observation = observe_rib("gobgp", "socket", "203.0.113.0/24")
        self.assertEqual(observation["status"], "COMPLETE")
        self.assertFalse(observation["route_present"])

    def test_valid_control_requires_an_installed_route(self):
        result = evaluate_case({"disposition": "valid"}, True, '{"msg":"Peer Up"}',
                               {"update_confirmed": True},
                               {"status": "COMPLETE", "route_present": False},
                               {"status": "COMPLETE", "route_present": True})
        self.assertEqual(result["verdict"], "NO_VIOLATION")

    def test_prefix_map_rib_preserves_paths(self):
        prefix = "203.0.113.0/24"
        response = SimpleNamespace(returncode=0, stdout='{"%s":[{"best":true}]}' % prefix,
                                   stderr="")
        with patch("bgptopofuzz.gobgp_experiment.subprocess.run", return_value=response):
            observation = observe_rib("gobgp", "socket", prefix)
        self.assertEqual(observation["status"], "COMPLETE")
        self.assertTrue(observation["route_present"])

    def test_api_established_enum_is_six(self):
        response = SimpleNamespace(returncode=0,
                                   stdout='{"state":{"session_state":6}}', stderr="")
        with patch("bgptopofuzz.gobgp_experiment.subprocess.run", return_value=response):
            observation = observe_neighbor("gobgp", "socket", "10.0.12.1")
        self.assertTrue(observation["established"])

    def policy_fixture(self):
        materialized = materialized_experiment()
        node_id = "left"
        definitions = []
        prefix_sets = []
        assignments = {}
        for policy in materialized["topology"]["policies"]:
            statements = policy["statements"] + [{
                "id": policy["id"] + "__default", "match": {}, "action": policy["default"]}]
            definitions.append({"name": policy["id"], "statements": [{
                "name": statement["id"],
                "conditions": {} if "prefix" not in statement["match"] else {
                    "prefix_set": {"name": policy["id"]}},
                "actions": {"route_action": 1 if statement["action"] == "accept" else 2},
            } for statement in statements]})
            prefix_sets.append({"name": policy["id"], "prefix_list": [
                {"ip_prefix": statement["match"]["prefix"]}
                for statement in policy["statements"] if "prefix" in statement["match"]]})
            assignments[policy["direction"] + "_assignment"] = {
                "data": {"default_action": 1, "policies": definitions[-1:]}}
        return materialized, node_id, {"status": "COMPLETE", "queries": {
            "definitions": {"data": definitions}, "prefix_sets": {"data": prefix_sets},
            **assignments}}

    def test_policy_readback_matches_statement_actions_and_prefixes(self):
        materialized, node_id, evidence = self.policy_fixture()
        validate_policy_evidence(materialized, node_id, evidence)
        evidence["queries"]["definitions"]["data"][0]["statements"][0]["actions"]["route_action"] = 1
        with self.assertRaises(ExperimentError):
            validate_policy_evidence(materialized, node_id, evidence)

    def test_policy_readback_rejects_missing_prefix_set(self):
        materialized, node_id, evidence = self.policy_fixture()
        evidence["queries"]["prefix_sets"]["data"] = []
        with self.assertRaises(ExperimentError):
            validate_policy_evidence(materialized, node_id, evidence)


if __name__ == "__main__":
    unittest.main()
