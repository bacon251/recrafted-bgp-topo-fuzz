import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.gobgp_lab import as_path_set_name, prefix_set_name
from bgptopofuzz.gobgp_experiment import (
    enforce_execution_evidence, evaluate_case, evaluate_import_routes,
    import_policy_expectations, observe_gobgp, observe_neighbor, observe_rib,
    replay_history, validate_policy_evidence, wait_cleaned)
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

    def test_complete_witness_preserves_panic_with_incomplete_replays(self):
        result = evaluate_case({"disposition": "treat-as-withdraw"}, False,
                               '{"msg":"Peer Up"}\npanic: runtime error: index out of range',
                               {"update_confirmed": False,
                                "complete_witnesses": [{"tcp_stream": "1"}]})
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")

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

    def policy_fixture(self, materialized=None):
        materialized = materialized or materialized_experiment()
        node_id = "left"
        definitions = []
        prefix_sets = []
        as_path_sets = []
        assignments = {}
        for policy in materialized["topology"]["policies"]:
            statements = policy["statements"] + [{
                "id": policy["id"] + "__default", "match": {}, "action": policy["default"]}]
            actual_statements = []
            for statement in statements:
                conditions = {}
                if "prefix" in statement["match"]:
                    conditions["prefix_set"] = {
                        "name": prefix_set_name(policy["id"], statement["id"]), "type": 1}
                if "as_path" in statement["match"]:
                    name = as_path_set_name(policy["id"], statement["id"])
                    conditions["as_path_set"] = {"name": name, "type": 1}
                    as_path_sets.append({"name": name, "list": [statement["match"]["as_path"]]})
                actions = {"route_action": 1 if statement["action"] == "accept" else 2}
                if "as_path_prepend" in statement.get("set", {}):
                    prepend = statement["set"]["as_path_prepend"]
                    actions["as_prepend"] = {"repeat": prepend["repeat"]}
                    if prepend["asn"]:
                        actions["as_prepend"]["asn"] = prepend["asn"]
                actual_statements.append({
                    "name": statement["id"], "conditions": conditions, "actions": actions,
                })
            definitions.append({"name": policy["id"], "statements": actual_statements})
            prefix_sets.extend({"name": prefix_set_name(policy["id"], statement["id"]), "prefixes": [{
                "ip_prefix": statement["match"]["prefix"],
                "mask_length_min": int(statement["match"]["prefix"].split("/")[1]),
                "mask_length_max": int(statement["match"]["prefix"].split("/")[1]),
            }]} for statement in policy["statements"] if "prefix" in statement["match"])
            assignments[policy["direction"] + "_assignment"] = {
                "data": {"default_action": 1, "policies": definitions[-1:]}}
        return materialized, node_id, {"status": "COMPLETE", "queries": {
            "definitions": {"data": definitions}, "prefix_sets": {"data": prefix_sets},
            "as_path_sets": {"data": as_path_sets}, **assignments}}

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
        materialized, node_id, evidence = self.policy_fixture()
        evidence["queries"]["prefix_sets"]["data"][0]["prefixes"].append({
            "ip_prefix": "203.0.113.0/24", "mask_length_min": 24, "mask_length_max": 24,
        })
        with self.assertRaises(ExperimentError):
            validate_policy_evidence(materialized, node_id, evidence)
        materialized, node_id, evidence = self.policy_fixture()
        evidence["queries"]["prefix_sets"]["data"].append(
            evidence["queries"]["prefix_sets"]["data"][0])
        with self.assertRaisesRegex(ExperimentError, "duplicated"):
            validate_policy_evidence(materialized, node_id, evidence)

    def test_policy_readback_distinguishes_zero_and_leftmost_prepend(self):
        materialized = materialized_experiment()
        policy = materialized["topology"]["policies"][0]
        policy["statements"][0]["set"] = {"as_path_prepend": {"asn": 0, "repeat": 1}}
        materialized, node_id, evidence = self.policy_fixture(materialized)
        validate_policy_evidence(materialized, node_id, evidence)
        action = evidence["queries"]["definitions"]["data"][0]["statements"][0]["actions"]
        action["as_prepend"]["use_left_most"] = True
        with self.assertRaisesRegex(ExperimentError, "prepend mode"):
            validate_policy_evidence(materialized, node_id, evidence)
        action["as_prepend"] = {"asn": 65020, "repeat": 1}
        with self.assertRaisesRegex(ExperimentError, "prepend differs"):
            validate_policy_evidence(materialized, node_id, evidence)
        policy["statements"][0]["set"] = {"as_path_prepend": {"asn": 65020, "repeat": 1}}
        validate_policy_evidence(materialized, node_id, evidence)
        action["as_prepend"]["repeat"] = 2
        with self.assertRaisesRegex(ExperimentError, "prepend differs"):
            validate_policy_evidence(materialized, node_id, evidence)


class GoBgpAsPathPolicyTests(unittest.TestCase):
    def fixture(self):
        materialized = materialized_experiment()
        policy = next(item for item in materialized["topology"]["policies"]
                      if item["id"] == "left-import-speaker")
        policy["default"] = "reject"
        policy["statements"] = [{"id": "accept-zero", "match": {"as_path": "^0$"},
                                 "action": "accept"}]
        return GoBgpCaseOracleTests().policy_fixture(materialized)

    def path(self, segment_type, asn):
        return {"attrs": [{"type": 2, "as_paths": [{
            "segment_type": segment_type, "num": 1, "asns": [asn],
        }]}]}

    def test_independent_as_path_policy_preserves_segment_boundaries(self):
        materialized, node_id, evidence = self.fixture()
        validate_policy_evidence(materialized, node_id, evidence)
        prefix = "198.51.100.0/24"
        expected = import_policy_expectations(
            materialized, node_id, evidence, [prefix],
            routes={prefix: self.path(1, 65010)})
        self.assertEqual(expected, {prefix: False})
        expected = import_policy_expectations(
            materialized, node_id, evidence, [prefix],
            routes={prefix: self.path(2, 0)})
        self.assertEqual(expected, {prefix: True})
        malformed = self.path(1, 65010)
        del malformed["attrs"][0]["as_paths"][0]["num"]
        with self.assertRaises(ExperimentError):
            import_policy_expectations(materialized, node_id, evidence, [prefix],
                                       routes={prefix: malformed})
        evidence["queries"]["as_path_sets"]["data"] = []
        with self.assertRaises(ExperimentError):
            validate_policy_evidence(materialized, node_id, evidence)


class GoBgpMultiNlriTests(unittest.TestCase):
    allow = "203.0.113.0/24"
    deny = "198.51.100.0/24"

    def views(self, denied_present=False):
        before = {"status": "COMPLETE", "route_present": False,
                  "global_rib": {"prefix": self.allow},
                  "additional_rib": {self.deny: {"route_present": False}}}
        allowed_path = {"nlri": {"prefix": self.allow}, "peer-address": "speaker"}
        denied_path = {"nlri": {"prefix": self.deny}, "peer-address": "speaker"}
        after = {"status": "COMPLETE", "route_present": True,
                 "pre_policy_route_present": True,
                 "global_rib": {"status": "COMPLETE", "paths": [allowed_path]},
                 "adj_in": {"status": "COMPLETE", "peer": "speaker", "paths": [allowed_path]},
                 "additional_rib": {self.deny: {
                     "status": "COMPLETE", "route_present": denied_present,
                     "pre_policy_route_present": True,
                     "global_rib": {"status": "COMPLETE", "paths": [denied_path] if denied_present else []},
                     "adj_in": {"status": "COMPLETE", "peer": "speaker", "paths": [denied_path]}}}}
        return before, after

    def test_permit_and_deny_prefixes_are_evaluated_separately(self):
        before, after = self.views()
        expected = {self.allow: True, self.deny: False}
        result = evaluate_import_routes(before, after, expected)
        self.assertEqual(result["verdict"], "NO_VIOLATION")
        self.assertEqual(result["witnesses"], ["import.deny", "import.permit"])
        before, after = self.views(denied_present=True)
        result = evaluate_case({"disposition": "valid"}, True, '{"msg":"Peer Up"}',
                               {"update_confirmed": True}, before, after,
                               expected_routes=expected)
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        self.assertEqual(result["code"], "IMPORT_ROUTE_DENIED_PRESENT")
        self.assertEqual(result["prefix"], self.deny)
        del after["additional_rib"][self.deny]
        self.assertEqual(evaluate_import_routes(before, after, expected)["verdict"],
                         "INCOMPLETE")

    def test_policy_expectations_come_from_actual_readback(self):
        materialized, node_id, evidence = GoBgpCaseOracleTests().policy_fixture()
        result = import_policy_expectations(materialized, node_id, evidence,
                                            [self.allow, self.deny])
        self.assertEqual(result, {self.allow: True, self.deny: False})

    def test_observer_collects_each_additional_prefix(self):
        def rib(cli, socket, prefix, peer=None):
            return {"status": "COMPLETE", "prefix": prefix,
                    "route_present": prefix == self.allow if peer is None else True}
        with patch("bgptopofuzz.gobgp_experiment.observe_neighbor",
                   return_value={"status": "COMPLETE", "established": True}), \
                patch("bgptopofuzz.gobgp_experiment.observe_rib", side_effect=rib):
            result = observe_gobgp("gobgp", "socket", "peer", self.allow,
                                   additional_prefixes=[self.deny])
        self.assertEqual(result["status"], "COMPLETE")
        self.assertTrue(result["route_present"])
        self.assertFalse(result["additional_rib"][self.deny]["route_present"])
        self.assertTrue(result["additional_rib"][self.deny]["pre_policy_route_present"])

    def test_before_export_does_not_require_an_advertised_path(self):
        rib = {"status": "COMPLETE", "route_present": False, "paths": []}
        with patch("bgptopofuzz.gobgp_experiment.observe_neighbor",
                   return_value={"status": "COMPLETE", "established": True}), \
                patch("bgptopofuzz.gobgp_experiment.observe_rib", return_value=rib) as query:
            result = observe_gobgp("gobgp", "socket", "speaker", self.allow,
                                   require_established=False, export_peer="dut",
                                   export_socket="downstream-socket")
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["export"]["adj_out"]["status"], "NOT_APPLICABLE")
        self.assertFalse(any(call.kwargs.get("view") == "adj-out" for call in query.call_args_list))


class GoBgpCleanupTests(unittest.TestCase):
    def test_idle_and_empty_rib_is_clean(self):
        neighbors = [
            {"status": "COMPLETE", "session_state": 6},
            {"status": "COMPLETE", "session_state": 1},
        ]
        rib = {"status": "COMPLETE", "route_present": False}
        with patch("bgptopofuzz.gobgp_experiment.observe_neighbor", side_effect=neighbors), \
                patch("bgptopofuzz.gobgp_experiment.observe_rib", return_value=rib), \
                patch("bgptopofuzz.gobgp_experiment.time.sleep"):
            result = wait_cleaned("gobgp", "socket", "peer", "prefix", timeout=1)
        self.assertEqual(result["status"], "COMPLETE")

    def test_failed_or_unclean_observation_times_out(self):
        cases = [
            ({"status": "INCOMPLETE", "reason": "query failed"},
             {"status": "COMPLETE", "route_present": False}),
            ({"status": "COMPLETE", "session_state": 6},
             {"status": "COMPLETE", "route_present": False}),
            ({"status": "COMPLETE", "session_state": 1},
             {"status": "COMPLETE", "route_present": True}),
        ]
        for neighbor, rib in cases:
            with self.subTest(neighbor=neighbor, rib=rib), \
                    patch("bgptopofuzz.gobgp_experiment.observe_neighbor", return_value=neighbor), \
                    patch("bgptopofuzz.gobgp_experiment.observe_rib", return_value=rib), \
                    patch("bgptopofuzz.gobgp_experiment.time.monotonic", side_effect=[0, 0, 2]), \
                    patch("bgptopofuzz.gobgp_experiment.time.sleep"):
                result = wait_cleaned("gobgp", "socket", "peer", "prefix", timeout=1)
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertEqual(result["neighbor"], neighbor)
            self.assertEqual(result["global_rib"], rib)

    def test_every_replay_needs_a_complete_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.jsonl"
            complete = {"status": "COMPLETE", "stable": True}
            path.write_text(json.dumps(complete) + "\n", encoding="utf-8")
            self.assertEqual(replay_history(path, 2, settled=True)["status"], "INCOMPLETE")
            path.write_text(json.dumps(complete) + "\n" + json.dumps(complete) + "\n",
                            encoding="utf-8")
            self.assertEqual(replay_history(path, 2, settled=True)["status"], "COMPLETE")
            path.write_text(json.dumps({"status": "INCOMPLETE"}) + "\n" +
                            json.dumps(complete) + "\n", encoding="utf-8")
            self.assertEqual(replay_history(path, 2, settled=True)["status"], "INCOMPLETE")
            path.write_text("null\n" + json.dumps(complete) + "\n", encoding="utf-8")
            self.assertEqual(replay_history(path, 2)["status"], "INCOMPLETE")

    def test_execution_failure_does_not_hide_an_existing_finding(self):
        violation = {"verdict": "CONSTRAINT_VIOLATION", "code": "GOBGP_PROCESS_PANIC"}
        result = enforce_execution_evidence(violation, 1, {"status": "INCOMPLETE"})
        self.assertEqual(result["verdict"], "CONSTRAINT_VIOLATION")
        passed = {"verdict": "NO_VIOLATION"}
        self.assertEqual(enforce_execution_evidence(
            passed, 1, {"status": "COMPLETE"})["verdict"], "INCOMPLETE")
        self.assertEqual(enforce_execution_evidence(
            passed, 0, {"status": "INCOMPLETE"})["verdict"], "INCOMPLETE")
        self.assertEqual(enforce_execution_evidence(
            passed, 0, {"status": "COMPLETE"})["verdict"], "NO_VIOLATION")


if __name__ == "__main__":
    unittest.main()
