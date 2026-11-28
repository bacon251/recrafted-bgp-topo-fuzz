import ipaddress
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

from .errors import ExperimentError
from .gobgp_lab import (
    as_path_set_name, binary_metadata, prefix_set_name, run_script, sha256_file, write_plan,
)
from .jsonutil import read_json, write_json
from .runner import (
    export_capture_target, pcap_update_messages, run_process, selected_export_session,
    start_capture, stop_group, validate_injection_pcap,
)
from .policy_transform import evaluate_as_path_prepend, evaluate_extended_community_remove


def process_alive(pid_file):
    try:
        os.kill(int(Path(pid_file).read_text().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def observe_rib(gobgp_cli, socket_path, prefix, peer=None, view="adj-in"):
    if gobgp_cli is None:
        return {"status": "INCOMPLETE", "reason": "GoBGP CLI was not supplied"}
    if view not in ("adj-in", "adj-out"):
        raise ExperimentError("unsupported GoBGP peer RIB view " + view)
    query = ["global", "rib"] if peer is None else ["neighbor", peer, view]
    command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
               "-j", *query, prefix, "-a", "ipv4"]
    try:
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10, check=False,
                                   cwd=Path(socket_path).parent)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"status": "INCOMPLETE", "reason": str(error), "command": command}
    result = {"command": command, "returncode": completed.returncode,
              "stdout": completed.stdout, "stderr": completed.stderr, "peer": peer}
    if completed.returncode != 0:
        result.update(status="INCOMPLETE", reason="GoBGP RIB query failed")
        return result
    try:
        destinations = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        result.update(status="INCOMPLETE", reason=str(error))
        return result
    paths = None
    if destinations == {}:
        paths = []
    elif isinstance(destinations, dict) and set(destinations) <= {prefix}:
        paths = destinations.get(prefix, [])
    elif isinstance(destinations, list) and all(
            isinstance(destination, dict) and destination.get("prefix") == prefix
            and isinstance(destination.get("paths", []), list)
            for destination in destinations):
        paths = [path for destination in destinations
                 for path in destination.get("paths", [])]
    if not isinstance(paths, list) or any(not isinstance(path, dict) for path in paths):
        result.update(status="INCOMPLETE", reason="RIB response is not a prefix-scoped destination list")
        return result
    result.update(status="COMPLETE", prefix=prefix, destinations=destinations,
                  paths=paths, route_present=bool(paths))
    return result


def observe_policy(gobgp_cli, socket_path):
    commands = {
        "definitions": ["policy"],
        "prefix_sets": ["policy", "prefix"],
        "as_path_sets": ["policy", "as-path"],
        "import_assignment": ["global", "policy", "import"],
        "export_assignment": ["global", "policy", "export"],
    }
    evidence = {"status": "COMPLETE", "queries": {}}
    for name, query in commands.items():
        command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
                   "-j", *query]
        try:
            completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=10, check=False,
                                       cwd=Path(socket_path).parent)
            result = {"command": command, "returncode": completed.returncode,
                      "stdout": completed.stdout, "stderr": completed.stderr}
            if completed.returncode == 0:
                result["data"] = json.loads(completed.stdout)
            else:
                evidence["status"] = "INCOMPLETE"
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            result = {"command": command, "error": str(error)}
            evidence["status"] = "INCOMPLETE"
        evidence["queries"][name] = result
    return evidence


def validate_policy_evidence(materialized, node_id, evidence):
    if evidence["status"] != "COMPLETE":
        raise ExperimentError("GoBGP policy readback is incomplete")
    definitions = evidence["queries"]["definitions"].get("data")
    if not isinstance(definitions, list):
        raise ExperimentError("GoBGP policy definitions are not a list")
    by_name = {definition.get("name"): definition for definition in definitions
               if isinstance(definition, dict)}
    for policy in materialized["topology"]["policies"]:
        if policy["node"] != node_id:
            continue
        definition = by_name.get(policy["id"])
        if definition is None:
            raise ExperimentError("GoBGP policy is not installed: " + policy["id"])
        actual = [statement.get("name") for statement in definition.get("statements", [])]
        expected = [statement["id"] for statement in policy["statements"]]
        expected.append(policy["id"] + "__default")
        if actual != expected:
            raise ExperimentError("GoBGP policy statement order differs for " + policy["id"])
        expected_actions = {"accept": 1, "reject": 2}
        expected_statements = policy["statements"] + [{
            "id": policy["id"] + "__default", "action": policy["default"], "match": {},
        }]
        for statement, expected_statement in zip(definition["statements"], expected_statements):
            actions = statement.get("actions", {})
            if actions.get("route_action") != expected_actions[expected_statement["action"]]:
                raise ExperimentError("GoBGP policy action differs for " + statement["name"])
            set_actions = expected_statement.get("set", {})
            if set_actions and set(set_actions) not in (
                    {"as_path_prepend"}, {"extended_community_remove"}):
                raise ExperimentError("unsupported GoBGP set action in " + statement["name"])
            prepend = set_actions.get("as_path_prepend")
            actual_prepend = actions.get("as_prepend")
            if prepend is None:
                if actual_prepend is not None:
                    raise ExperimentError("unexpected GoBGP AS-path prepend in " + statement["name"])
            else:
                if not isinstance(actual_prepend, dict) or \
                        actual_prepend.get("use_left_most", False) is not False:
                    raise ExperimentError("GoBGP AS-path prepend mode differs for " + statement["name"])
                if actual_prepend.get("repeat") != prepend["repeat"]:
                    raise ExperimentError("GoBGP AS-path prepend differs for " + statement["name"])
                actual_asn = actual_prepend.get("asn")
                if prepend["asn"] == 0 and actual_asn is None:
                    evidence.setdefault("limitations", []).append({
                        "statement": statement["name"], "field": "as_prepend.asn",
                        "status": "unobserved", "reason": "proto3 JSON omits scalar zero and has no presence bit",
                    })
                elif type(actual_asn) is not int or actual_asn != prepend["asn"]:
                    raise ExperimentError("GoBGP AS-path prepend differs for " + statement["name"])
            removal = set_actions.get("extended_community_remove", {}).get("values")
            actual_removal = actions.get("ext_community")
            if removal is None:
                if actual_removal is not None:
                    raise ExperimentError("unexpected GoBGP EC action in " + statement["name"])
            else:
                expected_removal = [re.sub(r"^([^:]+):([0-9]+):([0-9]+)$",
                                           r"\1:^\2:\3$", value) for value in removal]
                if not isinstance(actual_removal, dict) or actual_removal.get("type") != 2 or \
                        sorted(actual_removal.get("communities", [])) != sorted(expected_removal):
                    raise ExperimentError("GoBGP EC removal differs for " + statement["name"])
        prefix_sets = evidence["queries"]["prefix_sets"].get("data")
        if not isinstance(prefix_sets, list):
            raise ExperimentError("GoBGP prefix-set readback is not a list")
        prefix_names = [item.get("name") or item.get("prefix_set_name")
                        for item in prefix_sets if isinstance(item, dict)]
        if len(prefix_names) != len(prefix_sets) or len(prefix_names) != len(set(prefix_names)):
            raise ExperimentError("GoBGP prefix-set names are missing or duplicated")
        prefix_sets = {item.get("name") or item.get("prefix_set_name"): item
                       for item in prefix_sets}
        for statement in policy["statements"]:
            condition = definition["statements"][policy["statements"].index(statement)]
            expression = statement["match"].get("as_path")
            if expression is not None:
                expected_name = as_path_set_name(policy["id"], statement["id"])
                if condition.get("conditions", {}).get("as_path_set", {}).get("name") != expected_name:
                    raise ExperimentError("GoBGP AS-path condition differs for " + statement["id"])
                actual_sets = evidence["queries"]["as_path_sets"].get("data")
                if not isinstance(actual_sets, list) or not any(
                        item.get("name") == expected_name and item.get("list") == [expression]
                        for item in actual_sets if isinstance(item, dict)):
                    raise ExperimentError("GoBGP AS-path set differs for " + statement["id"])
            prefix = statement["match"].get("prefix")
            if prefix is None:
                continue
            expected_name = prefix_set_name(policy["id"], statement["id"])
            if condition.get("conditions", {}).get("prefix_set", {}).get("name") != expected_name:
                raise ExperimentError("GoBGP prefix-set condition differs for " + statement["id"])
            defined_set = prefix_sets.get(expected_name)
            actual_prefixes = defined_set.get("prefixes") if defined_set is not None else None
            prefix_length = int(prefix.rsplit("/", 1)[1])
            if not isinstance(actual_prefixes, list) or len(actual_prefixes) != 1 or \
                    actual_prefixes[0].get("ip_prefix") != prefix or \
                    actual_prefixes[0].get("mask_length_min") != prefix_length or \
                    actual_prefixes[0].get("mask_length_max") != prefix_length:
                raise ExperimentError("GoBGP prefix-set differs for " + statement["id"])
        assignment = evidence["queries"][policy["direction"] + "_assignment"]["data"]
        assigned = [item.get("name") for item in assignment.get("policies", [])]
        if assigned != [policy["id"]]:
            raise ExperimentError("GoBGP %s assignment differs for %s" % (
                policy["direction"], policy["id"]))
        if assignment.get("default_action") != 1:
            raise ExperimentError("GoBGP %s default action differs" % policy["direction"])


def observed_as_path_text(path):
    attributes = [attribute for attribute in path.get("attrs", []) if attribute.get("type") == 2]
    if len(attributes) != 1:
        raise ExperimentError("AS-path policy requires exactly one observed AS_PATH")
    parts = []
    for segment in attributes[0].get("as_paths", []):
        kind = segment.get("segment_type")
        values = segment.get("asns")
        if kind not in (1, 2, 3, 4) or not isinstance(values, list) or \
                segment.get("num") != len(values) or any(type(asn) is not int for asn in values):
            raise ExperimentError("observed AS_PATH segment is incomplete")
        separators = {1: ",", 2: " ", 3: " ", 4: ","}
        delimiters = {1: ("{", "}"), 2: ("", ""), 3: ("(", ")"), 4: ("[", "]")}
        left, right = delimiters[kind]
        parts.append(left + separators[kind].join(str(asn) for asn in values) + right)
    return " ".join(parts)


def as_path_set_matches(evidence, condition, path):
    if condition.get("type") != 1:
        raise ExperimentError("only the readback ANY AS-path set option is supported")
    name = condition.get("name")
    actual = [item for item in evidence["queries"]["as_path_sets"].get("data", [])
              if item.get("name") == name]
    if len(actual) != 1 or not isinstance(actual[0].get("list"), list) or not actual[0]["list"]:
        raise ExperimentError("AS-path policy references an unreadable set")
    text = observed_as_path_text(path)
    for expression in actual[0]["list"]:
        if not isinstance(expression, str) or "_" in expression:
            raise ExperimentError("unsupported AS-path regular expression in independent evaluation")
        try:
            matched = re.search(expression, text) is not None
        except re.error as error:
            raise ExperimentError("invalid readback AS-path regular expression") from error
        if matched:
            return True
    return False


def import_policy_expectations(materialized, node_id, evidence, prefixes, routes=None):
    assigned = evidence["queries"]["import_assignment"]["data"].get("policies", [])
    policies = [policy for policy in materialized["topology"]["policies"]
                if policy["node"] == node_id and policy["direction"] == "import"]
    if len(assigned) != 1 or len(policies) != 1 or assigned[0].get("name") != policies[0]["id"]:
        raise ExperimentError("route evaluation requires one verified GoBGP import policy")
    definitions = evidence["queries"]["definitions"]["data"]
    definition = next((item for item in definitions if item.get("name") == assigned[0]["name"]), None)
    if definition is None:
        raise ExperimentError("assigned GoBGP import policy has no definition")
    prefix_sets = {item["name"]: item.get("prefixes", [])
                   for item in evidence["queries"]["prefix_sets"]["data"]}
    expected = {}
    for prefix in prefixes:
        network = ipaddress.ip_network(prefix)
        action = evidence["queries"]["import_assignment"]["data"].get("default_action")
        for statement in definition.get("statements", []):
            conditions = statement.get("conditions", {})
            if not conditions:
                action = statement.get("actions", {}).get("route_action")
                break
            if set(conditions) - {"prefix_set", "as_path_set"}:
                raise ExperimentError("unsupported condition in GoBGP route policy")
            matched = True
            if "prefix_set" in conditions:
                name = conditions["prefix_set"].get("name")
                if name not in prefix_sets:
                    raise ExperimentError("GoBGP policy references an unreadable prefix set")
                matched = False
                for entry in prefix_sets[name]:
                    candidate = ipaddress.ip_network(entry["ip_prefix"])
                    if entry.get("mask_length_min") != candidate.prefixlen or \
                            entry.get("mask_length_max") != candidate.prefixlen:
                        raise ExperimentError("only exact prefix-set entries are supported")
                    if candidate == network:
                        matched = True
            if matched and "as_path_set" in conditions:
                if routes is None or prefix not in routes:
                    raise ExperimentError("AS-path policy requires the received path attributes")
                matched = as_path_set_matches(evidence, conditions["as_path_set"], routes[prefix])
            if matched:
                action = statement.get("actions", {}).get("route_action")
                break
        if action not in (1, 2):
            raise ExperimentError("GoBGP import policy has no explicit route action")
        expected[prefix] = action == 1
    return expected


def observe_neighbor(gobgp_cli, socket_path, peer):
    command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
               "-j", "neighbor", peer]
    try:
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10, check=False,
                                   cwd=Path(socket_path).parent)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"status": "INCOMPLETE", "reason": str(error), "command": command}
    result = {"command": command, "returncode": completed.returncode,
              "stdout": completed.stdout, "stderr": completed.stderr}
    if completed.returncode != 0:
        result.update(status="INCOMPLETE", reason="GoBGP neighbor query failed")
        return result
    try:
        neighbor = json.loads(completed.stdout)
        session_state = neighbor["state"]["session_state"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        result.update(status="INCOMPLETE", reason="invalid neighbor observation: " + str(error))
        return result
    result.update(status="COMPLETE", neighbor=neighbor, session_state=session_state,
                  established=session_state == 6 or session_state == "established")
    return result


def rib_path_identity(observation):
    fields = ("nlri", "peer-address", "peer-id", "RemoteID", "LocalID", "attrs")
    return [{field: path.get(field) for field in fields}
            for path in observation.get("paths", [])]


def observe_gobgp(gobgp_cli, socket_path, peer, prefix, settle=False,
                  require_established=True, additional_prefixes=(),
                  export_peer=None, export_socket=None):
    def collect_export():
        if export_peer is None:
            return None
        export_socket_name = export_socket or socket_path
        neighbor = observe_neighbor(gobgp_cli, export_socket_name, export_peer)
        established = neighbor.get("established", False)
        if not require_established:
            adj_out = {"status": "NOT_APPLICABLE", "reason": "pre-trigger has no advertised path"}
        else:
            adj_out = observe_rib(gobgp_cli, socket_path, prefix,
                                  peer=export_peer, view="adj-out") if established else {
                "status": "INCOMPLETE", "reason": "export session is not Established"}
        downstream = observe_rib(gobgp_cli, export_socket_name, prefix)
        complete = (neighbor.get("status") == "COMPLETE" and established and
                    downstream.get("status") == "COMPLETE")
        return {"status": "COMPLETE" if complete else "INCOMPLETE",
                "neighbor": neighbor, "adj_out": adj_out, "downstream_rib": downstream}

    def collect():
        neighbor = observe_neighbor(gobgp_cli, socket_path, peer)
        global_rib = observe_rib(gobgp_cli, socket_path, prefix)
        adj_in = observe_rib(gobgp_cli, socket_path, prefix, peer=peer) \
            if neighbor.get("established") else {
                "status": "NOT_APPLICABLE", "reason": "injection session is not Established"}
        complete = (neighbor.get("status") == "COMPLETE"
                    and global_rib.get("status") == "COMPLETE"
                    and (not require_established or
                         (neighbor["established"] and adj_in.get("status") == "COMPLETE")))
        additional = {}
        for extra in additional_prefixes:
            extra_rib = observe_rib(gobgp_cli, socket_path, extra)
            extra_adj = observe_rib(gobgp_cli, socket_path, extra, peer=peer) \
                if neighbor.get("established") else {
                    "status": "NOT_APPLICABLE", "reason": "injection session is not Established"}
            extra_complete = (extra_rib.get("status") == "COMPLETE" and
                              (not neighbor.get("established") or
                               extra_adj.get("status") == "COMPLETE"))
            complete = complete and extra_complete
            additional[extra] = {
                "status": "COMPLETE" if extra_complete else "INCOMPLETE",
                "route_present": extra_rib.get("route_present"),
                "pre_policy_route_present": extra_adj.get("route_present"),
                "global_rib": extra_rib, "adj_in": extra_adj,
            }
        export = collect_export()
        if export is not None and export["status"] != "COMPLETE":
            complete = False
        return {
            "status": "COMPLETE" if complete else "INCOMPLETE",
            "route_present": global_rib.get("route_present"),
            "pre_policy_route_present": adj_in.get("route_present"),
            "neighbor": neighbor, "global_rib": global_rib, "adj_in": adj_in,
            "additional_rib": additional, "export": export,
        }

    observation = collect()
    observation["observed_at"] = time.time()
    if settle and observation["status"] == "COMPLETE":
        time.sleep(0.2)
        second = collect()
        keys = ("status", "route_present", "pre_policy_route_present")
        observation["stable"] = all(observation[key] == second[key] for key in keys) and all(
            rib_path_identity(observation[name]) == rib_path_identity(second[name])
            for name in ("global_rib", "adj_in")) and all(
            all(observation["additional_rib"][prefix][key] ==
                second["additional_rib"][prefix][key] for key in keys) and
            all(rib_path_identity(observation["additional_rib"][prefix][name]) ==
                rib_path_identity(second["additional_rib"][prefix][name])
                for name in ("global_rib", "adj_in"))
            for prefix in additional_prefixes)
        if export_peer is not None:
            observation["stable"] = observation["stable"] and all(
                observation["export"]["status"] == second["export"]["status"] == "COMPLETE"
                and (observation["export"][name]["status"] != "COMPLETE" or
                     rib_path_identity(observation["export"][name]) ==
                     rib_path_identity(second["export"][name]))
                for name in ("adj_out", "downstream_rib"))
        observation["confirmation"] = second
        if not observation["stable"]:
            observation["status"] = "INCOMPLETE"
    else:
        observation["stable"] = observation["status"] == "COMPLETE"
    return observation


def wait_ready(gobgp_cli, socket_path, peer, prefix, timeout=15, additional_prefixes=(),
               export_peer=None, export_socket=None):
    deadline = time.monotonic() + timeout
    observation = None
    while time.monotonic() < deadline:
        observation = observe_gobgp(gobgp_cli, socket_path, peer, prefix,
                                    require_established=False,
                                    additional_prefixes=additional_prefixes,
                                    export_peer=export_peer, export_socket=export_socket)
        if observation["status"] == "COMPLETE":
            return observation
        time.sleep(0.1)
    return observation


def notification_evidence(pcap, expected):
    rows = [row for row in pcap["rows"] if row["bgp.notify.major_error"]]
    matched = [row for row in rows if row["bgp.notify.major_error"] == str(expected["error"])
               and row["bgp.notify.minor_error_update"] == str(expected["subcode"])]
    return {"expected": expected, "rows": rows, "matched": matched}


def wait_cleaned(gobgp_cli, socket_path, peer, prefix, timeout=15, additional_prefixes=()):
    deadline = time.monotonic() + timeout
    observation = {"status": "INCOMPLETE", "reason": "cleanup observation did not run"}
    while time.monotonic() < deadline:
        neighbor = observe_neighbor(gobgp_cli, socket_path, peer)
        rib = observe_rib(gobgp_cli, socket_path, prefix)
        additional = {extra: observe_rib(gobgp_cli, socket_path, extra)
                      for extra in additional_prefixes}
        clean = (neighbor.get("status") == "COMPLETE" and neighbor.get("session_state") == 1
                 and rib.get("status") == "COMPLETE" and rib.get("route_present") is False
                 and all(extra.get("status") == "COMPLETE" and
                         extra.get("route_present") is False for extra in additional.values()))
        observation = {"status": "COMPLETE" if clean else "INCOMPLETE",
                       "neighbor": neighbor, "global_rib": rib, "additional_rib": additional}
        if clean:
            return observation
        time.sleep(0.05)
    observation["reason"] = "session or RIB did not return to a clean state"
    return observation


def replay_history(path, expected, settled=False):
    result = {"path": str(path), "expected": expected, "status": "INCOMPLETE"}
    try:
        observations = [json.loads(line) for line in Path(path).read_text(
            encoding="utf-8").splitlines() if line]
    except (OSError, json.JSONDecodeError) as error:
        result.update(observations=[], error=str(error))
        return result
    complete = len(observations) == expected and all(
        isinstance(observation, dict) and observation.get("status") == "COMPLETE"
        and (not settled or observation.get("stable") is True)
        for observation in observations)
    result.update(observations=observations,
                  status="COMPLETE" if complete else "INCOMPLETE")
    return result


def import_path_identity_error(observation, prefix):
    global_rib = observation.get("global_rib", observation)
    adj_in = observation.get("adj_in", observation)
    peer = adj_in.get("peer")
    received = adj_in.get("paths")
    accepted = global_rib.get("paths")
    if not isinstance(peer, str) or not isinstance(received, list) or len(received) != 1:
        return "one peer-scoped Adj-In path is required for " + prefix
    if not isinstance(accepted, list) or len(accepted) > 1:
        return "accepted path is absent or ambiguous for " + prefix
    for path in received + accepted:
        if path.get("nlri", {}).get("prefix") != prefix or path.get("peer-address") != peer:
            return "path identity differs from the injection prefix/peer for " + prefix
    return None


def evaluate_import_routes(before, after, expected):
    primary = before.get("global_rib", {}).get("prefix")
    if primary not in expected or set(before.get("additional_rib", {})) != set(expected) - {primary} \
            or set(after.get("additional_rib", {})) != set(expected) - {primary}:
        return {"verdict": "INCOMPLETE", "reason": "multi-NLRI prefix views do not match the plan"}
    evidence = []
    for prefix, expected_present in expected.items():
        before_view = before if prefix == primary else before["additional_rib"][prefix]
        after_view = after if prefix == primary else after["additional_rib"][prefix]
        actual = {"global_rib": after_view.get("route_present"),
                  "adj_in": after_view.get("pre_policy_route_present")}
        evidence.append({"prefix": prefix, "expected": expected_present, "actual": actual})
        if before_view.get("route_present") is not False:
            return {"verdict": "INCOMPLETE", "reason": "multi-NLRI baseline contains " + prefix}
        identity_error = import_path_identity_error(after_view, prefix)
        if identity_error is not None:
            return {"verdict": "INCOMPLETE", "reason": identity_error, "evidence": evidence}
        if actual["global_rib"] != expected_present:
            return {"verdict": "CONSTRAINT_VIOLATION", "rule": "R1 import route-set",
                    "code": "IMPORT_ROUTE_DENIED_PRESENT" if actual["global_rib"]
                    else "IMPORT_ROUTE_PERMIT_MISSING",
                    "prefix": prefix, "expected": expected_present, "actual": actual,
                    "evidence": evidence}
        if actual["adj_in"] is not True:
            return {"verdict": "INCOMPLETE", "reason": "pre-policy Adj-In is missing " + prefix,
                    "evidence": evidence}
    return {"verdict": "NO_VIOLATION", "code": None, "rule": "R1 import route-set",
            "evidence": evidence,
            "witnesses": sorted({"import.permit" if value else "import.deny"
                                 for value in expected.values()})}


def evaluate_case(case, alive, log_text, pcap_evidence, before=None, after=None,
                  expected_routes=None):
    if not pcap_evidence.get("update_confirmed") and not pcap_evidence.get("complete_witnesses"):
        return {"verdict": "INCOMPLETE", "reason": "malformed UPDATE was not confirmed on wire"}
    if '"msg":"Peer Up"' not in log_text:
        return {"verdict": "INCOMPLETE", "reason": "injection session did not reach Established"}
    if "panic: runtime error" in log_text or "SIGSEGV" in log_text:
        start = log_text.find("panic: runtime error")
        excerpt = log_text[start:] if start >= 0 else log_text[-4000:]
        return {"verdict": "CONSTRAINT_VIOLATION", "code": "GOBGP_PROCESS_PANIC",
                "expected": "no process panic", "actual": "panic", "evidence": excerpt}
    if not alive:
        return {"verdict": "INCOMPLETE", "reason": "daemon exited without a panic fingerprint"}
    if before is None or before.get("status") != "COMPLETE":
        return {"verdict": "INCOMPLETE", "reason": "pre-trigger RIB observation is incomplete"}
    if before["route_present"]:
        return {"verdict": "INCOMPLETE", "reason": "pre-trigger RIB already contains the probe"}
    if after is None or after.get("status") != "COMPLETE":
        return {"verdict": "INCOMPLETE", "reason": "post-trigger RIB observation is incomplete"}
    if "notification" in case:
        evidence = notification_evidence(pcap_evidence, case["notification"])
        if not evidence["matched"]:
            return {"verdict": "CONSTRAINT_VIOLATION", "code": "NOTIFICATION_MISMATCH",
                    "expected": case["notification"], "actual": evidence["rows"]}
        disposition_evidence = evidence["matched"]
    else:
        disposition_messages = {
            "treat-as-withdraw": "the received Update message was treated as withdraw",
            "attribute-discard": "Some attributes were discarded",
        }
        if case["disposition"] == "valid":
            disposition_evidence = "valid control; no malformed disposition is required"
            if expected_routes is not None:
                return evaluate_import_routes(before, after, expected_routes)
            expected_present = case["disposition"] in ("attribute-discard", "valid")
            if after["route_present"] != expected_present:
                return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_ROUTE_DISPOSITION_MISMATCH",
                        "expected": {"route_present": expected_present},
                        "actual": {"route_present": after["route_present"]}}
            return {"verdict": "NO_VIOLATION", "code": None,
                    "disposition_evidence": disposition_evidence,
                    "rib_evidence": {"before": before["route_present"], "after": after["route_present"]}}
        if case["disposition"] not in disposition_messages:
            return {"verdict": "INCOMPLETE", "reason": "unsupported malformed disposition"}
        message = disposition_messages[case["disposition"]]
        if message not in log_text:
            return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_DISPOSITION_MISMATCH",
                    "expected": case["disposition"], "actual": "disposition log absent"}
        disposition_evidence = message
    expected_present = case["disposition"] in ("attribute-discard", "valid")
    if case["disposition"] == "valid":
        disposition_evidence = "valid control; no malformed disposition is required"
    pre_policy_present = after.get("pre_policy_route_present")
    if pre_policy_present is None:
        pre_policy_present = after["route_present"]
    if after["route_present"] != expected_present or pre_policy_present != expected_present:
        return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_ROUTE_DISPOSITION_MISMATCH",
                "expected": {"global_rib": expected_present, "adj_in": expected_present},
                "actual": {"global_rib": after["route_present"], "adj_in": pre_policy_present}}
    return {"verdict": "NO_VIOLATION", "code": None,
            "disposition_evidence": disposition_evidence,
            "rib_evidence": {"before": before["route_present"], "after": after["route_present"],
                             "adj_in": pre_policy_present}}


def enforce_execution_evidence(oracle, return_code, cleanup):
    if oracle["verdict"] == "NO_VIOLATION" and (
            return_code != 0 or cleanup.get("status") != "COMPLETE"):
        oracle = dict(oracle)
        oracle.update(verdict="INCOMPLETE",
                      reason="ProtocolFuzzer failed or replay cleanup is incomplete")
    return oracle


def run_case(compiled, projection, gobgp_binary, output, confederation=None,
             gobgp_cli=None, protofuzzer=None, replays=1):
    compiled = Path(compiled).resolve()
    projection = Path(projection).resolve()
    gobgp_binary = Path(gobgp_binary).resolve()
    gobgp_cli = Path(gobgp_cli).resolve() if gobgp_cli is not None else None
    protofuzzer = Path(protofuzzer).resolve() if protofuzzer is not None else Path(
        "build/protocol-fuzzer-rootless/protofuzzer").resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    materialized = read_json(compiled / "materialized.json")
    binding = read_json(compiled / "fuzzer-binding.json")
    manifest = read_json(projection / "manifest.json")
    case = manifest["ordered_seeds"][0]["malformed"]
    confederation = case.get("confederation", confederation)
    probe = manifest["ordered_seeds"][0]["probe"]
    seed = dict(next(item for item in binding["seeds"] if item["id"] == probe))
    seed["malformed"] = case
    if type(replays) is not int or replays < 1:
        raise ExperimentError("GoBGP replays must be a positive integer")
    seed["replays"] = replays
    seed_by_id = {item["id"]: item for item in binding["seeds"]}
    additional_prefixes = [seed_by_id[item]["prefix"] for item in case.get("nlri_probes", [])
                           if item != probe]
    output.mkdir(parents=True)
    runtime = output / "runtime"
    plan = write_plan(compiled, materialized, output, gobgp_binary, confederation,
                      idle_hold_after_reset=case.get("idle_hold_after_reset"))
    dut = materialized["injection"]["dut"]
    speaker = binding["speaker"]["node"]
    rib_socket = runtime / dut / "gobgp.sock"
    captures = []
    export_messages = None
    prepend_enabled = any(
        "as_path_prepend" in statement.get("set", {})
        for policy in materialized["topology"]["policies"] for statement in policy["statements"])
    ec_remove_enabled = any(
        "extended_community_remove" in statement.get("set", {})
        for policy in materialized["topology"]["policies"] for statement in policy["statements"])
    export_session = selected_export_session(materialized) if prepend_enabled else None
    export_peer = None
    export_socket = None
    if export_session is not None:
        export_side = "left" if export_session["left"] == dut else "right"
        other_side = "right" if export_side == "left" else "left"
        export_peer = export_session[export_side + "_endpoint"]["ip"]
        export_socket = runtime / export_session[other_side] / "gobgp.sock"
    alive = False
    before = None
    after = None
    expected_routes = None
    record = {
        "case": case["id"], "probe": probe, "disposition": case["disposition"],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "binding_sha256": binding["binding_sha256"],
        "projection_sha256": manifest["projection_sha256"],
        "replays": replays,
        "stack": binary_metadata(gobgp_binary),
        "protofuzzer_sha256": sha256_file(protofuzzer),
        "config_manifest": read_json(plan / "config-manifest.json"),
    }
    try:
        run_script("up", plan, runtime, gobgp_binary)
        before = wait_ready(gobgp_cli, rib_socket,
                            binding["transport"]["source_ip"], seed["prefix"],
                            additional_prefixes=additional_prefixes,
                            export_peer=export_peer, export_socket=export_socket)
        record["before_rib"] = before
        record["policy_evidence"] = observe_policy(gobgp_cli, rib_socket)
        validate_policy_evidence(materialized, dut, record["policy_evidence"])
        if case.get("nlri_probes"):
            expected_routes = import_policy_expectations(
                materialized, dut, record["policy_evidence"],
                [seed_by_id[item]["prefix"] for item in case["nlri_probes"]])
            record["expected_import"] = expected_routes
        if before is None or before["status"] != "COMPLETE":
            raise ExperimentError("injection session did not become Established")
        injection = next(session for session in materialized["topology"]["sessions"]
                         if session["id"] == binding["session"])
        link = next(link for link in materialized["topology"]["links"]
                    if link["id"] == injection["link"])
        interface = next(endpoint["interface"] for endpoint in link["endpoints"]
                         if endpoint["node"] == speaker)
        captures.append(start_capture(runtime, speaker, interface, output / "injection.pcap"))
        if export_session is not None:
            export_node, export_interface = export_capture_target(materialized)
            captures.append(start_capture(runtime, export_node, export_interface,
                                          output / "export.pcap"))
        replay = output / "replay"
        replay.mkdir()
        template = projection / manifest["ordered_seeds"][0]["replay_template"]
        for replay_index in range(replays):
            shutil.copyfile(template, replay / ("%03d-" % replay_index + template.name))
        environment = dict(os.environ)
        environment.pop("BGP_TOPO_RESULT", None)
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        environment["PROTO_FUZZER_DISABLE_PRIVILEGED"] = "1"
        environment["PROTO_FUZZER_DISABLE_BUILTIN_PCAP"] = "1"
        after_path = output / "after-observation.json"
        after_command = [
            sys.executable, "-m", "bgptopofuzz", "observe-gobgp",
            "--gobgp-cli", str(gobgp_cli), "--socket", str(rib_socket),
            "--peer", binding["transport"]["source_ip"], "--prefix", seed["prefix"],
            "--output", str(after_path), "--settle",
            "--history", str(output / "after-history.jsonl"),
        ]
        if export_session is not None:
            after_command.extend(["--export-peer", export_peer,
                                  "--export-socket", str(export_socket)])
        for extra in additional_prefixes:
            after_command.extend(["--additional-prefix", extra])
        if "notification" in case:
            after_command.append("--allow-not-established")
        environment["BGP_TOPO_AFTER_CMD"] = shlex.join(after_command) + \
            " > " + shlex.quote(str(output / "after-hook.log")) + " 2>&1"
        cleanup_command = [
            sys.executable, "-m", "bgptopofuzz", "cleanup-gobgp",
            "--gobgp-cli", str(gobgp_cli), "--socket", str(rib_socket),
            "--peer", binding["transport"]["source_ip"], "--prefix", seed["prefix"],
            "--output", str(output / "cleanup-current.json"),
            "--history", str(output / "cleanup-history.jsonl"),
        ]
        for extra in additional_prefixes:
            cleanup_command.extend(["--additional-prefix", extra])
        environment["BGP_TOPO_CLEANUP_CMD"] = shlex.join(cleanup_command) + \
            " > " + shlex.quote(str(output / "cleanup-hook.log")) + " 2>&1"
        speaker_pid = int((runtime / (speaker + ".pid")).read_text().strip())
        command = [
            "nsenter", "-t", str(speaker_pid), "-U", "-n", "--preserve-credentials",
            str(protofuzzer), "-p", "app_tcp", "-f", str(template),
            "-x", str(projection / "reference.xml"),
            "-R", str(projection / "response.xml"),
            "-c", str(projection / "resource.xml"),
            "-l", str(replay), "-L", "debug",
        ]
        return_code, log = run_process(command, output, environment)
        (output / "fuzzer.log").write_text(log, encoding="utf-8")
        write_json(output / "execution-command.json", {
            "command": command, "cwd": str(Path.cwd()), "exit_status": return_code,
            "environment": {key: environment[key] for key in (
                "PYTHONPATH", "PROTO_FUZZER_DISABLE_PRIVILEGED",
                "PROTO_FUZZER_DISABLE_BUILTIN_PCAP", "BGP_TOPO_AFTER_CMD",
                "BGP_TOPO_CLEANUP_CMD")},
        })
        expected_wire = read_json((projection / manifest["ordered_seeds"][0]["resolved"]).with_name(
            "wire.json"))
        pcap = validate_injection_pcap(output / "injection.pcap", binding, seed, expected_wire,
                                       manifest["ordered_seeds"][0]["sequence_sha256"])
        pcap["rows"] = pcap.get("rows", [])
        record["fuzzer_return_code"] = return_code
        record["fuzzer_command"] = command
        record["pcap"] = pcap
        alive = process_alive(runtime / dut / "gobgpd.pid")
        after = read_json(after_path) if after_path.is_file() else {
            "status": "INCOMPLETE", "reason": "after hook did not produce an observation"}
        history_path = output / "after-history.jsonl"
        record["after_history"] = replay_history(history_path, replays, settled=True)
        if record["after_history"]["status"] != "COMPLETE":
            after["status"] = "INCOMPLETE"
            after["stable"] = False
        record["after_rib"] = after
        record["after_observed_at"] = after_path.stat().st_mtime if after_path.is_file() else None
        if export_session is not None:
            export_side = "left" if export_session["left"] == dut else "right"
            other_side = "right" if export_side == "left" else "left"
            record["export_pcap"] = {
                "path": str(output / "export.pcap"),
                "source": export_session[export_side + "_endpoint"]["ip"],
                "target": export_session[other_side + "_endpoint"]["ip"],
                "not_before": next((row["frame.time_epoch"] for row in pcap["rows"]
                                    if row["frame.number"] == pcap.get("update", {}).get("frame")),
                                   None),
                "not_after": record["after_observed_at"],
            }
            if record["export_pcap"]["not_before"] is not None and \
                    record["after_observed_at"] is not None:
                export_messages = pcap_update_messages(
                    output / "export.pcap", record["export_pcap"]["source"],
                    record["export_pcap"]["target"],
                    not_before=float(record["export_pcap"]["not_before"]),
                    not_after=record["after_observed_at"])
        cleanup_path = output / "cleanup-current.json"
        record["cleanup_history"] = replay_history(output / "cleanup-history.jsonl", replays)
        record["cleaned"] = read_json(cleanup_path) if cleanup_path.is_file() else {
            "status": "INCOMPLETE", "reason": "cleanup hook did not produce an observation"}
        if record["cleanup_history"]["status"] != "COMPLETE" or \
                record["cleaned"].get("status") != "COMPLETE":
            record["cleaned"]["status"] = "INCOMPLETE"
    except ExperimentError as error:
        record["experiment_error"] = str(error)
        after = {"status": "NOT_APPLICABLE", "reason": "experiment did not reach the trigger"}
    finally:
        for capture in captures:
            stop_group(capture)
        run_script("down", plan, runtime, gobgp_binary)
    log_path = runtime / dut / "gobgpd.log"
    log_text = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
    (output / "gobgpd.log").write_text(log_text, encoding="utf-8")
    record["cleanup_alive"] = process_alive(runtime / dut / "gobgpd.pid")
    record["process_alive"] = alive
    record["daemon_log"] = str(output / "gobgpd.log")
    if expected_routes is None and any(
            "as_path" in statement["match"]
            for policy in materialized["topology"]["policies"]
            if policy["node"] == dut and policy["direction"] == "import"
            for statement in policy["statements"]):
        expected_routes = {}
        try:
            paths = after["adj_in"]["paths"]
            if after["status"] == "COMPLETE" and len(paths) == 1 and \
                    paths[0].get("nlri", {}).get("prefix") == seed["prefix"] and \
                    paths[0].get("peer-address") == binding["transport"]["source_ip"]:
                expected_routes = import_policy_expectations(
                    materialized, dut, record["policy_evidence"], [seed["prefix"]],
                    routes={seed["prefix"]: paths[0]})
                record["expected_import"] = expected_routes
        except (ExperimentError, KeyError, TypeError, ValueError) as error:
            record["expected_import_error"] = str(error)
    record["before_rib"] = before
    record["oracle"] = evaluate_case(case, alive, log_text, pcap if "pcap" in record else {},
                                     before, after, expected_routes=expected_routes)
    if prepend_enabled:
        export_side = "left" if export_session["left"] == dut else "right"
        transformation = evaluate_as_path_prepend(
            record["policy_evidence"], dut, export_session[export_side + "_endpoint"]["as"],
            after, export_messages, export_session)
        transformation["export_session"] = export_session["id"]
        record["transformation"] = transformation
        if transformation["verdict"] == "CONSTRAINT_VIOLATION":
            record["route_oracle"] = record["oracle"]
            record["oracle"] = {key: transformation[key]
                                for key in ("verdict", "code", "rule")}
        elif transformation["verdict"] == "INCOMPLETE" and \
                record["oracle"]["verdict"] == "NO_VIOLATION":
            record["oracle"] = {"verdict": "INCOMPLETE", "reason": transformation["reason"]}
    if ec_remove_enabled:
        transformation = {"verdict": "INCOMPLETE", "reason": "base wire and route evidence are incomplete"}
        if record["oracle"]["verdict"] == "NO_VIOLATION":
            observations = record["after_history"]["observations"]
            timestamps = [item.get("observed_at") for item in observations]
            if len(timestamps) != replays or any(type(value) not in (int, float) for value in timestamps):
                raise ExperimentError("EC replay observations lack timestamps")
            try:
                input_messages = pcap_update_messages(
                    output / "injection.pcap", binding["transport"]["source_ip"],
                    binding["transport"]["target_ip"],
                    not_before=timestamps[-2] if replays > 1 else None,
                    not_after=timestamps[-1])
                transformation = evaluate_extended_community_remove(
                    record["policy_evidence"], dut, after, input_messages)
            except (ExperimentError, OSError, ValueError, subprocess.SubprocessError) as error:
                transformation = {"verdict": "INCOMPLETE", "reason": str(error)}
        record["extended_community_transformation"] = transformation
        if transformation["verdict"] == "CONSTRAINT_VIOLATION":
            record["route_oracle"] = record["oracle"]
            record["oracle"] = {key: transformation[key]
                                for key in ("verdict", "code", "rule")}
        elif transformation["verdict"] == "INCOMPLETE":
            record["oracle"] = {"verdict": "INCOMPLETE", "reason": transformation["reason"]}
    record["oracle"] = enforce_execution_evidence(
        record["oracle"], record.get("fuzzer_return_code"),
        record.get("cleanup_history", {"status": "INCOMPLETE"}))
    write_json(output / "run-record.json", record)
    return record
