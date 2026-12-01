import json
from pathlib import Path

from .errors import ExperimentError
from .frr import layer1_edges, router_bindings, statement_sequence
from .jsonutil import read_json, semantic_sha256, write_json


def frame_records(frame):
    return json.loads(frame.to_json(orient="records", force_ascii=False, default_handler=str))


def load_compiled(path):
    path = Path(path)
    materialized = read_json(path / "materialized.json")
    constraints = read_json(path / "constraints.json")
    if constraints["source"]["experiment_sha256"] != materialized["experiment_sha256"]:
        raise ExperimentError("constraints and materialized experiment hashes differ")
    snapshot = path / "batfish" / "snapshot"
    if not snapshot.is_dir():
        raise ExperimentError("compiled experiment has no Batfish snapshot; compile with --batfish")
    return path, materialized, constraints, snapshot


def expected_peers(materialized, selected_node=None):
    expected = {}
    for node in materialized["topology"]["nodes"]:
        if node["kind"] != "router" or selected_node is not None and node["id"] != selected_node:
            continue
        for binding in router_bindings(materialized, node["id"]):
            key = (node["id"], binding["remote"]["ip"])
            expected[key] = {
                "Node": node["id"],
                "Local_AS": binding["local"]["as"],
                "Local_IP": binding["local"]["ip"],
                "Remote_AS": str(binding["remote"]["as"]),
                "Remote_IP": binding["remote"]["ip"],
                "Import_Policy": [binding["import_policy"]],
                "Export_Policy": [binding["export_policy"]],
            }
    return expected


def actual_index(records, remote_key):
    result = {}
    for record in records:
        key = (str(record["Node"]).lower(), str(record[remote_key]))
        if key in result:
            raise ExperimentError("duplicate Batfish peer record for %s/%s" % key)
        result[key] = record
    return result


def peer_checks(materialized, records, selected_node=None):
    expected = expected_peers(materialized, selected_node)
    actual = actual_index(records, "Remote_IP")
    checks = []
    for key, wanted in sorted(expected.items()):
        observed = actual.get((key[0].lower(), key[1]))
        differences = {}
        if observed is None:
            differences["record"] = {"expected": wanted, "actual": None}
        else:
            for field in ("Local_AS", "Local_IP", "Remote_AS", "Remote_IP",
                          "Import_Policy", "Export_Policy"):
                actual_value = observed.get(field)
                if field in ("Local_AS", "Remote_AS"):
                    actual_value = str(actual_value)
                    wanted_value = str(wanted[field])
                else:
                    wanted_value = wanted[field]
                if actual_value != wanted_value:
                    differences[field] = {"expected": wanted_value, "actual": actual_value}
        checks.append({
            "type": "BGP_PEER_CONFIGURATION",
            "node": key[0],
            "remote_ip": key[1],
            "expected": wanted,
            "actual": observed,
            "differences": differences,
            "status": "SATISFIED" if observed is not None and not differences else "CONFIG_MISMATCH",
        })
    expected_keys = {(node.lower(), remote) for node, remote in expected}
    for actual_key in sorted(set(actual) - expected_keys):
        checks.append({
            "type": "UNEXPECTED_BGP_PEER",
            "node": actual_key[0],
            "remote_ip": actual_key[1],
            "expected": None,
            "actual": actual[actual_key],
            "status": "CONFIG_MISMATCH",
        })
    return checks


def layer1_checks(materialized, records):
    expected = set()
    for edge in layer1_edges(materialized)["edges"]:
        for source, target in ((edge["node1"], edge["node2"]), (edge["node2"], edge["node1"])):
            expected.add((("%s[%s]" % (source["hostname"], source["interfaceName"])).lower(),
                          ("%s[%s]" % (target["hostname"], target["interfaceName"])).lower()))
    actual = {(str(record["Interface"]).lower(), str(record["Remote_Interface"]).lower())
              for record in records}
    return [{
        "type": "LAYER1_INTERFACES",
        "expected": sorted(expected),
        "actual": sorted(actual),
        "status": "SATISFIED" if expected == actual else "CONFIG_MISMATCH",
    }]


def session_checks(materialized, records):
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    actual = actual_index(records, "Remote_IP")
    checks = []
    for (node, remote_ip), wanted in sorted(expected_peers(materialized).items()):
        remote_node = next(endpoint["node"] for session in materialized["topology"]["sessions"]
                           for endpoint in (session["left_endpoint"], session["right_endpoint"])
                           if endpoint["node"] != node and endpoint["ip"] == remote_ip
                           and node in (session["left"], session["right"]))
        if nodes[remote_node]["kind"] != "router":
            continue
        observed = actual.get((node.lower(), remote_ip))
        satisfied = observed is not None and observed.get("Established_Status") == "ESTABLISHED" \
            and "IPV4_UNICAST" in (observed.get("Address_Families") or [])
        checks.append({
            "type": "ROUTER_ROUTER_SESSION",
            "node": node,
            "remote_node": remote_node,
            "remote_ip": remote_ip,
            "expected": {"Established_Status": "ESTABLISHED", "Address_Families": ["IPV4_UNICAST"]},
            "actual": observed,
            "status": "SATISFIED" if satisfied else "CONFIG_MISMATCH",
        })
    return checks


def policy_map(materialized):
    return {policy["id"]: policy for policy in materialized["topology"]["policies"]}


def policy_decisions(bf, materialized, constraints, output):
    from pybatfish.datamodel.route import BgpRoute

    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    speaker = nodes[materialized["injection"]["speaker"]]
    policies = policy_map(materialized)
    groups = {}
    for rule in constraints["rules"]:
        if rule["applicability"] != "APPLICABLE":
            continue
        key = (rule["node"], rule["expected"]["policy"], rule["direction"])
        groups.setdefault(key, []).append(rule)
    results = []
    for (node, policy_name, direction), rules in sorted(groups.items()):
        if any("as_path" not in rule["input"] for rule in rules):
            raise ExperimentError("Batfish structured AS_PATH input is not implemented; "
                                  "use the runtime segment-aware oracle")
        routes = [BgpRoute(
            network=rule["input"]["prefix"],
            originatorIp=speaker["router_id"],
            originType=rule["input"]["origin"].lower(),
            protocol="bgp",
            asPath=rule["input"]["as_path"],
            communities=[],
            localPreference=100,
            metric=rule["input"].get("med", 0),
            nextHopIp=rule["input"]["next_hop"],
        ) for rule in rules]
        question_direction = "in" if direction == "import" else "out"
        answer = bf.q.testRoutePolicies(
            nodes=node, policies=policy_name, inputRoutes=routes,
            direction=question_direction).answer().frame()
        records = frame_records(answer)
        label = "policy_%s_%s_%s" % (node, policy_name, direction)
        write_json(output / "queries" / (label + ".json"), records)
        if len(records) != len(rules):
            raise ExperimentError("Batfish returned %d rows for %d policy probes" % (
                len(records), len(rules)))
        policy = policies[policy_name]
        for rule, record in zip(rules, records):
            expected_action = "PERMIT" if rule["expected"]["decision"] == "accept" else "DENY"
            sequence = statement_sequence(policy, rule["expected"]["statement"])
            expected_trace = "Matched route-map %s entry %d" % (policy_name, sequence)
            trace = record.get("Trace") or []
            action_satisfied = record.get("Action") == expected_action
            trace_satisfied = expected_trace in trace
            output_satisfied = (record.get("Output_Route") is not None) == (
                expected_action == "PERMIT")
            input_route = record.get("Input_Route") or ""
            input_satisfied = "network='%s'" % rule["input"]["prefix"] in input_route
            expected_med = rule["expected"].get("output_attributes", {}).get("med")
            attributes_satisfied = expected_med is None or (
                expected_action == "DENY" or
                ("metric=%d" % expected_med) in (record.get("Output_Route") or ""))
            satisfied = action_satisfied and trace_satisfied and output_satisfied and input_satisfied \
                and attributes_satisfied
            results.append({
                "type": "POLICY_DECISION",
                "rule_id": rule["id"],
                "node": node,
                "policy": policy_name,
                "direction": direction,
                "expected": {
                    "action": expected_action,
                    "trace": expected_trace,
                    "statement": rule["expected"]["statement"],
                    "output_attributes": rule["expected"].get("output_attributes", {}),
                },
                "actual": {
                    "action": record.get("Action"),
                    "trace": trace,
                    "input_route": record.get("Input_Route"),
                    "output_route": record.get("Output_Route"),
                    "difference": record.get("Difference"),
                },
                "status": "SATISFIED" if satisfied else
                          "INCOMPLETE" if not input_satisfied else "CONFIG_MISMATCH",
            })
    return results


def analyze_batfish(compiled, output, host="localhost", port=9996, network=None):
    from pybatfish.client.session import Session

    compiled, materialized, constraints, snapshot = load_compiled(compiled)
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    output.mkdir(parents=True, exist_ok=True)
    network = network or "bgptopofuzz-" + materialized["experiment_sha256"][:16]
    snapshot_name = "snapshot-" + materialized["materialized_sha256"][:16]
    import pybatfish
    bf = Session(host=host, port=port)
    tool_versions = bf.get_component_versions()
    tool_versions["pybatfish"] = getattr(pybatfish, "__version__", "unknown")
    bf.set_network(network)
    bf.init_snapshot(str(snapshot.resolve()), name=snapshot_name, overwrite=True)
    answers = {}
    for question in ("fileParseStatus", "parseWarning", "undefinedReferences",
                     "viConversionWarning", "layer1Edges", "bgpSessionCompatibility",
                     "bgpSessionStatus", "bgpPeerConfiguration"):
        records = frame_records(getattr(bf.q, question)().answer().frame())
        answers[question] = records
        write_json(output / "queries" / (question + ".json"), records)
    checks = []
    bad_parse = [record for record in answers["fileParseStatus"]
                 if record.get("Status") != "PASSED"]
    warnings = {name: answers[name] for name in
                ("parseWarning", "undefinedReferences", "viConversionWarning") if answers[name]}
    checks.append({
        "type": "CONFIGURATION_PARSE",
        "expected": {"unparsed": [], "warnings": {}},
        "actual": {"unparsed": bad_parse, "warnings": warnings},
        "status": "SATISFIED" if not bad_parse and not warnings else "INCOMPLETE",
    })
    checks.extend(layer1_checks(materialized, answers["layer1Edges"]))
    checks.extend(peer_checks(materialized, answers["bgpPeerConfiguration"]))
    checks.extend(session_checks(materialized, answers["bgpSessionStatus"]))
    checks.extend(policy_decisions(bf, materialized, constraints, output))
    statuses = {check["status"] for check in checks}
    status = "INCOMPLETE" if "INCOMPLETE" in statuses else \
        "CONFIG_MISMATCH" if "CONFIG_MISMATCH" in statuses else "SATISFIED"
    evidence = {
        "schema_version": "bgptopofuzz.config-evidence/v1",
        "level": "batfish-static",
        "status": status,
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "network": network,
        "snapshot": snapshot_name,
        "tool_versions": tool_versions,
        "external_speaker_boundary": materialized["injection"]["speaker"],
        "checks": checks,
        "independent_policy_bindings": answers["bgpPeerConfiguration"],
        "runtime_evidence": False,
        "deferred_feature_semantics": [{
            "feature": feature["id"], "med_unchanged_session": feature["med_unchanged_session"],
            "evidence_required": "daemon-effective and downstream MED preservation",
        } for feature in materialized["features"] if feature["type"] == "med_filter"],
    }
    evidence["evidence_sha256"] = semantic_sha256(evidence)
    write_json(output / "config-evidence.json", evidence)
    return evidence
