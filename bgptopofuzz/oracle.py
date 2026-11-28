import copy
import ipaddress

from .observation import ObservationError, paths, pre_export_source, session_state, unique_path, view


class PolicyError(ValueError):
    pass


def evaluate_assignment(assignment, route):
    for policy in assignment["policies"]:
        for statement in policy["statements"]:
            matched = True
            for condition in statement["conditions"]:
                if condition["type"] == "unsupported":
                    raise PolicyError(condition["reason"])
                if condition["type"] == "med":
                    if route.get("med") != condition["value"]:
                        matched = False
                        break
                    continue
                if condition["type"] != "prefix-list":
                    raise PolicyError("unsupported condition type " + condition["type"])
                network = ipaddress.ip_network(route["prefix"], strict=True)
                condition_matched = False
                for action, prefix in condition["entries"]:
                    candidate = ipaddress.ip_network(prefix, strict=True)
                    if action != "permit" or network != candidate:
                        continue
                    condition_matched = True
                    break
                if not condition_matched:
                    matched = False
                    break
            if not matched:
                continue
            if statement["action"] not in ("accept", "reject"):
                raise PolicyError("unsupported statement action in " + policy["name"])
            return {
                "allowed": statement["action"] == "accept",
                "policy": policy["name"],
                "statement": statement["name"],
                "set_clauses": list(statement.get("set_clauses") or []),
            }
    return {"allowed": assignment["default"] == "accept", "policy": None,
            "statement": "default-" + assignment["default"], "set_clauses": []}


def transformed_route(route, decision):
    transformed = copy.deepcopy(route)
    for clause in decision["set_clauses"]:
        parts = clause.split()
        if len(parts) == 2 and parts[0] == "metric" and parts[1].isdigit():
            transformed["med"] = int(parts[1])
        else:
            raise PolicyError("unsupported attribute action: " + clause)
    return transformed


def expected_export_route(materialized, constraints, dut, peer, source, decision):
    expected = transformed_route(source, decision)
    configured = constraints["nodes"][dut]["peers"][peer]
    local_as = next(node["as"] for node in materialized["topology"]["nodes"] if node["id"] == dut)
    if configured["remote_as"] != local_as and not configured.get("attribute_unchanged_med", False):
        expected["med"] = None
    return expected


def issue(rule, code, message):
    return {"rule": rule, "code": code, "message": message}


def result(rule, status, expected=None, actual=None, evidence=None, witness=None):
    return {"rule": rule, "status": status, "expected": expected, "actual": actual,
            "evidence": evidence or [], "witness": witness}


def check_common(snapshot, materialized, probe, after):
    problems = []
    if snapshot.get("schema_version") != "bgptopofuzz.observation/v1":
        problems.append(issue("R0", "OBSERVATION_SCHEMA", "unsupported observation schema"))
    collection = snapshot.get("collection", {})
    if collection.get("status") != "COMPLETE" or collection.get("stable") is not True:
        problems.append(issue("R0", "OBSERVATION_INCOMPLETE", "collection is not complete and stable"))
    if snapshot.get("experiment_sha256") != materialized["experiment_sha256"]:
        problems.append(issue("R0", "EXPERIMENT_MISMATCH", "observation experiment hash differs"))
    if not snapshot.get("evidence_refs"):
        problems.append(issue("R0", "RAW_EVIDENCE_MISSING", "observation has no raw evidence references"))
    if after:
        wire = collection.get("wire", {})
        if wire.get("update_confirmed") is not True:
            problems.append(issue("R0", "WIRE_INPUT_MISSING", "after update has no wire confirmation"))
        if "nlri_probes" in wire:
            prefixes = wire.get("nlri_prefixes")
            probes = wire["nlri_probes"]
            if not isinstance(probes, list) or not isinstance(prefixes, dict) or \
                    not all(isinstance(item, str) for item in probes) or \
                    len(probes) != len(set(probes)) or set(probes) != set(prefixes) or \
                    prefixes.get(probe["id"]) != probe["prefix"]:
                problems.append(issue("R0", "WIRE_PROBE_MISMATCH",
                                      "multi-NLRI wire mapping differs from the seed"))
        elif wire.get("probe") != probe["id"] or wire.get("prefix") != probe["prefix"]:
            problems.append(issue("R0", "WIRE_PROBE_MISMATCH", "wire probe/prefix differs from the seed"))
        if wire.get("operation") != "announce":
            problems.append(issue("R0", "UNSUPPORTED_OPERATION", "route-set checker requires an announce"))
        if not wire.get("sequence_sha256"):
            problems.append(issue("R0", "WIRE_HASH_MISSING", "wire input has no sequence hash"))
    return problems


def checked_candidate(path, description, require_best=False):
    if path.get("valid") is not True or not path.get("next_hops"):
        raise ObservationError(description + " validity/next-hop is not established")
    if require_best and path.get("best") is not True:
        raise ObservationError(description + " is not the unique best source")
    return path


def checked_sessions(node, addresses):
    for address in addresses:
        if session_state(node, address) != "established":
            raise ObservationError("required session is not Established: " + address)


def import_rule(after, constraints, dut, speaker, probe):
    name = "R1:IMPORT_ROUTE_SET"
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        if session_state(node, speaker) != "established":
            raise ObservationError("injection session is not Established")
        received_table = view(node, "adj_in", speaker, node.get("adj_in_semantics"))
        received = unique_path(paths(received_table, probe["prefix"]),
                               "received path association")
        checked_candidate(received, "received import candidate")
        configured = constraints["nodes"][dut]["peers"][speaker]
        decision = evaluate_assignment(configured["import"], received)
        rib = paths(view(node, "rib"), probe["prefix"])
        accepted = [path for path in rib if path.get("peer") == speaker]
        if accepted:
            actual = checked_candidate(pre_export_source(accepted), "accepted import candidate")
        else:
            actual = None
        expected = {"accepted": decision["allowed"], "policy": decision["policy"],
                    "statement": decision["statement"]}
        evidence = ["adj_in", "rib"]
        witness = "import.permit" if decision["allowed"] else "import.deny"
        actual_record = {"accepted": actual is not None, "accepted_path": actual,
                         "received_path": received}
        if decision["allowed"] and actual is None:
            return result(name, "CONSTRAINT_VIOLATION", expected, actual_record,
                          evidence, witness), issue(
                              name, "IMPORT_ROUTE_PERMIT_MISSING",
                              "permitted path is absent from accepted/Loc-RIB")
        if not decision["allowed"] and actual is not None:
            return result(name, "CONSTRAINT_VIOLATION", expected, actual_record,
                          evidence, witness), issue(
                              name, "IMPORT_ROUTE_DENIED_PRESENT",
                              "denied path is present in accepted/Loc-RIB")
        return result(name, "SATISFIED", expected, actual_record,
                      evidence, witness), None
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return result(name, "INCOMPLETE"), issue(name, "OBSERVATION_OR_POLICY_INCOMPLETE", str(error))


def export_rule(after, constraints, materialized, dut, speaker, peer, probe):
    name = "R2:EXPORT_ROUTE_SET:" + peer
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker, peer))
        rib = paths(view(node, "rib"), probe["prefix"])
        candidates = [path for path in rib if path.get("peer") == speaker]
        outbound = paths(view(node, "adj_out", peer), probe["prefix"])
        if not candidates:
            if outbound:
                raise ObservationError("Adj-Out contains a path without an attributable Loc-RIB source")
            return result(name, "NOT_APPLICABLE", {"candidate": False}, {"advertised": False}), None
        source = checked_candidate(pre_export_source(candidates), "export candidate", require_best=True)
        configured = constraints["nodes"][dut]["peers"][peer]
        decision = evaluate_assignment(configured["export"], source)
        advertised = unique_path(outbound, "advertised path association") if outbound else None
        expected = {"advertised": decision["allowed"], "policy": decision["policy"],
                    "statement": decision["statement"]}
        evidence = ["rib", "adj_out"]
        witness = "export.permit" if decision["allowed"] else "export.deny"
        actual_record = {"advertised": advertised is not None, "advertised_path": advertised,
                         "source_path": source}
        if decision["allowed"] and advertised is None:
            return result(name, "CONSTRAINT_VIOLATION", expected, actual_record,
                          evidence, witness), issue(
                              name, "EXPORT_ROUTE_PERMIT_MISSING",
                              "permitted source path is absent from post-policy Adj-Out")
        if not decision["allowed"] and advertised is not None:
            return result(name, "CONSTRAINT_VIOLATION", expected, actual_record,
                          evidence, witness), issue(
                              name, "EXPORT_ROUTE_DENIED_PRESENT",
                              "denied source path is present in post-policy Adj-Out")
        return result(name, "SATISFIED", expected, actual_record,
                      evidence, witness), None
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return result(name, "INCOMPLETE"), issue(name, "OBSERVATION_OR_POLICY_INCOMPLETE", str(error))


def med_result(name, expected_med, actual_path, evidence):
    if actual_path is None:
        return result(name, "NOT_APPLICABLE"), None
    actual_med = actual_path.get("med")
    if actual_med == expected_med:
        return result(name, "SATISFIED", {"med": expected_med},
                      {"med": actual_med, "path": actual_path}, evidence), None
    code = "ATTRIBUTE_UNEXPECTED_ABSENT" if actual_med is None else "ATTRIBUTE_VALUE_MISMATCH"
    return result(name, "CONSTRAINT_VIOLATION", {"med": expected_med},
                  {"med": actual_med, "path": actual_path}, evidence), issue(
                      name, code, "MED differs from the independently derived value")


def downstream_evidence(after, constraints, dut, peer, probe):
    downstream_name = constraints.get("address_nodes", {}).get(peer)
    if downstream_name is None:
        return None
    local_address = constraints["nodes"][dut]["peers"][peer]["local_address"]
    import_result, import_error = import_rule(after, constraints, downstream_name, local_address, probe)
    rule_name = "R5:DOWNSTREAM_IMPORT_ROUTE_SET:" + peer
    import_result["rule"] = rule_name
    if import_error is not None:
        import_error["rule"] = rule_name
    evidence = {
        "import": (import_result, import_error),
        "received_path": None,
        "installed_path": None,
        "expected_path": None,
        "import_allowed": None,
        "error": None,
    }
    try:
        downstream = after["nodes"][downstream_name]
        downstream["name"] = downstream_name
        checked_sessions(downstream, (local_address,))
        received = unique_path(paths(view(
            downstream, "adj_in", local_address, downstream.get("adj_in_semantics")),
            probe["prefix"]), "downstream received path association")
        evidence["received_path"] = checked_candidate(received, "downstream received candidate")
        decision = evaluate_assignment(
            constraints["nodes"][downstream_name]["peers"][local_address]["import"], received)
        evidence["expected_path"] = transformed_route(received, decision) \
            if decision["allowed"] else None
        evidence["import_allowed"] = decision["allowed"]
        downstream_paths = [path for path in paths(view(downstream, "rib"), probe["prefix"])
                            if path.get("peer") == local_address]
        if downstream_paths:
            evidence["installed_path"] = checked_candidate(
                pre_export_source(downstream_paths), "downstream accepted candidate")
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        evidence["error"] = str(error)
    return evidence


def downstream_attribute_results(after, constraints, dut, peer, probe, kind, expected_metric):
    downstream = downstream_evidence(after, constraints, dut, peer, probe)
    if downstream is None:
        return []
    result_function = med_result if kind == "MED" else aigp_result
    results = [downstream["import"]]
    received_name = "R5:RECEIVE_%s:%s" % (kind, peer)
    if downstream["received_path"] is None:
        results.append((result(received_name, "INCOMPLETE"),
                        issue(received_name, "OBSERVATION_OR_POLICY_INCOMPLETE",
                              downstream["error"] or "downstream pre-policy path is unavailable")))
    else:
        results.append(result_function(received_name, expected_metric, downstream["received_path"],
                                       ["adj_out", "downstream_adj_in"]))
    installed_name = "R5:DOWNSTREAM_%s:%s" % (kind, peer)
    if downstream["import_allowed"] is True and downstream["installed_path"] is not None:
        expected_path = downstream["expected_path"]
        expected_installed = expected_path.get("med") if kind == "MED" else aigp_metric(
            expected_path, expected_metric)
        results.append(result_function(installed_name, expected_installed, downstream["installed_path"],
                                       ["adj_out", "downstream_adj_in", "downstream_rib"]))
    elif downstream["import_allowed"] is None:
        results.append((result(installed_name, "INCOMPLETE"),
                        issue(installed_name, "OBSERVATION_OR_POLICY_INCOMPLETE",
                              downstream["error"] or "downstream import decision is unavailable")))
    else:
        results.append((result(installed_name, "NOT_APPLICABLE",
                               {"accepted": False, "import_decision_covered": True}), None))
    return results


def import_med_rules(after, constraints, dut, speaker, probe):
    if "med" not in probe:
        return []
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker,))
        received = unique_path(paths(view(node, "adj_in", speaker, node.get("adj_in_semantics")),
                               probe["prefix"]), "MED received path association")
        checked_candidate(received, "MED received candidate")
        parse_result = med_result("R4:PARSE_MED", probe["med"], received, ["adj_in"])
        configured = constraints["nodes"][dut]["peers"][speaker]
        decision = evaluate_assignment(configured["import"], received)
        if not decision["allowed"]:
            return [parse_result]
        expected_path = transformed_route(received, decision)
        rib = paths(view(node, "rib"), probe["prefix"])
        accepted = [path for path in rib if path.get("peer") == speaker]
        actual = checked_candidate(pre_export_source(accepted), "accepted attribute candidate") \
            if accepted else None
        transform_result = med_result("R3:IMPORT_MED", expected_path.get("med"), actual,
                                      ["adj_in", "rib"])
        return [parse_result, transform_result]
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return [(result("R3:R4:MED", "INCOMPLETE"), issue(
            "R3:R4:MED", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))]


def export_med_rules(after, constraints, materialized, dut, speaker, peer, probe):
    if "med" not in probe:
        return []
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker, peer))
        rib = paths(view(node, "rib"), probe["prefix"])
        candidates = [path for path in rib if path.get("peer") == speaker]
        if not candidates:
            return []
        source = checked_candidate(pre_export_source(candidates), "MED export candidate",
                                   require_best=True)
        configured = constraints["nodes"][dut]["peers"][peer]
        decision = evaluate_assignment(configured["export"], source)
        if not decision["allowed"]:
            return []
        expected_path = expected_export_route(materialized, constraints, dut, peer, source, decision)
        outbound = paths(view(node, "adj_out", peer), probe["prefix"])
        advertised = unique_path(outbound, "MED advertised path association") if outbound else None
        results = [med_result("R3:EXPORT_MED:" + peer, expected_path.get("med"), advertised,
                              ["rib", "adj_out"])]
        if advertised is not None:
            results.extend(downstream_attribute_results(
                after, constraints, dut, peer, probe, "MED", expected_path.get("med")))
        return results
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return [(result("R3:R5:MED", "INCOMPLETE"), issue(
            "R3:R5:MED", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))]


def aigp_metric(path, fallback):
    value = path.get("aigp", fallback)
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return value[0].get("metric")
    return value


def aigp_result(name, expected_metric, actual_path, evidence):
    if actual_path is None:
        return result(name, "NOT_APPLICABLE"), None
    actual = actual_path.get("aigp")
    actual_metric = actual[0].get("metric") if isinstance(actual, list) and len(actual) == 1 \
        and isinstance(actual[0], dict) else None
    if actual_metric == expected_metric:
        return result(name, "SATISFIED", {"aigp": expected_metric},
                      {"aigp": actual, "path": actual_path}, evidence), None
    code = "ATTRIBUTE_UNEXPECTED_ABSENT" if actual is None else "ATTRIBUTE_VALUE_MISMATCH"
    return result(name, "CONSTRAINT_VIOLATION", {"aigp": expected_metric},
                  {"aigp": actual, "path": actual_path}, evidence), issue(
                      name, code, "AIGP metric differs from the independently derived value")


def import_aigp_rules(after, constraints, dut, speaker, probe):
    if "aigp" not in probe:
        return []
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker,))
        received = unique_path(paths(view(node, "adj_in", speaker, node.get("adj_in_semantics")),
                               probe["prefix"]), "AIGP received path association")
        checked_candidate(received, "AIGP received candidate")
        parse_result = aigp_result("R4:PARSE_AIGP", probe["aigp"], received, ["adj_in"])
        configured = constraints["nodes"][dut]["peers"][speaker]
        decision = evaluate_assignment(configured["import"], received)
        if not decision["allowed"]:
            return [parse_result]
        expected_path = transformed_route(received, decision)
        rib = paths(view(node, "rib"), probe["prefix"])
        accepted = [path for path in rib if path.get("peer") == speaker]
        actual = checked_candidate(pre_export_source(accepted), "accepted attribute candidate") \
            if accepted else None
        transform_result = aigp_result("R3:IMPORT_AIGP", aigp_metric(expected_path, probe["aigp"]),
                                       actual, ["adj_in", "rib"])
        return [parse_result, transform_result]
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return [(result("R3:R4:AIGP", "INCOMPLETE"), issue(
            "R3:R4:AIGP", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))]


def export_aigp_rules(after, constraints, materialized, dut, speaker, peer, probe):
    if "aigp" not in probe:
        return []
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker, peer))
        rib = paths(view(node, "rib"), probe["prefix"])
        candidates = [path for path in rib if path.get("peer") == speaker]
        if not candidates:
            return []
        source = checked_candidate(pre_export_source(candidates), "AIGP export candidate",
                                   require_best=True)
        configured = constraints["nodes"][dut]["peers"][peer]
        decision = evaluate_assignment(configured["export"], source)
        if not decision["allowed"]:
            return []
        expected_path = transformed_route(source, decision)
        outbound = paths(view(node, "adj_out", peer), probe["prefix"])
        advertised = unique_path(outbound, "AIGP advertised path association") if outbound else None
        results = [aigp_result("R3:EXPORT_AIGP:" + peer,
                               aigp_metric(expected_path, probe["aigp"]), advertised,
                               ["rib", "adj_out"])]
        if advertised is not None:
            results.extend(downstream_attribute_results(
                after, constraints, dut, peer, probe, "AIGP",
                aigp_metric(expected_path, probe["aigp"])))
        return results
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return [(result("R3:R5:AIGP", "INCOMPLETE"), issue(
            "R3:R5:AIGP", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))]


def selection_rule(after, materialized, dut, probe):
    name = "R6:BEST_PATH"
    try:
        selection = probe["selection"]
        if selection["algorithm"] != "lowest_med":
            raise PolicyError("unsupported selection algorithm")
        topology_nodes = {item["id"]: item for item in materialized["topology"]["nodes"]}
        if len({topology_nodes[node_id]["as"] for node_id in selection["candidates"]}) != 1:
            raise PolicyError("lowest MED comparison requires the same neighboring AS")
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, [configured["next_hop"]
                                for configured in selection["candidates"].values()])
        default_local_pref = node.get("rib_default_local_pref")
        if type(default_local_pref) is not int:
            raise ObservationError("selection has no observed default LOCAL_PREF")
        rib = paths(view(node, "rib"), probe["prefix"])
        candidates = {}
        local_prefs = {}
        path_lengths = {}
        for candidate_id, configured in selection["candidates"].items():
            peer = configured["next_hop"]
            matched = [path for path in rib if path.get("peer") == peer]
            path = copy.deepcopy(unique_path(matched, "selection candidate " + candidate_id))
            if path.get("best") is None:
                path["best"] = False
            if path.get("valid") is not True or not path.get("next_hops") \
                    or type(path.get("best")) is not bool or type(path.get("med")) is not int:
                raise ObservationError("selection candidate is not valid and fully observed: " + candidate_id)
            local_pref = path.get("local_pref")
            if local_pref is None:
                local_pref = default_local_pref
            if type(local_pref) is not int:
                raise ObservationError("selection LOCAL_PREF is not an integer: " + candidate_id)
            as_path = path.get("as_path")
            if not isinstance(as_path, list) or not as_path or any(
                    not isinstance(segment, dict) or segment.get("type") != 2
                    or not isinstance(segment.get("asns"), list) or not segment["asns"]
                    for segment in as_path):
                raise ObservationError("selection requires non-empty AS_SEQUENCE paths: " + candidate_id)
            if path.get("aigp") not in (None, []):
                raise ObservationError("lowest MED selection does not model AIGP")
            candidates[candidate_id] = path
            local_prefs[candidate_id] = local_pref
            path_lengths[candidate_id] = sum(len(segment["asns"]) for segment in as_path)
        if len(set(local_prefs.values())) != 1 or len(set(path_lengths.values())) != 1:
            raise ObservationError("lowest MED requires equal LOCAL_PREF and AS_PATH lengths")
        metrics = {candidate_id: path["med"] for candidate_id, path in candidates.items()}
        best_metric = min(metrics.values())
        expected = sorted(candidate_id for candidate_id, metric in metrics.items() if metric == best_metric)
        if len(expected) != 1:
            raise ObservationError("selection metric tie requires an explicit tie-break model")
        declared = selection["expected_best"]
        if declared != expected[0]:
            raise PolicyError("declared expected_best differs from candidate metrics: %s vs %s" % (
                declared, expected[0]))
        actual = sorted(candidate_id for candidate_id, path in candidates.items() if path["best"] is True)
        if len(actual) != 1:
            raise ObservationError("selection requires exactly one best path, got %s" % actual)
        premises = {"local_prefs": local_prefs, "as_path_lengths": path_lengths,
                    "neighbor_as": topology_nodes[next(iter(candidates))]["as"], "aigp": "absent"}
        expected_result = {"best": expected, "metrics": metrics, "premises": premises}
        actual_result = {"best": actual, "paths": candidates}
        if actual != expected:
            return result(name, "CONSTRAINT_VIOLATION", expected_result, actual_result,
                          ["rib"]), issue(name, "BEST_PATH_CONSTRAINT",
                                          "actual best path differs from independently computed lowest MED")
        return result(name, "SATISFIED", expected_result, actual_result,
                      ["rib"], "import.permit"), None
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return result(name, "INCOMPLETE"), issue(name, "OBSERVATION_OR_POLICY_INCOMPLETE", str(error))


def selection_export_rule(after, constraints, materialized, dut, peer, probe, best_result):
    name = "R6:EXPORT_BEST_PATH:" + peer
    if best_result["status"] != "SATISFIED":
        return result(name, "NOT_APPLICABLE",
                      {"best_path_rule": best_result["status"]},
                      {"evaluated": False}, ["rib"]), None
    try:
        selection = probe["selection"]
        selected = selection["expected_best"]
        selected_peer = selection["candidates"][selected]["next_hop"]
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (peer,))
        rib = paths(view(node, "rib"), probe["prefix"])
        source = checked_candidate(unique_path([path for path in rib if path.get("best") is True],
                                               "actual best source path"),
                                   "selected best source", require_best=True)
        if source.get("peer") != selected_peer:
            raise ObservationError("selected best source differs from the R6 result")
        configured = constraints["nodes"][dut]["peers"][peer]
        decision = evaluate_assignment(configured["export"], source)
        expected_path = expected_export_route(materialized, constraints, dut, peer, source, decision)
        outbound = paths(view(node, "adj_out", peer), probe["prefix"])
        advertised = unique_path(outbound, "selected advertised path") if outbound else None
        if not decision["allowed"] and advertised is not None:
            return result(name, "CONSTRAINT_VIOLATION", {"advertised": False},
                          {"advertised": True, "path": advertised}, ["rib", "adj_out"]), issue(
                              name, "EXPORT_ROUTE_DENIED_PRESENT", "selected path is denied but advertised")
        if decision["allowed"] and advertised is None:
            return result(name, "CONSTRAINT_VIOLATION", {"advertised": True},
                          {"advertised": False}, ["rib", "adj_out"]), issue(
                              name, "EXPORT_ROUTE_PERMIT_MISSING", "selected path is permitted but not advertised")
        if not decision["allowed"]:
            return result(name, "SATISFIED", {"advertised": False},
                          {"advertised": False}, ["rib", "adj_out"], "export.deny"), None
        med_check = med_result(name, expected_path.get("med"), advertised, ["rib", "adj_out"])
        if med_check[0]["status"] == "SATISFIED":
            med_check[0]["witness"] = "export.permit"
        return med_check
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        return result(name, "INCOMPLETE"), issue(name, "OBSERVATION_OR_POLICY_INCOMPLETE", str(error))


def baseline_issues(before, materialized, probe):
    problems = []
    selection_speaker = None
    if "selection" in probe:
        selection_speaker = materialized["injection"]["speaker"]
        speaker_ip = probe["selection"]["candidates"][selection_speaker]["next_hop"]
    for node_name, node in before.get("nodes", {}).items():
        node["name"] = node_name
        for table_name in ("rib", "adj_in", "adj_out"):
            try:
                table = view(node, table_name, semantics=node.get("adj_in_semantics"))
                if table_name == "rib":
                    found = bool(paths(table, probe["prefix"]))
                else:
                    found = any(paths(peer_table, probe["prefix"])
                                for peer_table in table.values())
                if found and selection_speaker is not None:
                    if table_name == "rib":
                        found = any(path.get("peer") == speaker_ip
                                    for path in paths(table, probe["prefix"]))
                    else:
                        found = any(path.get("peer") == speaker_ip
                                    for peer_table in table.values()
                                    for path in paths(peer_table, probe["prefix"]))
                if found:
                    problems.append(issue("R0:BASELINE", "INVALID_BASELINE",
                                          "%s already contains %s in %s" % (
                                              node_name, probe["prefix"], table_name)))
            except (ObservationError, ValueError) as error:
                problems.append(issue("R0:BASELINE", "BASELINE_VIEW_INCOMPLETE", str(error)))
    return problems


def malformed_disposition(before, after, constraints, materialized, probe, case):
    problems = check_common(before, materialized, probe, False)
    problems += check_common(after, materialized, probe, True)
    problems += baseline_issues(before, materialized, probe)
    injection = materialized["injection"]
    dut = injection["dut"]
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    speaker_side = "left" if session["left"] == injection["speaker"] else "right"
    speaker = session[speaker_side + "_endpoint"]["ip"]
    expected = {"route": "accepted", "attribute": "attribute-discard"}
    actual = {"stages": []}
    events = []
    if case["disposition"] != "attribute-discard" or "aigp" not in probe:
        problems.append(issue("R4:MALFORMED_DISPOSITION", "UNSUPPORTED_DISPOSITION",
                              "only AIGP attribute-discard is supported"))
        return {"schema_version": "bgptopofuzz.route-set-verdict/v1", "probe": probe["id"],
                "verdict": "INCOMPLETE", "rules": [], "issues": problems,
                "witnesses": [], "finding": None}
    try:
        node = after["nodes"][dut]
        node["name"] = dut
        checked_sessions(node, (speaker,))
        for stage in ("adj_in", "rib"):
            table = view(node, stage, speaker if stage == "adj_in" else None,
                         node.get("adj_in_semantics") if stage == "adj_in" else None)
            candidates = paths(table, probe["prefix"])
            actual["stages"].append({"stage": stage, "paths": candidates})
            if not candidates:
                events.append(issue("R4:MALFORMED_DISPOSITION", "MALFORMED_ROUTE_WITHDRAWN",
                                    "malformed AIGP caused route withdrawal in " + stage))
            for path in candidates:
                if path.get("aigp") is not None:
                    events.append(issue("R4:MALFORMED_DISPOSITION", "MALFORMED_ATTRIBUTE_NOT_DISCARDED",
                                        "AIGP remains present in " + stage))
        for candidate_session in materialized["topology"]["sessions"]:
            if candidate_session["id"] == injection["session"] or dut not in (
                    candidate_session["left"], candidate_session["right"]):
                continue
            peer_node = candidate_session["right"] if candidate_session["left"] == dut \
                else candidate_session["left"]
            nodes = {item["id"]: item for item in materialized["topology"]["nodes"]}
            if nodes[peer_node]["kind"] != "router":
                continue
            peer_side = "right" if candidate_session["left"] == dut else "left"
            peer = candidate_session[peer_side + "_endpoint"]["ip"]
            checked_sessions(node, (peer,))
            downstream_name = constraints["address_nodes"][peer]
            downstream = after["nodes"][downstream_name]
            downstream["name"] = downstream_name
            local_address = constraints["nodes"][dut]["peers"][peer]["local_address"]
            checked_sessions(downstream, (local_address,))
            received = paths(view(downstream, "adj_in", local_address,
                                  downstream.get("adj_in_semantics")), probe["prefix"])
            actual["stages"].append({"stage": "downstream_adj_in", "paths": received})
            if not received:
                events.append(issue("R5:MALFORMED_DISPOSITION", "MALFORMED_ROUTE_WITHDRAWN",
                                    "malformed AIGP route is absent downstream"))
            for path in received:
                if path.get("aigp") is not None:
                    events.append(issue("R5:MALFORMED_DISPOSITION", "MALFORMED_ATTRIBUTE_NOT_DISCARDED",
                                        "AIGP remains present downstream"))
    except (KeyError, ObservationError, PolicyError, ValueError) as error:
        problems.append(issue("R4:MALFORMED_DISPOSITION", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))
    fatal_prerequisites = {
        "OBSERVATION_SCHEMA", "OBSERVATION_INCOMPLETE", "EXPERIMENT_MISMATCH",
        "RAW_EVIDENCE_MISSING", "WIRE_INPUT_MISSING", "WIRE_PROBE_MISMATCH",
        "WIRE_HASH_MISSING", "UNSUPPORTED_OPERATION", "INVALID_BASELINE",
    }
    if any(problem["code"] in fatal_prerequisites for problem in problems):
        verdict = "INCOMPLETE"
    elif events:
        verdict = "CONSTRAINT_VIOLATION"
    elif problems:
        verdict = "INCOMPLETE"
    else:
        verdict = "NO_VIOLATION"
    status = "CONSTRAINT_VIOLATION" if events else "SATISFIED"
    rule_result = result("R4:R5:MALFORMED_DISPOSITION", status, expected, actual,
                         ["adj_in", "rib", "downstream_adj_in"],
                         "import.permit" if not events else None)
    witnesses = ["import.permit"] if not events else []
    export_witness = False
    if not events:
        try:
            source = unique_path(paths(view(node, "rib"), probe["prefix"]),
                                 "malformed accepted source")
            configured = constraints["nodes"][dut]["peers"][speaker]
            if evaluate_assignment(configured["import"], source)["allowed"]:
                export_witness = True
        except (KeyError, ObservationError, PolicyError, ValueError) as error:
            problems.append(issue("R1:IMPORT_ROUTE_SET", "OBSERVATION_OR_POLICY_INCOMPLETE", str(error)))
            verdict = "INCOMPLETE"
    if export_witness:
        witnesses.append("export.permit")
    finding = None
    if verdict == "CONSTRAINT_VIOLATION":
        finding = {"probe": probe["id"], "events": events,
                   "reason": "Malformed AIGP was not processed as attribute-discard."}
    return {
        "schema_version": "bgptopofuzz.route-set-verdict/v1",
        "probe": probe["id"],
        "verdict": verdict,
        "rules": [rule_result],
        "issues": problems + events,
        "witnesses": sorted(witnesses),
        "finding": finding,
    }


def evaluate_seed(before, after, constraints, materialized, probe_id, malformed_case=None):
    injection = materialized["injection"]
    dut = injection["dut"]
    probe = next((item for item in injection["probes"] if item["id"] == probe_id), None)
    if probe is None:
        raise ValueError("unknown probe " + probe_id)
    if malformed_case is not None:
        return malformed_disposition(before, after, constraints, materialized, probe, malformed_case)
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    speaker_side = "left" if session["left"] == injection["speaker"] else "right"
    speaker = session[speaker_side + "_endpoint"]["ip"]
    problems = check_common(before, materialized, probe, False)
    problems += check_common(after, materialized, probe, True)
    problems += baseline_issues(before, materialized, probe)
    best_evaluation = None
    if "selection" in probe:
        best_evaluation = selection_rule(after, materialized, dut, probe)
        evaluated = [best_evaluation]
    else:
        evaluated = [import_rule(after, constraints, dut, speaker, probe)]
        evaluated.extend(import_med_rules(after, constraints, dut, speaker, probe))
        evaluated.extend(import_aigp_rules(after, constraints, dut, speaker, probe))
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    for candidate in materialized["topology"]["sessions"]:
        if candidate["id"] == injection["session"] or dut not in (candidate["left"], candidate["right"]):
            continue
        peer_node = candidate["right"] if candidate["left"] == dut else candidate["left"]
        if nodes[peer_node]["kind"] != "router":
            continue
        if "selection" in probe and peer_node in probe["selection"]["candidates"]:
            continue
        side = "right" if candidate["left"] == dut else "left"
        peer_ip = candidate[side + "_endpoint"]["ip"]
        if "selection" in probe:
            evaluated.append(selection_export_rule(
                after, constraints, materialized, dut, peer_ip, probe, best_evaluation[0]))
        else:
            evaluated.append(export_rule(after, constraints, materialized, dut, speaker, peer_ip, probe))
            evaluated.extend(export_med_rules(after, constraints, materialized, dut, speaker, peer_ip, probe))
            evaluated.extend(export_aigp_rules(after, constraints, materialized, dut, speaker, peer_ip, probe))
    results = []
    for rule_result, error in evaluated:
        results.append(rule_result)
        if error is not None:
            problems.append(error)
    violations = []
    for rule_result in results:
        if rule_result["status"] == "CONSTRAINT_VIOLATION":
            violations.append(rule_result)
    incomplete = [rule_result for rule_result in results if rule_result["status"] == "INCOMPLETE"]
    fatal_prerequisites = {
        "OBSERVATION_SCHEMA", "OBSERVATION_INCOMPLETE", "EXPERIMENT_MISMATCH",
        "RAW_EVIDENCE_MISSING", "WIRE_INPUT_MISSING", "WIRE_PROBE_MISMATCH",
        "WIRE_HASH_MISSING", "UNSUPPORTED_OPERATION", "INVALID_BASELINE",
    }
    if any(problem["code"] in fatal_prerequisites for problem in problems):
        verdict = "INCOMPLETE"
    elif violations:
        verdict = "CONSTRAINT_VIOLATION"
    elif problems or incomplete:
        verdict = "INCOMPLETE"
    else:
        verdict = "NO_VIOLATION"
    witnesses = sorted({rule_result["witness"] for rule_result in results
                        if rule_result["status"] == "SATISFIED" and rule_result.get("witness")})
    finding = None
    if verdict == "CONSTRAINT_VIOLATION":
        finding = {"probe": probe_id, "events": copy.deepcopy(violations),
                   "reason": "At least one fully observed configured route constraint was bypassed."}
    return {
        "schema_version": "bgptopofuzz.route-set-verdict/v1",
        "probe": probe_id,
        "verdict": verdict,
        "rules": results,
        "issues": problems,
        "witnesses": witnesses,
        "finding": finding,
    }
