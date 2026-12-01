import copy
import ipaddress
import re

from .as_path import normalize_declared_segments, policy_text, seed_segments
from .errors import ExperimentError, UnsupportedExperiment
from .jsonutil import semantic_sha256

EXPERIMENT_SCHEMA = "bgptopofuzz.experiment/v1"
MATERIALIZED_SCHEMA = "bgptopofuzz.materialized/v1"
BINDING_SCHEMA = "bgptopofuzz.fuzzer-binding/v1"
CONSTRAINTS_SCHEMA = "bgptopofuzz.constraints/v1"
AS_TRANS = 23456

_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")


def require(condition, message):
    if not condition:
        raise ExperimentError(message)


def object_fields(value, allowed, context, required=()):
    require(isinstance(value, dict), context + " must be an object")
    unknown = set(value) - set(allowed)
    require(not unknown, context + " has unknown fields: " + ", ".join(sorted(unknown)))
    missing = set(required) - set(value)
    require(not missing, context + " is missing fields: " + ", ".join(sorted(missing)))


def identifier(value, context):
    require(isinstance(value, str) and _ID.fullmatch(value) is not None,
            context + " must be a stable identifier matching " + _ID.pattern)
    return value


def integer(value, context, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum,
            "%s must be an integer in %d..%d" % (context, minimum, maximum))
    return value


def ipv4(value, context):
    require(isinstance(value, str), context + " must be an IPv4 address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ExperimentError(context + " has an invalid IPv4 address: " + str(error)) from error
    require(address.version == 4, context + " must be IPv4")
    return str(address)


def ipv4_interface(value, context):
    require(isinstance(value, str), context + " must be an IPv4 interface")
    try:
        interface = ipaddress.ip_interface(value)
    except ValueError as error:
        raise ExperimentError(context + " has an invalid IPv4 interface: " + str(error)) from error
    require(interface.version == 4, context + " must be IPv4")
    return interface


def ipv4_network(value, context):
    require(isinstance(value, str), context + " must be an IPv4 prefix")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise ExperimentError(context + " has an invalid IPv4 prefix: " + str(error)) from error
    require(network.version == 4, context + " must be IPv4")
    return network


def string_list(value, context):
    require(isinstance(value, list) and all(isinstance(item, str) for item in value),
            context + " must be a list of strings")
    return list(value)


def unique_ids(items, context):
    ids = [item["id"] for item in items]
    require(len(ids) == len(set(ids)), context + " contains duplicate identifiers")


def normalize_nodes(raw):
    require(isinstance(raw, list) and len(raw) >= 2, "topology.nodes must contain at least two nodes")
    nodes = []
    for index, value in enumerate(raw):
        context = "topology.nodes[%d]" % index
        object_fields(value, {"id", "kind", "as", "router_id"}, context,
                      {"id", "kind", "as", "router_id"})
        node_id = identifier(value["id"], context + ".id")
        require(value["kind"] in ("router", "external_speaker"),
                context + ".kind must be router or external_speaker")
        nodes.append({
            "id": node_id,
            "kind": value["kind"],
            "as": integer(value["as"], context + ".as", 1, 4294967295),
            "router_id": ipv4(value["router_id"], context + ".router_id"),
        })
    unique_ids(nodes, "topology.nodes")
    return sorted(nodes, key=lambda item: item["id"])


def normalize_links(raw, nodes):
    require(isinstance(raw, list) and raw, "topology.links must be a non-empty list")
    links = []
    used_addresses = {}
    undirected_pairs = set()
    for index, value in enumerate(raw):
        context = "topology.links[%d]" % index
        object_fields(value, {"id", "endpoints"}, context, {"id", "endpoints"})
        endpoints = value["endpoints"]
        require(isinstance(endpoints, list) and len(endpoints) == 2,
                context + ".endpoints must contain exactly two endpoints")
        normalized = []
        for endpoint_index, endpoint in enumerate(endpoints):
            endpoint_context = context + ".endpoints[%d]" % endpoint_index
            object_fields(endpoint, {"node", "address"}, endpoint_context, {"node", "address"})
            node = endpoint["node"]
            require(node in nodes, endpoint_context + ".node references an unknown node")
            interface = ipv4_interface(endpoint["address"], endpoint_context + ".address")
            address = str(interface.ip)
            require(address not in used_addresses,
                    endpoint_context + ".address reuses IPv4 address " + address)
            used_addresses[address] = context
            normalized.append({"node": node, "address": str(interface)})
        require(normalized[0]["node"] != normalized[1]["node"], context + " is a self-link")
        normalized.sort(key=lambda item: item["node"])
        first = ipv4_interface(normalized[0]["address"], context)
        second = ipv4_interface(normalized[1]["address"], context)
        require(first.ip != second.ip and first.network == second.network,
                context + " endpoints must have distinct addresses in one subnet")
        pair = tuple(endpoint["node"] for endpoint in normalized)
        require(pair not in undirected_pairs, context + " duplicates an existing node pair")
        undirected_pairs.add(pair)
        links.append({"id": identifier(value["id"], context + ".id"), "endpoints": normalized})
    unique_ids(links, "topology.links")
    return sorted(links, key=lambda item: item["id"])


def normalize_sessions(raw, links, nodes):
    require(isinstance(raw, list), "topology.sessions must be a list")
    sessions = []
    links_by_id = {link["id"]: link for link in links}
    session_links = set()
    for index, value in enumerate(raw):
        context = "topology.sessions[%d]" % index
        object_fields(value, {"id", "link", "left", "right", "address_families"}, context,
                      {"id", "link", "left", "right", "address_families"})
        require(value["link"] in links_by_id, context + ".link references an unknown link")
        require(value["link"] not in session_links,
                context + ".link already has a BGP session; multiple sessions per link are unsupported")
        session_links.add(value["link"])
        link_nodes = {endpoint["node"] for endpoint in links_by_id[value["link"]]["endpoints"]}
        require(value["left"] != value["right"] and {value["left"], value["right"]} == link_nodes,
                context + " left/right must be the two endpoints of its link")
        families = string_list(value["address_families"], context + ".address_families")
        require(families == ["ipv4-unicast"],
                context + ".address_families currently supports exactly [ipv4-unicast]")
        sessions.append({
            "id": identifier(value["id"], context + ".id"),
            "link": value["link"],
            "left": value["left"],
            "right": value["right"],
            "address_families": families,
        })
    unique_ids(sessions, "topology.sessions")
    return sorted(sessions, key=lambda item: item["id"])


def normalize_policies(raw, sessions, nodes, community_lists=None):
    require(isinstance(raw, list), "topology.policies must be a list")
    sessions_by_id = {session["id"]: session for session in sessions}
    community_lists = community_lists or {}
    policies = []
    bindings = set()
    for index, value in enumerate(raw):
        context = "topology.policies[%d]" % index
        object_fields(value, {"id", "node", "session", "direction", "default", "statements"},
                      context, {"id", "node", "session", "direction", "default", "statements"})
        require(value["node"] in nodes, context + ".node references an unknown node")
        require(nodes[value["node"]]["kind"] == "router",
                context + ".node must be a router, not an external speaker")
        require(value["session"] in sessions_by_id, context + ".session references an unknown session")
        session = sessions_by_id[value["session"]]
        require(value["node"] in (session["left"], session["right"]),
                context + ".node must be an endpoint of its session")
        require(value["direction"] in ("import", "export"),
                context + ".direction must be import or export")
        require(value["default"] in ("accept", "reject"),
                context + ".default must be accept or reject")
        binding = (value["node"], value["session"], value["direction"])
        require(binding not in bindings, context + " duplicates a policy binding")
        bindings.add(binding)
        raw_statements = value["statements"]
        require(isinstance(raw_statements, list), context + ".statements must be a list")
        statements = []
        for statement_index, statement in enumerate(raw_statements):
            statement_context = context + ".statements[%d]" % statement_index
            object_fields(statement, {"id", "match", "action", "set"}, statement_context, {"id", "action"})
            require(statement["action"] in ("accept", "reject"),
                    statement_context + ".action must be accept or reject")
            match = statement.get("match", {})
            object_fields(match, {"prefix", "med", "as_path"}, statement_context + ".match")
            normalized_match = {}
            if "as_path" in match:
                require(isinstance(match["as_path"], str) and match["as_path"],
                        statement_context + ".match.as_path must be a nonempty regular expression")
                try:
                    re.compile(match["as_path"])
                except re.error as error:
                    raise ExperimentError(statement_context + ".match.as_path is invalid: " +
                                          str(error)) from error
                normalized_match["as_path"] = match["as_path"]
            if "prefix" in match:
                normalized_match["prefix"] = str(ipv4_network(
                    match["prefix"], statement_context + ".match.prefix"))
            if "med" in match:
                normalized_match["med"] = integer(match["med"], statement_context + ".match.med",
                                                  0, 4294967295)
            normalized_statement = {
                "id": identifier(statement["id"], statement_context + ".id"),
                "match": normalized_match,
                "action": statement["action"],
            }
            if "set" in statement:
                object_fields(statement["set"], {"med", "as_path_prepend", "community_list_replace",
                                               "extended_community_remove"},
                              statement_context + ".set")
                if not statement["set"]:
                    raise ExperimentError(statement_context + ".set must contain an action")
                if "med" in statement["set"]:
                    normalized_statement["set"] = {
                        "med": integer(statement["set"]["med"], statement_context + ".set.med",
                                       0, 4294967295)
                    }
                if "as_path_prepend" in statement["set"]:
                    prepend = statement["set"]["as_path_prepend"]
                    object_fields(prepend, {"asn", "repeat"}, statement_context + ".set.as_path_prepend")
                    normalized_statement.setdefault("set", {})["as_path_prepend"] = {
                        "asn": integer(prepend["asn"], statement_context + ".set.as_path_prepend.asn",
                                       0, 4294967295),
                        "repeat": integer(prepend["repeat"], statement_context + ".set.as_path_prepend.repeat",
                                          1, 255),
                    }
                if "community_list_replace" in statement["set"]:
                    replacement = statement["set"]["community_list_replace"]
                    object_fields(replacement, {"list"},
                                  statement_context + ".set.community_list_replace", {"list"})
                    list_id = identifier(replacement["list"],
                                         statement_context + ".set.community_list_replace.list")
                    require(list_id in community_lists,
                            statement_context + " references an unknown community list")
                    require(value["direction"] == "import",
                            statement_context + " community-list replacement currently supports import")
                    normalized_statement.setdefault("set", {})["community_list_replace"] = {
                        "list": list_id,
                    }
                if "extended_community_remove" in statement["set"]:
                    removal = statement["set"]["extended_community_remove"]
                    object_fields(removal, {"values"},
                                  statement_context + ".set.extended_community_remove", {"values"})
                    require(value["direction"] == "import",
                            statement_context + " EC removal currently supports import")
                    values = removal["values"]
                    require(type(values) is list and values,
                            statement_context + ".set.extended_community_remove.values must be non-empty")
                    normalized_values = []
                    for item in values:
                        require(type(item) is str,
                                statement_context + ".set.extended_community_remove values must be strings")
                        match = re.fullmatch(r"(?i)(rt|soo):([0-9]+):([0-9]+)", item)
                        require(match is not None and int(match[2]) <= 65535 and
                                int(match[3]) <= 4294967295,
                                statement_context + " supports two-octet RT/SoO literals")
                        normalized_values.append(match[1].lower() + ":" + str(int(match[2])) +
                                                 ":" + str(int(match[3])))
                    require(len(values) == len(set(normalized_values)),
                            statement_context + " EC removal values must be unique")
                    normalized_statement.setdefault("set", {})["extended_community_remove"] = {
                        "values": sorted(normalized_values),
                    }
            statements.append(normalized_statement)
        unique_ids(statements, context + ".statements")
        policies.append({
            "id": identifier(value["id"], context + ".id"),
            "node": value["node"],
            "session": value["session"],
            "direction": value["direction"],
            "default": value["default"],
            "statements": statements,
        })
    unique_ids(policies, "topology.policies")
    return sorted(policies, key=lambda item: (
        item["node"], item["session"], item["direction"], item["id"]))


def check_connected(nodes, links):
    adjacency = {node: set() for node in nodes}
    for link in links:
        left, right = (endpoint["node"] for endpoint in link["endpoints"])
        adjacency[left].add(right)
        adjacency[right].add(left)
    reached = set()
    pending = [next(iter(nodes))]
    while pending:
        node = pending.pop()
        if node in reached:
            continue
        reached.add(node)
        pending.extend(adjacency[node] - reached)
    require(reached == set(nodes), "topology must be connected")


def normalize_injection(raw, sessions, nodes):
    object_fields(raw, {"session", "speaker", "dut", "probes"}, "injection",
                  {"session", "speaker", "dut", "probes"})
    sessions_by_id = {session["id"]: session for session in sessions}
    require(raw["session"] in sessions_by_id, "injection.session references an unknown session")
    session = sessions_by_id[raw["session"]]
    require(raw["speaker"] in nodes and raw["dut"] in nodes,
            "injection speaker/dut reference an unknown node")
    require(raw["speaker"] != raw["dut"], "injection speaker and DUT must differ")
    require({raw["speaker"], raw["dut"]} == {session["left"], session["right"]},
            "injection speaker/dut must be the two endpoints of the injection session")
    require(nodes[raw["speaker"]]["kind"] == "external_speaker",
            "injection.speaker must be an external_speaker")
    require(nodes[raw["dut"]]["kind"] == "router", "injection.dut must be a router")
    require(isinstance(raw["probes"], list) and raw["probes"],
            "injection.probes must be a non-empty ordered list")
    probes = []
    prefixes = set()
    for index, probe in enumerate(raw["probes"]):
        context = "injection.probes[%d]" % index
        object_fields(probe, {"id", "prefix", "as_path", "as_path_segments", "next_hop",
                              "med", "aigp", "selection"}, context, {"id", "prefix"})
        prefix = str(ipv4_network(probe["prefix"], context + ".prefix"))
        require(prefix not in prefixes, context + ".prefix duplicates another probe")
        prefixes.add(prefix)
        normalized = {"id": identifier(probe["id"], context + ".id"), "prefix": prefix}
        require(not ("as_path" in probe and "as_path_segments" in probe),
                context + " as_path and as_path_segments are mutually exclusive")
        if "as_path_segments" in probe:
            normalized["as_path_segments"] = normalize_declared_segments(
                probe["as_path_segments"], context + ".as_path_segments")
        if "as_path" in probe:
            require(isinstance(probe["as_path"], list) and probe["as_path"],
                    context + ".as_path must be a non-empty list in a valid base seed")
            normalized["as_path"] = [integer(asn, context + ".as_path", 1, 4294967295)
                                     for asn in probe["as_path"]]
        if "next_hop" in probe:
            normalized["next_hop"] = ipv4(probe["next_hop"], context + ".next_hop")
        if "med" in probe:
            normalized["med"] = integer(probe["med"], context + ".med", 0, 4294967295)
        if "aigp" in probe:
            normalized["aigp"] = integer(probe["aigp"], context + ".aigp", 0, 18446744073709551615)
        if "selection" in probe:
            normalized["selection"] = normalize_selection(probe["selection"], nodes, context + ".selection")
        probes.append(normalized)
    unique_ids(probes, "injection.probes")
    return {"session": raw["session"], "speaker": raw["speaker"], "dut": raw["dut"],
            "probes": probes}


def community_values(raw, context):
    require(isinstance(raw, list), context + " must be a list")
    result = []
    for index, value in enumerate(raw):
        require(isinstance(value, str), context + " entries must be strings")
        match = re.fullmatch(r"(\d+):(\d+)", value)
        require(match is not None, context + " entry must be two decimal integers")
        first, second = (int(item) for item in match.groups())
        require(first <= 65535 and second <= 65535, context + " entry exceeds 16 bits")
        result.append("%d:%d" % (first, second))
    require(len(set(result)) == len(result), context + " entries must be unique")
    return sorted(result)


def normalize_community_lists(raw):
    require(isinstance(raw, list), "topology.community_lists must be a list")
    result = []
    for index, item in enumerate(raw):
        context = "topology.community_lists[%d]" % index
        object_fields(item, {"id", "entries"}, context, {"id", "entries"})
        entries = community_values(item["entries"], context + ".entries")
        require(entries, context + ".entries must not be empty")
        result.append({"id": identifier(item["id"], context + ".id"), "entries": entries})
    unique_ids(result, "topology.community_lists")
    return sorted(result, key=lambda item: item["id"])


def normalize_features(raw, policies, injection, community_lists=None):
    require(isinstance(raw, list), "features must be a list")
    features = []
    community_lists = community_lists or {}
    policy_map = {policy["id"]: policy for policy in policies}
    probe_ids = {probe["id"] for probe in injection["probes"]}
    for index, feature in enumerate(raw):
        context = "features[%d]" % index
        require(isinstance(feature, dict), context + " must be an object")
        if feature.get("type") not in ("med_filter", "aigp", "community_list_update",
                                       "path_attribute_withdraw"):
            raise UnsupportedExperiment("unsupported feature type: " + str(feature.get("type")))
        identifier(feature["id"], context + ".id")
        if feature["type"] == "med_filter":
            object_fields(feature, {"id", "type", "policy", "statements", "probes", "template_labels",
                                    "med_unchanged_session"},
                          context, {"id", "type", "policy", "statements", "probes", "template_labels",
                                    "med_unchanged_session"})
            require(feature["policy"] in policy_map, context + ".policy references an unknown policy")
            policy = policy_map[feature["policy"]]
            require(policy["direction"] == "import", "med_filter currently supports import policy only")
            require(isinstance(feature["statements"], list), context + ".statements must be a list")
            require(feature["statements"] or any("selection" in probe for probe in injection["probes"]),
                    "med_filter statements may be empty only with a selection experiment")
            require(feature["template_labels"] == ["attribute.med"],
                    "med_filter requires exactly [attribute.med] template labels")
            require(feature["med_unchanged_session"] != injection["session"],
                    "med_unchanged_session must be a downstream router-router session")
            require(any(candidate["session"] == feature["med_unchanged_session"]
                        and candidate["direction"] == "export" for candidate in policies),
                    "med_unchanged_session must have an explicit export policy")
        elif feature["type"] == "aigp":
            object_fields(feature, {"id", "type", "statements", "probes", "template_labels",
                                    "aigp_sessions"},
                          context, {"id", "type", "statements", "probes", "template_labels",
                                    "aigp_sessions"})
            require(isinstance(feature["statements"], list), context + ".statements must be a list")
            require(isinstance(feature["aigp_sessions"], list) and feature["aigp_sessions"],
                    context + ".aigp_sessions must be non-empty")
            require(feature["template_labels"] == ["attribute.aigp"],
                    "aigp requires exactly [attribute.aigp] template labels")
            known_sessions = {candidate["session"] for candidate in policies} | {injection["session"]}
            require(set(feature["aigp_sessions"]).issubset(known_sessions),
                    context + ".aigp_sessions references an unknown session")
            require(injection["session"] in feature["aigp_sessions"],
                    "aigp must be enabled on the injection session")
            require(any(session_id != injection["session"] for session_id in feature["aigp_sessions"]),
                    "aigp must also be enabled on a downstream session")
        if feature["type"] == "path_attribute_withdraw":
            object_fields(feature, {"id", "type", "session", "attributes", "probes"}, context,
                          {"id", "type", "session", "attributes", "probes"})
            require(feature["session"] == injection["session"],
                    context + ".session must be the injection session")
            attributes = feature["attributes"]
            require(type(attributes) is list and attributes,
                    context + ".attributes must be non-empty")
            feature["attributes"] = sorted(integer(attribute, context + ".attributes", 1, 255)
                                            for attribute in attributes)
            require(len(feature["attributes"]) == len(set(feature["attributes"])),
                    context + ".attributes must be unique")
        if feature["type"] == "community_list_update":
            object_fields(feature, {"id", "type", "list", "updated", "probes", "trigger_route_map"},
                          context, {"id", "type", "list", "updated", "probes"})
            feature["list"] = identifier(feature["list"], context + ".list")
            require(feature["list"] in community_lists,
                    context + ".list references an unknown community list")
            feature["updated"] = community_values(feature["updated"], context + ".updated")
            require(feature["updated"] != community_lists[feature["list"]]["entries"],
                    context + ".updated must change the list")
            require(set(community_lists[feature["list"]]["entries"]).issubset(feature["updated"]),
                    context + " currently supports additions to the existing list")
            require(type(feature.get("trigger_route_map", False)) is bool,
                    context + ".trigger_route_map must be boolean")
            require(any(policy["node"] == injection["dut"] and policy["direction"] == "import" and
                        any(statement.get("set", {}).get("community_list_replace", {}).get("list") ==
                            feature["list"] for statement in policy["statements"])
                        for policy in policies),
                    context + " must be referenced by a DUT import set action")
        require(isinstance(feature["probes"], list) and feature["probes"],
                context + ".probes must be non-empty")
        if feature["type"] == "med_filter":
            statement_ids = {statement["id"] for statement in policy["statements"]}
            for statement in feature["statements"]:
                require(statement["id"] in statement_ids,
                        context + " statement is not materialized in its policy: " + statement["id"])
        for probe in feature["probes"]:
            require(probe["id"] in probe_ids,
                    context + " probe is not materialized in injection probes: " + probe["id"])
        features.append(copy.deepcopy(feature))
    unique_ids(features, "features")
    return sorted(features, key=lambda item: item["id"])


def normalize_selection(raw, nodes, context):
    object_fields(raw, {"algorithm", "expected_best", "candidates"}, context,
                  {"algorithm", "expected_best", "candidates"})
    require(raw["algorithm"] == "lowest_med", context + ".algorithm currently supports only lowest_med")
    require(isinstance(raw["candidates"], dict) and len(raw["candidates"]) >= 2,
            context + ".candidates must contain at least two peers")
    candidates = {}
    for node_id, candidate in raw["candidates"].items():
        candidate_context = context + ".candidates." + node_id
        require(node_id in nodes, candidate_context + " references an unknown node")
        object_fields(candidate, {"med", "next_hop", "as_path", "originate"}, candidate_context,
                      {"med"})
        normalized = {"med": integer(candidate["med"], candidate_context + ".med", 0, 4294967295),
                      "originate": candidate.get("originate", False)}
        require(type(normalized["originate"]) is bool, candidate_context + ".originate must be boolean")
        if "next_hop" in candidate:
            normalized["next_hop"] = ipv4(candidate["next_hop"], candidate_context + ".next_hop")
        if "as_path" in candidate:
            require(isinstance(candidate["as_path"], list) and candidate["as_path"],
                    candidate_context + ".as_path must be non-empty")
            normalized["as_path"] = [integer(asn, candidate_context + ".as_path", 1, 4294967295)
                                     for asn in candidate["as_path"]]
        candidates[node_id] = normalized
    require(raw["expected_best"] in candidates, context + ".expected_best must name a candidate")
    return {"algorithm": raw["algorithm"], "expected_best": raw["expected_best"],
            "candidates": candidates}


def normalize_experiment(raw):
    object_fields(raw, {"schema_version", "name", "topology", "injection", "features"},
                  "experiment", {"schema_version", "name", "topology", "injection"})
    require(raw["schema_version"] == EXPERIMENT_SCHEMA,
            "experiment.schema_version must be " + EXPERIMENT_SCHEMA)
    name = identifier(raw["name"], "experiment.name")
    object_fields(raw["topology"], {"nodes", "links", "sessions", "policies", "community_lists"},
                  "topology", {"nodes", "links", "sessions", "policies"})
    nodes_list = normalize_nodes(raw["topology"]["nodes"])
    nodes = {node["id"]: node for node in nodes_list}
    links = normalize_links(raw["topology"]["links"], nodes)
    check_connected(nodes, links)
    sessions = normalize_sessions(raw["topology"]["sessions"], links, nodes)
    community_lists = normalize_community_lists(raw["topology"].get("community_lists", []))
    community_map = {item["id"]: item for item in community_lists}
    policies = normalize_policies(raw["topology"]["policies"], sessions, nodes, community_map)
    injection = normalize_injection(raw["injection"], sessions, nodes)
    features = normalize_features(raw.get("features", []), policies, injection, community_map)
    topology = {"nodes": nodes_list, "links": links, "sessions": sessions,
                "policies": policies}
    if community_lists:
        topology["community_lists"] = community_lists
    return {
        "schema_version": EXPERIMENT_SCHEMA,
        "name": name,
        "topology": topology,
        "injection": injection,
        "features": features,
    }


def materialize(normalized):
    normalized = copy.deepcopy(normalized)
    nodes = {node["id"]: node for node in normalized["topology"]["nodes"]}
    links = {}
    for link in normalized["topology"]["links"]:
        first = ipv4_interface(link["endpoints"][0]["address"], "materialized link")
        link["network"] = str(first.network)
        links[link["id"]] = link
    sessions = {}
    for session in normalized["topology"]["sessions"]:
        for side in ("left", "right"):
            node_id = session[side]
            endpoint = next(endpoint for endpoint in links[session["link"]]["endpoints"]
                            if endpoint["node"] == node_id)
            session[side + "_endpoint"] = {
                "node": node_id,
                "address": endpoint["address"],
                "ip": endpoint["address"].split("/")[0],
                "as": nodes[node_id]["as"],
                "router_id": nodes[node_id]["router_id"],
            }
        sessions[session["id"]] = session
    injection = normalized["injection"]
    speaker = nodes[injection["speaker"]]
    speaker_endpoint = next(
        session[side + "_endpoint"]
        for session in sessions.values() if session["id"] == injection["session"]
        for side in ("left", "right") if session[side] == injection["speaker"])
    for probe in injection["probes"]:
        if "as_path" not in probe and "as_path_segments" not in probe:
            probe["as_path"] = [speaker["as"]]
        probe.setdefault("next_hop", speaker_endpoint["ip"])
        probe["origin"] = "IGP"
        if "selection" in probe:
            selection = probe["selection"]
            require(len({nodes[node_id]["as"] for node_id in selection["candidates"]}) == 1,
                    "lowest_med selection requires candidates from the same neighboring AS")
            require(injection["speaker"] in selection["candidates"],
                    "selection must include the injection speaker as a candidate")
            probe["med"] = selection["candidates"][injection["speaker"]]["med"]
            for node_id, candidate in selection["candidates"].items():
                candidate_session = next(session for session in sessions.values()
                                         if node_id in (session["left"], session["right"])
                                         and injection["dut"] in (session["left"], session["right"]))
                side = "left" if candidate_session["left"] == node_id else "right"
                endpoint = candidate_session[side + "_endpoint"]
                candidate.setdefault("as_path", [nodes[node_id]["as"]])
                candidate.setdefault("next_hop", endpoint["ip"])
                candidate["origin"] = "IGP"
    result = {
        "schema_version": MATERIALIZED_SCHEMA,
        "name": normalized["name"],
        "topology": normalized["topology"],
        "injection": injection,
        "features": normalized["features"],
    }
    result["experiment_sha256"] = semantic_sha256(result)
    interface_counts = {}
    for link in result["topology"]["links"]:
        for endpoint in link["endpoints"]:
            node_id = endpoint["node"]
            index = interface_counts.get(node_id, 0)
            endpoint["interface"] = "eth%d" % index
            interface_counts[node_id] = index + 1
    result["materialized_sha256"] = semantic_sha256(result)
    return result


def policy_binding(materialized, node, session, direction):
    matches = [policy for policy in materialized["topology"]["policies"]
               if policy["node"] == node and policy["session"] == session
               and policy["direction"] == direction]
    require(len(matches) <= 1, "duplicate policy binding in materialized experiment")
    return matches[0] if matches else None


def evaluate_declared_policy(policy, route):
    require(policy is not None, "declared policy evaluation requires a bound policy")
    for statement in policy["statements"]:
        match = statement["match"]
        if "prefix" in match and route["prefix"] != match["prefix"]:
            continue
        if "med" in match and route.get("med") != match["med"]:
            continue
        if "as_path" in match:
            as_path = policy_text(seed_segments(route))
            if re.search(match["as_path"], as_path) is None:
                continue
        return {
            "decision": statement["action"],
            "policy": policy["id"],
            "statement": statement["id"],
            "default_used": False,
            "output_attributes": {"med": statement.get("set", {}).get("med", route.get("med"))},
        }
    return {"decision": policy["default"], "policy": policy["id"],
            "statement": "default-" + policy["default"], "default_used": True,
            "output_attributes": {"med": route.get("med")}}


def compile_constraints(materialized):
    injection = materialized["injection"]
    dut = injection["dut"]
    import_policy = policy_binding(materialized, dut, injection["session"], "import")
    require(import_policy is not None,
            "the base compiler requires an explicit DUT import policy for the injection session")
    sessions = {session["id"]: session for session in materialized["topology"]["sessions"]}
    export_bindings = []
    for session in sessions.values():
        if session["id"] == injection["session"] or dut not in (session["left"], session["right"]):
            continue
        peer = session["right"] if session["left"] == dut else session["left"]
        policy = policy_binding(materialized, dut, session["id"], "export")
        if policy is not None:
            export_bindings.append((session, peer, policy))
    rules = []
    for probe in injection["probes"]:
        import_expected = evaluate_declared_policy(import_policy, probe)
        rules.append({
            "id": probe["id"] + ":R1:" + import_policy["id"],
            "probe": probe["id"],
            "kind": "IMPORT_ROUTE_SET",
            "node": dut,
            "session": injection["session"],
            "direction": "import",
            "applicability": "APPLICABLE",
            "input": copy.deepcopy(probe),
            "expected": import_expected,
            "observer_requirements": ["wire.update", "dut.pre_policy_adj_in", "dut.source_loc_rib"],
            "rationale": "Evaluate the received path against the DUT import policy before comparing accepted routes.",
        })
        for session, peer, export_policy in export_bindings:
            if import_expected["decision"] == "reject":
                applicability = "NOT_APPLICABLE"
                expected = {"decision": None, "policy": export_policy["id"], "statement": None,
                            "reason": "The import rule rejects this probe, so there is no export candidate."}
            else:
                applicability = "APPLICABLE"
                expected = evaluate_declared_policy(export_policy, probe)
            rules.append({
                "id": probe["id"] + ":R2:" + export_policy["id"],
                "probe": probe["id"],
                "kind": "EXPORT_ROUTE_SET",
                "node": dut,
                "peer": peer,
                "session": session["id"],
                "direction": "export",
                "applicability": applicability,
                "input": copy.deepcopy(probe),
                "expected": expected,
                "observer_requirements": ["dut.pre_export_source", "dut.post_policy_adj_out"],
                "rationale": "Evaluate the pre-export source path against this peer's export policy; downstream RIBs are corroboration only.",
            })
    witness_action = {"accept": "permit", "reject": "deny"}
    required_witnesses = sorted({
        rule["direction"] + "." + witness_action[rule["expected"]["decision"]]
        for rule in rules if rule["applicability"] == "APPLICABLE"
    })
    return {
        "schema_version": CONSTRAINTS_SCHEMA,
        "source": {"kind": "declared-intent", "experiment_sha256": materialized["experiment_sha256"],
                   "independent_config_evidence_required": True},
        "required_witnesses": required_witnesses,
        "rules": rules,
    }


def compile_fuzzer_binding(materialized):
    injection = materialized["injection"]
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    speaker_side = "left" if session["left"] == injection["speaker"] else "right"
    dut_side = "right" if speaker_side == "left" else "left"
    speaker_endpoint = session[speaker_side + "_endpoint"]
    dut_endpoint = session[dut_side + "_endpoint"]
    speaker = nodes[injection["speaker"]]
    speaker_as = speaker["as"]
    capabilities = []
    globals_ = [
        {"key": "SpeakerMyAS", "value": str(speaker_as if speaker_as <= 65535 else AS_TRANS), "bitlen": 16,
         "encoding": "unsigned-big-endian"},
        {"key": "SpeakerBGPIdentifier", "value": str(int(ipaddress.IPv4Address(speaker["router_id"]))),
         "bitlen": 32, "encoding": "unsigned-big-endian"},
    ]
    if speaker_as > 65535:
        capabilities.append({"code": 65, "name": "four-octet-as", "as4": speaker_as})
        globals_.append({"key": "SpeakerAS4", "value": str(speaker_as), "bitlen": 32,
                         "encoding": "unsigned-big-endian"})
    seeds = []
    for probe in injection["probes"]:
        seed = {"id": probe["id"], "prefix": probe["prefix"], "next_hop": probe["next_hop"],
                "origin": probe["origin"]}
        if "as_path_segments" in probe:
            seed["as_path_segments"] = copy.deepcopy(probe["as_path_segments"])
        else:
            seed["as_path"] = probe["as_path"]
        if "med" in probe:
            seed["med"] = probe["med"]
        if "aigp" in probe:
            seed["aigp"] = probe["aigp"]
        seeds.append(seed)
    binding = {
        "schema_version": BINDING_SCHEMA,
        "experiment_sha256": materialized["experiment_sha256"],
        "session": session["id"],
        "transport": {
            "role": "active",
            "source_ip": speaker_endpoint["ip"],
            "source_port": 0,
            "target_ip": dut_endpoint["ip"],
            "target_port": 179,
        },
        "speaker": {"node": speaker["id"], "as": speaker_as, "router_id": speaker["router_id"]},
        "dut": {"node": dut_endpoint["node"], "as": dut_endpoint["as"],
                "router_id": dut_endpoint["router_id"]},
        "open": {
            "my_as": speaker_as if speaker_as <= 65535 else AS_TRANS,
            "bgp_identifier": speaker["router_id"],
            "hold_time": 90,
            "capabilities": capabilities,
        },
        "init_globals": globals_,
        "seeds": seeds,
        "mutation": {"allowed_fields": [],
                     "frozen_fields": ["transport", "open", "update.nlri", "update.next_hop",
                                       "update.as_path"]},
    }
    binding["binding_sha256"] = semantic_sha256(binding)
    return binding


def compile_experiment(raw):
    normalized = normalize_experiment(raw)
    materialized = materialize(normalized)
    return {
        "materialized": materialized,
        "constraints": compile_constraints(materialized),
        "fuzzer_binding": compile_fuzzer_binding(materialized),
    }
