from .errors import ExperimentError

FRR_VERSION = "10.7.1"
ACCEPT_ALL = "ACCEPT_ALL"
DEFAULT_SEQUENCE = 65535


def session_sides(session, node):
    if session["left"] == node:
        return session["left_endpoint"], session["right_endpoint"]
    if session["right"] == node:
        return session["right_endpoint"], session["left_endpoint"]
    raise ExperimentError("node %s is not part of session %s" % (node, session["id"]))


def router_sessions(materialized, node):
    return [session for session in materialized["topology"]["sessions"]
            if node in (session["left"], session["right"])]


def policy_for(materialized, node, session, direction):
    matches = [policy for policy in materialized["topology"]["policies"]
               if policy["node"] == node and policy["session"] == session["id"]
               and policy["direction"] == direction]
    if len(matches) > 1:
        raise ExperimentError("duplicate policy binding for %s/%s/%s" % (
            node, session["id"], direction))
    return matches[0] if matches else None


def statement_sequence(policy, statement_id):
    if statement_id.startswith("default-"):
        return DEFAULT_SEQUENCE
    for index, statement in enumerate(policy["statements"]):
        if statement["id"] == statement_id:
            return (index + 1) * 10
    raise ExperimentError("unknown statement %s in policy %s" % (statement_id, policy["id"]))


def router_bindings(materialized, node):
    bindings = []
    for session in router_sessions(materialized, node):
        local, remote = session_sides(session, node)
        import_policy = policy_for(materialized, node, session, "import")
        export_policy = policy_for(materialized, node, session, "export")
        bindings.append({
            "node": node,
            "session": session["id"],
            "local": local,
            "remote": remote,
            "import_policy": import_policy["id"] if import_policy else ACCEPT_ALL,
            "export_policy": export_policy["id"] if export_policy else ACCEPT_ALL,
        })
    return bindings


def policy_lines(policy):
    if len(policy["statements"]) >= DEFAULT_SEQUENCE // 10:
        raise ExperimentError("too many statements in policy " + policy["id"])
    prefix_lists = []
    route_maps = []
    for index, statement in enumerate(policy["statements"]):
        sequence = (index + 1) * 10
        match = statement["match"]
        match_lines = []
        if "prefix" in match:
            prefix_name = "PL_%s_%s" % (policy["id"], statement["id"])
            prefix_lists.append("ip prefix-list %s seq 5 permit %s" % (
                prefix_name, match["prefix"]))
            match_lines.append(" match ip address prefix-list " + prefix_name)
        if "med" in match:
            match_lines.append(" match metric %d" % match["med"])
        if "as_path" in match:
            raise ExperimentError("FRR AS-path policy rendering is not implemented")
        action = "permit" if statement["action"] == "accept" else "deny"
        route_maps.append("route-map %s %s %d" % (policy["id"], action, sequence))
        route_maps.extend(match_lines)
        for key, value in statement.get("set", {}).items():
            if key == "med":
                route_maps.append(" set metric %d" % value)
            elif key == "as_path_prepend":
                route_maps.append(" set as-path prepend " +
                                  " ".join([str(value["asn"])] * value["repeat"]))
            elif key == "community_list_replace":
                route_maps.append(" set comm-list replace " + value["list"])
            else:
                raise ExperimentError("unsupported FRR set action " + key)
        route_maps.append("!")
    default_action = "permit" if policy["default"] == "accept" else "deny"
    route_maps.append("route-map %s %s %d" % (policy["id"], default_action, DEFAULT_SEQUENCE))
    route_maps.append("!")
    return prefix_lists, route_maps


def selection_origins(materialized, node):
    for probe in materialized["injection"]["probes"]:
        if "selection" not in probe:
            continue
        for candidate_node, candidate in probe["selection"]["candidates"].items():
            if candidate_node == node and candidate["originate"]:
                yield probe, candidate


def origin_route_map_name(probe, node):
    return "ORIGIN_MED_%s_%s" % (probe["id"], node)


def render_router(materialized, node):
    nodes = {item["id"]: item for item in materialized["topology"]["nodes"]}
    if nodes[node]["kind"] != "router":
        raise ExperimentError("refusing to render daemon configuration for external speaker " + node)
    lines = ["frr version " + FRR_VERSION, "frr defaults traditional", "hostname " + node]
    for link in materialized["topology"]["links"]:
        endpoints = [endpoint for endpoint in link["endpoints"] if endpoint["node"] == node]
        if not endpoints:
            continue
        endpoint = endpoints[0]
        lines.extend(["!", "interface " + endpoint["interface"],
                      " ip address " + endpoint["address"]])
    bindings = router_bindings(materialized, node)
    lines.extend(["!", "router bgp %d" % nodes[node]["as"],
                  " bgp router-id " + nodes[node]["router_id"]])
    for binding in bindings:
        lines.extend([
            " neighbor %s remote-as %d" % (binding["remote"]["ip"], binding["remote"]["as"]),
            " neighbor %s update-source %s" % (binding["remote"]["ip"], binding["local"]["ip"]),
        ])
        attributes = sorted({attribute for feature in materialized["features"]
                             if feature["type"] == "path_attribute_withdraw" and
                             feature["session"] == binding["session"]
                             for attribute in feature["attributes"]})
        if attributes:
            if node != materialized["injection"]["dut"] or \
                    binding["remote"]["as"] == binding["local"]["as"]:
                raise ExperimentError("path-attribute withdrawal requires the eBGP injection session")
            lines.append(" neighbor %s path-attribute treat-as-withdraw %s" % (
                binding["remote"]["ip"], " ".join(str(attribute) for attribute in attributes)))
    lines.extend([" !", " address-family ipv4 unicast"])
    for binding in bindings:
        peer = binding["remote"]["ip"]
        lines.extend([
            "  neighbor %s activate" % peer,
            "  neighbor %s soft-reconfiguration inbound" % peer,
            "  neighbor %s route-map %s in" % (peer, binding["import_policy"]),
            "  neighbor %s route-map %s out" % (peer, binding["export_policy"]),
        ])
        if any(feature["type"] == "med_filter"
               and feature["med_unchanged_session"] == binding["session"]
               for feature in materialized["features"]):
            lines.append("  neighbor %s attribute-unchanged med" % peer)
        if any(feature["type"] == "aigp" and binding["session"] in feature["aigp_sessions"]
               for feature in materialized["features"]):
            lines.append("  neighbor %s aigp" % peer)
    for probe, candidate in selection_origins(materialized, node):
        lines.append("  network %s route-map %s" % (
            probe["prefix"], origin_route_map_name(probe, node)))
    lines.extend([" exit-address-family", "!", "route-map %s permit %d" % (
        ACCEPT_ALL, DEFAULT_SEQUENCE), "!"])
    referenced_lists = {statement["set"]["community_list_replace"]["list"]
                        for policy in materialized["topology"]["policies"] if policy["node"] == node
                        for statement in policy["statements"]
                        if "community_list_replace" in statement.get("set", {})}
    for community_list in materialized["topology"].get("community_lists", []):
        if community_list["id"] in referenced_lists:
            lines.extend("bgp community-list standard %s seq %d permit %s" % (
                community_list["id"], (index + 1) * 5, entry)
                         for index, entry in enumerate(community_list["entries"]))
    for policy in materialized["topology"]["policies"]:
        if policy["node"] != node:
            continue
        prefix_lists, route_maps = policy_lines(policy)
        lines.extend(prefix_lists)
        if prefix_lists:
            lines.append("!")
        lines.extend(route_maps)
    for probe, candidate in selection_origins(materialized, node):
        lines.extend(["ip route %s Null0" % probe["prefix"], "!",
                      "route-map %s permit 10" % origin_route_map_name(probe, node),
                      " set metric %d" % candidate["med"], "!"])
    lines.append("end")
    return "\n".join(lines) + "\n"


def render_frr(materialized):
    routers = [node["id"] for node in materialized["topology"]["nodes"]
               if node["kind"] == "router"]
    files = {"frr/" + node + ".conf": render_router(materialized, node) for node in routers}
    bindings = [binding for node in routers for binding in router_bindings(materialized, node)]
    return files, bindings


def batfish_header(materialized, node):
    lines = [node, "# This file describes the network interfaces", "auto lo",
             "iface lo inet loopback", ""]
    for link in materialized["topology"]["links"]:
        endpoints = [endpoint for endpoint in link["endpoints"] if endpoint["node"] == node]
        if endpoints:
            interface = endpoints[0]["interface"]
            lines.extend(["auto " + interface, "iface " + interface, ""])
    lines.append("# ports.conf --")
    return "\n".join(lines) + "\n"


def layer1_edges(materialized):
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    edges = []
    for link in materialized["topology"]["links"]:
        first, second = link["endpoints"]
        if nodes[first["node"]]["kind"] != "router" or nodes[second["node"]]["kind"] != "router":
            continue
        edges.append({
            "node1": {"hostname": first["node"], "interfaceName": first["interface"]},
            "node2": {"hostname": second["node"], "interfaceName": second["interface"]},
        })
    return {"edges": edges}


def render_batfish(materialized, runtime_files):
    files = {}
    for runtime_path, content in runtime_files.items():
        node = runtime_path.rsplit("/", 1)[1].removesuffix(".conf")
        files["batfish/snapshot/configs/" + node + ".cfg"] = batfish_header(
            materialized, node) + content
    return files
