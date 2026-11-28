import json
import re

from .batfish import peer_checks
from .frr import statement_sequence


def parse_running_config(text):
    local_as = None
    peers = {}
    for original in text.splitlines():
        line = original.strip()
        match = re.fullmatch(r"router bgp (\d+)", line)
        if match:
            local_as = int(match.group(1))
            continue
        match = re.fullmatch(r"neighbor (\S+) remote-as (\d+)", line)
        if match:
            peer, remote_as = match.groups()
            peers.setdefault(peer, {"Node": None, "Local_AS": local_as,
                                    "Remote_AS": remote_as, "Remote_IP": peer,
                                    "Import_Policy": [], "Export_Policy": [],
                                    "Attribute_Unchanged_Med": False})
            continue
        match = re.fullmatch(r"neighbor (\S+) update-source (\S+)", line)
        if match:
            peer, source = match.groups()
            peers.setdefault(peer, {"Node": None, "Local_AS": local_as,
                                    "Remote_AS": None, "Remote_IP": peer,
                                    "Import_Policy": [], "Export_Policy": [],
                                    "Attribute_Unchanged_Med": False})
            peers[peer]["Local_IP"] = source
            continue
        match = re.fullmatch(r"neighbor (\S+) attribute-unchanged med", line)
        if match:
            peer = match.group(1)
            peers.setdefault(peer, {"Node": None, "Local_AS": local_as,
                                    "Remote_AS": None, "Remote_IP": peer,
                                    "Import_Policy": [], "Export_Policy": [],
                                    "Attribute_Unchanged_Med": False})
            peers[peer]["Attribute_Unchanged_Med"] = True
            continue
        match = re.fullmatch(r"neighbor (\S+) route-map (\S+) (in|out)", line)
        if match:
            peer, policy, direction = match.groups()
            peers.setdefault(peer, {"Node": None, "Local_AS": local_as,
                                    "Remote_AS": None, "Remote_IP": peer,
                                    "Import_Policy": [], "Export_Policy": [],
                                    "Attribute_Unchanged_Med": False})
            peers[peer]["Import_Policy" if direction == "in" else "Export_Policy"] = [policy]
    if local_as is None:
        raise ValueError("running configuration has no router bgp declaration")
    records = []
    for record in peers.values():
        record["Local_AS"] = local_as
        records.append(record)
    return records


def running_config_records(node, text):
    records = parse_running_config(text)
    for record in records:
        record["Node"] = node
    return records


def required_directives(config):
    required = set()
    for original in config.splitlines():
        line = original.strip()
        if not line or line in ("!", "end"):
            continue
        if line.startswith("interface ") or line.startswith("ip address "):
            continue
        if re.fullmatch(r"frr version \S+", line):
            continue
        if re.fullmatch(r"neighbor \S+ activate", line):
            continue
        required.add(line)
    return sorted(required)


def directive_check(node, intended, running):
    required = required_directives(intended)
    actual = {line.strip() for line in running.splitlines()}
    missing = [line for line in required if line not in actual]
    return {
        "type": "DAEMON_RUNNING_DIRECTIVES",
        "node": node,
        "expected_directives": required,
        "missing": missing,
        "status": "SATISFIED" if not missing else "CONFIG_MISMATCH",
    }


def effective_peer_checks(materialized, node, running):
    return peer_checks(materialized, running_config_records(node, running), node)


def route_map_check(policy, raw):
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict) or not isinstance(raw.get(policy["id"]), dict):
        raise ValueError("route-map JSON does not contain policy " + policy["id"])
    actual_rules = raw[policy["id"]].get("rules")
    if not isinstance(actual_rules, list):
        raise ValueError("route-map JSON has no rules list for " + policy["id"])
    expected_rules = []
    for statement in policy["statements"]:
        match = statement["match"]
        clauses = ["ip address prefix-list PL_%s_%s" % (policy["id"], statement["id"])] \
            if "prefix" in match else []
        if "med" in match:
            clauses.append("metric %d" % match["med"])
        set_clauses = []
        for key, value in statement.get("set", {}).items():
            if key == "med":
                set_clauses.append("metric %d" % value)
            elif key == "as_path_prepend":
                set_clauses.append("as-path prepend " +
                                   " ".join([str(value["asn"])] * value["repeat"]))
            elif key == "community_list_replace":
                set_clauses.append("comm-list-replace " + value["list"] + " replace")
            else:
                raise ValueError("unsupported FRR set action " + key)
        expected_rules.append({
            "sequenceNumber": statement_sequence(policy, statement["id"]),
            "type": "permit" if statement["action"] == "accept" else "deny",
            "matchClauses": clauses,
            "setClauses": set_clauses,
        })
    expected_rules.append({
        "sequenceNumber": statement_sequence(policy, "default-" + policy["default"]),
        "type": "permit" if policy["default"] == "accept" else "deny",
        "matchClauses": [],
        "setClauses": [],
    })
    normalized_actual = [{
        "sequenceNumber": rule.get("sequenceNumber"),
        "type": rule.get("type"),
        "matchClauses": rule.get("matchClauses"),
        "setClauses": rule.get("setClauses"),
    } for rule in actual_rules]
    return {
        "type": "DAEMON_POLICY_AST",
        "policy": policy["id"],
        "expected": expected_rules,
        "actual": normalized_actual,
        "status": "SATISFIED" if normalized_actual == expected_rules else "CONFIG_MISMATCH",
    }


def summary_peers(raw):
    if not isinstance(raw, dict):
        raise ValueError("FRR summary is not an object")
    if isinstance(raw.get("peers"), dict):
        return raw["peers"]
    for value in raw.values():
        if isinstance(value, dict) and isinstance(value.get("peers"), dict):
            return value["peers"]
    raise ValueError("FRR summary has no peers object")


def session_check(node, remote_node, remote_ip, summary):
    peers = summary_peers(summary)
    observed = peers.get(remote_ip)
    state = observed.get("bgpState", observed.get("state")) if observed else None
    satisfied = isinstance(state, str) and state.lower() == "established"
    return {
        "type": "DAEMON_ROUTER_SESSION",
        "node": node,
        "remote_node": remote_node,
        "remote_ip": remote_ip,
        "expected": "established",
        "actual": state,
        "status": "SATISFIED" if satisfied else "CONFIG_MISMATCH",
    }
