import re
from pathlib import Path

from .errors import ExperimentError
from .jsonutil import read_json, semantic_sha256, write_json

SCHEMA = "bgptopofuzz.extracted-constraints/v1"


def parse_prefix_lists(text):
    result = {}
    pattern = re.compile(
        r"^BGP: ip prefix-list (\S+): (\d+) entries\n((?:\s+seq \d+ (?:permit|deny) \S+\n?)*)",
        re.MULTILINE)
    for match in pattern.finditer(text):
        name, count, body = match.groups()
        entries = re.findall(r"seq \d+ (permit|deny) (\S+)", body)
        if len(entries) != int(count):
            raise ExperimentError("incomplete prefix-list evidence for " + name)
        if name in result:
            raise ExperimentError("duplicate prefix-list evidence for " + name)
        result[name] = entries
    return result


def assignment_from_ast(policy_name, rules, prefix_lists):
    statements = []
    for rule in sorted(rules, key=lambda item: item["sequenceNumber"]):
        conditions = []
        for clause in rule.get("matchClauses") or []:
            match = re.fullmatch(r"ip address prefix-list (\S+)", clause)
            if match:
                name = match.group(1)
                entries = prefix_lists.get(name)
                if entries is None:
                    raise ExperimentError("route-map references unobserved prefix-list " + name)
                conditions.append({"type": "prefix-list", "name": name, "entries": entries})
                continue
            match = re.fullmatch(r"metric (\d+)", clause)
            if match:
                conditions.append({"type": "med", "value": int(match.group(1))})
                continue
            conditions.append({"type": "unsupported", "reason": clause})
        statements.append({
            "name": str(rule["sequenceNumber"]),
            "sequence": rule["sequenceNumber"],
            "conditions": conditions,
            "action": "accept" if rule["type"] == "permit" else
                      "reject" if rule["type"] == "deny" else "unsupported",
            "set_clauses": list(rule.get("setClauses") or []),
        })
    return {"policies": [{"name": policy_name, "statements": statements}], "default": "reject"}


def extract_constraints(materialized, daemon_evidence, prefix_texts):
    if daemon_evidence["status"] != "SATISFIED":
        raise ExperimentError("daemon evidence is not SATISFIED; refusing to derive runtime constraints")
    if daemon_evidence["materialized_sha256"] != materialized["materialized_sha256"]:
        raise ExperimentError("daemon evidence and materialized experiment hashes differ")
    prefix_lists = {node: parse_prefix_lists(text) for node, text in prefix_texts.items()}
    policies = {}
    policy_nodes = {policy["id"]: policy["node"] for policy in materialized["topology"]["policies"]}
    policy_nodes["ACCEPT_ALL"] = None
    for check in daemon_evidence["checks"]:
        if check["type"] == "DAEMON_POLICY_AST":
            if check["policy"] not in policy_nodes:
                raise ExperimentError("cannot attribute daemon policy AST: " + check["policy"])
            node = policy_nodes[check["policy"]]
            policies[check["policy"]] = assignment_from_ast(
                check["policy"], check["actual"], {} if node is None else prefix_lists.get(node, {}))
    nodes = {}
    for check in daemon_evidence["checks"]:
        if check["type"] != "BGP_PEER_CONFIGURATION":
            continue
        actual = check["actual"]
        node = check["node"]
        peer = check["remote_ip"]
        assignments = {}
        for direction, field in (("import", "Import_Policy"), ("export", "Export_Policy")):
            names = actual.get(field) or []
            if len(names) != 1 or names[0] not in policies:
                raise ExperimentError("no effective %s policy AST for %s/%s" % (direction, node, peer))
            assignments[direction] = policies[names[0]]
        nodes.setdefault(node, {"peers": {}})["peers"][peer] = {
            "remote_as": int(actual["Remote_AS"]),
            "local_address": actual["Local_IP"],
            "attribute_unchanged_med": actual.get("Attribute_Unchanged_Med", False),
            **assignments,
        }
    address_nodes = {}
    for link in materialized["topology"]["links"]:
        for endpoint in link["endpoints"]:
            address_nodes[endpoint["address"].split("/")[0]] = endpoint["node"]
    result = {
        "schema_version": SCHEMA,
        "source": {"kind": "daemon-effective",
                   "evidence_sha256": daemon_evidence["evidence_sha256"]},
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "address_nodes": address_nodes,
        "nodes": nodes,
    }
    result["constraints_sha256"] = semantic_sha256(result)
    return result


def extract_from_directory(compiled, daemon_dir, output):
    compiled = Path(compiled)
    daemon_dir = Path(daemon_dir)
    materialized = read_json(compiled / "materialized.json")
    daemon_evidence = read_json(daemon_dir / "daemon-evidence.json")
    nodes = [node["id"] for node in materialized["topology"]["nodes"] if node["kind"] == "router"]
    prefix_texts = {}
    for node in nodes:
        path = daemon_dir / "evidence" / node / "prefix-list.txt"
        if not path.is_file():
            raise ExperimentError("missing daemon prefix-list evidence for " + node)
        prefix_texts[node] = path.read_text(encoding="utf-8")
    result = extract_constraints(materialized, daemon_evidence, prefix_texts)
    write_json(output, result)
    return result
