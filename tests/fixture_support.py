import json
from pathlib import Path

from bgptopofuzz.model import compile_experiment


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"
PREFIX_TEXT_X = """BGP: ip prefix-list PL_X-export-N_deny-P-EXPORT: 1 entries
   seq 5 permit 192.0.2.0/24
BGP: ip prefix-list PL_X-import-T_deny-P-IMPORT: 1 entries
   seq 5 permit 198.51.100.0/24
"""


def materialized():
    return compile_experiment(json.loads(EXAMPLE.read_text(encoding="utf-8")))["materialized"]


def daemon_evidence(materialized):
    def policy(name, rules):
        return {"type": "DAEMON_POLICY_AST", "policy": name, "status": "SATISFIED",
                "actual": rules}

    def peer(node, remote_ip, local_as, local_ip, remote_as, import_policy, export_policy,
             attribute_unchanged_med=False):
        return {
            "type": "BGP_PEER_CONFIGURATION", "node": node, "remote_ip": remote_ip,
            "status": "SATISFIED",
            "actual": {"Node": node.lower(), "Remote_IP": remote_ip, "Local_AS": local_as,
                       "Local_IP": local_ip, "Remote_AS": str(remote_as),
                       "Import_Policy": [import_policy], "Export_Policy": [export_policy],
                       "Attribute_Unchanged_Med": attribute_unchanged_med},
        }

    accept_all = [{"sequenceNumber": 65535, "type": "permit", "matchClauses": [],
                   "setClauses": []}]
    checks = [policy("ACCEPT_ALL", accept_all), policy("ACCEPT_ALL", accept_all)]
    for configured in materialized["topology"]["policies"]:
        rules = []
        for index, statement in enumerate(configured["statements"]):
            clauses = []
            if "prefix" in statement["match"]:
                clauses.append("ip address prefix-list PL_%s_%s" % (
                    configured["id"], statement["id"]))
            if "med" in statement["match"]:
                clauses.append("metric %d" % statement["match"]["med"])
            rules.append({
                "sequenceNumber": (index + 1) * 10,
                "type": "permit" if statement["action"] == "accept" else "deny",
                "matchClauses": clauses,
                "setClauses": ["metric %d" % statement["set"]["med"]] if "set" in statement else [],
            })
        rules.append({"sequenceNumber": 65535,
                      "type": "permit" if configured["default"] == "accept" else "deny",
                      "matchClauses": [], "setClauses": []})
        checks.append(policy(configured["id"], rules))
    def bound_policy(session_id, direction):
        matches = [configured["id"] for configured in materialized["topology"]["policies"]
                   if configured["session"] == session_id and configured["direction"] == direction]
        return matches[0] if matches else "ACCEPT_ALL"

    checks.extend([
        peer("N", "10.0.23.1", 65030, "10.0.23.2", 65020,
             bound_policy("X-N-v4", "import"), bound_policy("X-N-v4", "export")),
        peer("X", "10.0.12.1", 65020, "10.0.12.2", 65010,
             bound_policy(materialized["injection"]["session"], "import"),
             bound_policy(materialized["injection"]["session"], "export")),
        peer("X", "10.0.23.2", 65020, "10.0.23.1", 65030,
             bound_policy("X-N-v4", "import"), bound_policy("X-N-v4", "export"),
             attribute_unchanged_med=any(
                 feature["type"] == "med_filter" and feature["med_unchanged_session"] == "X-N-v4"
                 for feature in materialized["features"])),
    ])
    return {
        "status": "SATISFIED",
        "materialized_sha256": materialized["materialized_sha256"],
        "evidence_sha256": "fixture-daemon-evidence",
        "checks": checks,
    }


def prefix_texts():
    return {"X": PREFIX_TEXT_X, "N": ""}
