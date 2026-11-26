import copy

from .errors import ExperimentError, UnsupportedExperiment
from .model import identifier, object_fields, require


def merge_feature_overlay(raw, overlay):
    identifier(overlay["id"], "feature.id")
    if overlay["type"] not in ("med_filter", "aigp"):
        raise UnsupportedExperiment("unsupported feature type: " + str(overlay["type"]))
    if overlay["type"] == "med_filter":
        object_fields(overlay, {"id", "type", "policy", "statements", "probes", "template_labels",
                                "med_unchanged_session"},
                      "feature", {"id", "type", "policy", "statements", "probes", "template_labels",
                                  "med_unchanged_session"})
    else:
        object_fields(overlay, {"id", "type", "statements", "probes", "template_labels",
                                "aigp_sessions"},
                      "feature", {"id", "type", "statements", "probes", "template_labels",
                                  "aigp_sessions"})
    result = copy.deepcopy(raw)
    if overlay["type"] == "med_filter":
        policies = [policy for policy in result["topology"]["policies"]
                    if policy["id"] == overlay["policy"]]
        require(len(policies) == 1, "feature.policy must reference exactly one base policy")
        policy = policies[0]
        require(policy["direction"] == "import", "med_filter currently supports import policy only")
        require(isinstance(overlay["statements"], list), "feature.statements must be a list")
        require(overlay["statements"] or any("selection" in probe for probe in overlay["probes"]),
                "med_filter statements may be empty only with a selection experiment")
        require(overlay["template_labels"] == ["attribute.med"],
                "med_filter requires exactly [attribute.med] template labels")
        require(overlay["med_unchanged_session"] != result["injection"]["session"],
                "med_unchanged_session must be a downstream router-router session")
        require(any(policy["session"] == overlay["med_unchanged_session"] and policy["direction"] == "export"
                    for policy in result["topology"]["policies"]),
                "med_unchanged_session must have an explicit export policy")
    else:
        require(isinstance(overlay["statements"], list), "feature.statements must be a list")
        require(isinstance(overlay["aigp_sessions"], list) and overlay["aigp_sessions"],
                "feature.aigp_sessions must be non-empty")
        session_ids = {session["id"] for session in result["topology"]["sessions"]}
        require(set(overlay["aigp_sessions"]).issubset(session_ids),
                "feature.aigp_sessions references an unknown session")
        require(result["injection"]["session"] in overlay["aigp_sessions"],
                "aigp must be enabled on the injection session")
        require(any(session_id != result["injection"]["session"] for session_id in overlay["aigp_sessions"]),
                "aigp must also be enabled on a downstream session")
        require(overlay["template_labels"] == ["attribute.aigp"],
                "aigp requires exactly [attribute.aigp] template labels")
    require(isinstance(overlay["probes"], list) and overlay["probes"],
            "feature.probes must be non-empty")
    if overlay["type"] == "med_filter":
        statement_ids = {statement["id"] for statement in policy["statements"]}
        for statement in overlay["statements"]:
            require(statement["id"] not in statement_ids,
                    "feature statement would override a base statement: " + statement["id"])
            statement_ids.add(statement["id"])
    probe_ids = {probe["id"] for probe in result["injection"]["probes"]}
    prefixes = {probe["prefix"] for probe in result["injection"]["probes"]}
    for probe in overlay["probes"]:
        require(probe["id"] not in probe_ids,
                "feature probe would override a base probe: " + probe["id"])
        require(probe["prefix"] not in prefixes,
                "feature probe prefix duplicates an existing probe: " + probe["prefix"])
        probe_ids.add(probe["id"])
        prefixes.add(probe["prefix"])
    if overlay["type"] == "med_filter":
        policy["statements"].extend(copy.deepcopy(overlay["statements"]))
    result["injection"]["probes"].extend(copy.deepcopy(overlay["probes"]))
    result.setdefault("features", []).append(copy.deepcopy(overlay))
    return result
