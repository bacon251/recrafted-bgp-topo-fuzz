import ipaddress

from .errors import ExperimentError


RULE = "R8:DERIVED_ROUTE_CURRENT_SOURCE"


def aggregate_prefix(materialized, prefix):
    probes = materialized["injection"]["probes"]
    if not any(probe["prefix"] == prefix for probe in probes):
        raise ExperimentError("aggregate prefix is not a declared probe")
    return ipaddress.ip_network(prefix, strict=True)


def source_peer(materialized):
    injection = materialized["injection"]
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    side = "left" if session["left"] == injection["speaker"] else "right"
    return session[side + "_endpoint"]["ip"]


def contributor_union(materialized, prefix, rib_paths):
    aggregate = aggregate_prefix(materialized, prefix)
    declared = {probe["prefix"] for probe in materialized["injection"]["probes"]
                if probe["prefix"] != prefix}
    if not declared or not isinstance(rib_paths, list):
        raise ExperimentError("aggregate requires declared contributors and a complete RIB path list")
    peer = source_peer(materialized)
    present = set()
    result = set()
    for path in rib_paths:
        if not isinstance(path, dict) or not isinstance(path.get("prefix"), str):
            raise ExperimentError("aggregate contributor RIB contains an invalid path")
        network = ipaddress.ip_network(path["prefix"], strict=True)
        if network == aggregate or not network.subnet_of(aggregate):
            continue
        if path["prefix"] not in declared:
            raise ExperimentError("RIB contains an undeclared aggregate contributor")
        if path["prefix"] in present:
            raise ExperimentError("aggregate contributor path is ambiguous: " + path["prefix"])
        present.add(path["prefix"])
        if path.get("valid") is not True or path.get("peer") != peer:
            raise ExperimentError("aggregate contributor is not valid or comes from another peer")
        raw = path.get("raw")
        if not isinstance(raw, dict) or raw.get("local") is True or raw.get("aggregated") is True or \
                any(raw.get(field) is True for field in ("history", "damped", "removed")):
            raise ExperimentError("aggregate contributor is not a usable external path")
        communities = path.get("communities")
        if not isinstance(communities, list) or any(not isinstance(item, str) or not item
                                                    for item in communities):
            raise ExperimentError("aggregate contributor community view is unobserved")
        if "65535:6" in communities or "llgr-stale" in communities:
            raise ExperimentError("LLGR contributor handling requires a separate feature contract")
        result.update(communities)
    return result


def path_communities(path, prefix, context):
    if not isinstance(path, dict) or path.get("prefix") != prefix:
        raise ExperimentError(context + " path is missing or has the wrong prefix")
    communities = path.get("communities")
    if not isinstance(communities, list) or any(not isinstance(item, str) or not item
                                                for item in communities):
        raise ExperimentError(context + " community view is unobserved")
    return sorted(set(communities))


def aggregate_community_rule(materialized, prefix, observation):
    result = {"rule": RULE, "source": "current valid contributor RIB and declared post-event views",
              "expected": None, "actual": {}, "mismatches": [], "removal_witness": []}
    try:
        aggregate_prefix(materialized, prefix)
        initial = contributor_union(materialized, prefix, observation["initial_rib"])
        current = contributor_union(materialized, prefix, observation["current_rib"])
        result["expected"] = sorted(current)
        result["removal_witness"] = sorted(initial - current)
        if not result["removal_witness"]:
            return dict(result, status="INCOMPLETE",
                        reason="no aggregate community removal witness was established")
        dut = observation["dut"]
        node = next(node for node in materialized["topology"]["nodes"]
                    if node["id"] == materialized["injection"]["dut"])
        raw = dut.get("raw", {})
        if dut.get("valid") is not True or raw.get("local") is not True or \
                raw.get("aggregated") is not True or raw.get("aggregatorAs") != node["as"] or \
                raw.get("aggregatorId") != node["router_id"]:
            raise ExperimentError("DUT path is not the expected valid local aggregate")
        result["actual"]["dut"] = path_communities(dut, prefix, "DUT aggregate")
        session = next(session for session in materialized["topology"]["sessions"]
                       if session["id"] != materialized["injection"]["session"] and
                       materialized["injection"]["dut"] in (session["left"], session["right"]))
        side = "left" if session["left"] == materialized["injection"]["dut"] else "right"
        downstream = observation["downstream"]
        if downstream.get("valid") is not True or \
                downstream.get("peer") != session[side + "_endpoint"]["ip"]:
            raise ExperimentError("downstream aggregate is not from the expected DUT peer")
        result["actual"]["downstream"] = path_communities(downstream, prefix, "downstream aggregate")
        if "export" in observation:
            result["actual"]["export"] = path_communities(
                observation["export"], prefix, "export wire")
        result["coverage"] = sorted(result["actual"])
        result["unobserved_stages"] = [] if "export" in observation else ["export"]
        result["mismatches"] = [stage for stage in ("dut", "downstream", "export")
                                if stage in result["actual"] and result["actual"][stage] != result["expected"]]
        if result["mismatches"]:
            code = "AGGREGATE_COMMUNITY_UNION_MISMATCH" if "dut" in result["mismatches"] \
                else "AGGREGATE_COMMUNITY_PROPAGATION_MISMATCH"
            return dict(result, status="CONSTRAINT_VIOLATION", code=code)
    except (ExperimentError, KeyError, TypeError, ValueError, StopIteration) as error:
        return dict(result, status="INCOMPLETE", reason=str(error))
    return dict(result, status="SATISFIED")
