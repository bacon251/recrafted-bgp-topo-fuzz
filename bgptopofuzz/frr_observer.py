import copy
import json
from pathlib import Path
import time

from .frr import router_bindings
from .frr_effective import summary_peers
from .jsonutil import semantic_sha256, write_json
from .observation import SCHEMA
from .vty import query

OBSERVER_PROFILE = {
    "schema_version": "bgptopofuzz.frr-observer/v1",
    "adj_in_semantics": "PRE_POLICY",
    "required_views": ["neighbors", "rib", "adj_in", "adj_out"],
    "aigp_detail": "per-prefix and per-neighbor paths",
    "stable_snapshots": 2,
    "max_attempts": 10,
    "settle_seconds": 1,
}


def as_path(value):
    if value is None:
        return None
    if isinstance(value, list):
        return copy.deepcopy(value)
    if isinstance(value, dict):
        segments = value.get("segments")
        if not isinstance(segments, list):
            raise ValueError("nested AS_PATH has no segments list")
        kinds = {"as-set": 1, "as-sequence": 2,
                 "as-confed-sequence": 3, "as-confed-set": 4}
        result = []
        for segment in segments:
            if not isinstance(segment, dict) or segment.get("type") not in kinds or \
                    not isinstance(segment.get("list"), list) or any(
                        type(asn) is not int for asn in segment["list"]):
                raise ValueError("invalid nested AS_PATH segment")
            result.append({"type": kinds[segment["type"]], "asns": list(segment["list"])})
        return result
    if not isinstance(value, str):
        raise ValueError("unsupported AS_PATH value type")
    text = value.strip()
    if not text:
        return []
    segments = []
    for token in text.split():
        if token.startswith("{") and token.endswith("}"):
            segments.append({"type": 1, "asns": [int(item) for item in token[1:-1].split(",")]})
        else:
            segments.append({"type": 2, "asns": [int(token)]})
    merged = []
    for segment in segments:
        if merged and segment["type"] == merged[-1]["type"] == 2:
            merged[-1]["asns"].extend(segment["asns"])
        else:
            merged.append(segment)
    return merged


def path_from_raw(prefix, original, table, peer, filtered=None):
    if not isinstance(original, dict):
        raise ValueError("FRR path is not an object")
    best = original.get("bestpath", original.get("best"))
    next_hops = original.get("nexthops")
    if isinstance(next_hops, list):
        next_hops = [item["ip"] for item in next_hops if isinstance(item, dict) and "ip" in item]
    else:
        next_hop = original.get("nextHop")
        next_hops = [next_hop] if next_hop else []
    local_pref = original.get("locPrf", original.get("localPreference"))
    med = original.get("metric", original.get("med"))
    communities = original.get("communities", original.get("community", []))
    if isinstance(communities, str):
        communities = communities.split()
    if isinstance(communities, dict):
        if isinstance(communities.get("string"), str):
            communities = communities["string"].split()
        elif isinstance(communities.get("list"), list):
            communities = communities["list"]
        else:
            communities = None
    return {
        "prefix": prefix,
        "peer": original.get("peerId", original.get("peer", {}).get("peerId") if isinstance(
            original.get("peer"), dict) else peer) or peer,
        "table": table,
        "afi": "ipv4",
        "safi": "unicast",
        "path_id": original.get("pathId", original.get("pathIdentifier")),
        "best": best,
        "valid": original.get("valid"),
        "filtered": filtered,
        "as_path": as_path(original.get("path", original.get("aspath"))),
        "origin": original.get("origin", original.get("bgpOriginCode")),
        "next_hops": next_hops,
        "local_pref": local_pref,
        "med": med,
        "aigp": ([{"type": 1, "metric": original["aigpMetric"]}]
                 if "aigpMetric" in original else original.get("aigp")),
        "communities": communities,
        "raw": copy.deepcopy(original),
    }


def route_table(raw, table, peer, filtered_prefixes=()):
    key = {"rib": "routes", "adj_in": "receivedRoutes",
           "adj_out": "advertisedRoutes", "filtered": "filteredRoutes"}[table]
    if table == "filtered" and key not in raw and "receivedRoutes" in raw:
        key = "receivedRoutes"
    if not isinstance(raw, dict) or key not in raw or not isinstance(raw[key], dict):
        raise ValueError("FRR %s response has no %s object" % (table, key))
    result = {}
    for prefix, original in raw[key].items():
        paths = original if isinstance(original, list) else [original]
        result[prefix] = [path_from_raw(prefix, item, "rib" if table == "rib" else
                                        "adj_in" if table in ("adj_in", "filtered") else "adj_out",
                                        peer, (prefix in filtered_prefixes) if table == "adj_in" else None)
                          for item in paths]
    return result


def capture(socket_path, command, output):
    text = query(socket_path, command, enable=True)
    Path(output).write_text(text, encoding="utf-8")
    return json.loads(text)


def merge_aigp_details(entry, materialized, runtime, node, output, errors):
    probe_prefixes = {probe["prefix"] for probe in materialized["injection"]["probes"] if "aigp" in probe}
    if not probe_prefixes:
        return
    socket_path = runtime / node / "bgpd.vty"
    for prefix in sorted(probe_prefixes):
        try:
            if prefix in entry["rib"]:
                detail = capture(socket_path, "show bgp ipv4 unicast %s json" % prefix,
                                 output / ("rib-detail." + prefix.replace("/", "_") + ".json"))
                candidates = detail.get("paths", [])
                if not isinstance(candidates, list):
                    raise ValueError("RIB detail paths is not a list")
                for original in candidates:
                    if "aigpMetric" not in original:
                        continue
                    peer = original.get("peerId")
                    matched = [path for path in entry["rib"][prefix]
                               if path.get("peer") == peer]
                    if not matched and len(entry["rib"][prefix]) == 1:
                        matched = entry["rib"][prefix]
                    if not matched:
                        raise ValueError("cannot bind RIB AIGP detail to a path")
                    for path in matched:
                        path["aigp"] = [{"type": 1, "metric": original["aigpMetric"]}]
            for table_name, option in (("adj_in", "received-routes"),
                                       ("adj_out", "advertised-routes")):
                for peer, table in entry[table_name].items():
                    if prefix not in table:
                        continue
                    detail = capture(socket_path,
                                     "show ip bgp neighbors %s %s %s json" % (peer, option, prefix),
                                     output / (table_name + "-detail." + peer + "." +
                                               prefix.replace("/", "_") + ".json"))
                    key = "receivedRoutes" if table_name == "adj_in" else "advertisedRoutes"
                    received = detail.get(key, {}).get(prefix)
                    if isinstance(received, dict) and isinstance(received.get("paths"), list):
                        candidates = received["paths"]
                    elif isinstance(received, list):
                        candidates = received
                    else:
                        candidates = [received] if received else []
                    for original in candidates:
                        if not isinstance(original, dict) or "aigpMetric" not in original:
                            continue
                        original_peer = original.get("peerId", original.get("peer", {}).get("peerId"))
                        matched = table[prefix] if len(table[prefix]) == 1 else [
                            path for path in table[prefix] if path.get("peer") == original_peer]
                        if not matched:
                            raise ValueError("cannot bind %s AIGP detail to a path" % table_name)
                        for path in matched:
                            path["aigp"] = [{"type": 1, "metric": original["aigpMetric"]}]
        except (OSError, ValueError, RuntimeError) as error:
            errors.append("AIGP detail %s: %s" % (prefix, error))
            entry["view_status"]["rib"] = "UNOBSERVED"


def path_attribute_configuration(config, peer):
    prefix = " neighbor %s path-attribute treat-as-withdraw " % peer
    lines = [line.rstrip() for line in config.splitlines() if line.startswith(prefix)]
    if len(lines) > 1:
        raise ValueError("duplicate path-attribute configuration for " + peer)
    return sorted(int(value) for value in lines[0][len(prefix):].split()) if lines else []


def collect_node(materialized, runtime, node, output):
    output.mkdir(parents=True, exist_ok=True)
    entry = {
        "view_status": {"rib": "OBSERVED", "adj_in": "OBSERVED",
                        "adj_out": "OBSERVED", "neighbors": "OBSERVED"},
        "adj_in_semantics": OBSERVER_PROFILE["adj_in_semantics"],
        "neighbors": [], "rib": {}, "adj_in": {}, "adj_out": {},
    }
    errors = []
    socket_path = runtime / node / "bgpd.vty"
    try:
        summary = capture(socket_path, "show bgp ipv4 unicast summary json", output / "summary.json")
        peers = summary_peers(summary)
        entry["neighbors"] = [{"peer": peer, "session_state": item.get(
            "bgpState", item.get("state", "")).lower(),
            "remote_as": item.get("remoteAs"), "local_as": item.get("localAs")}
            for peer, item in peers.items()]
    except (OSError, ValueError, RuntimeError) as error:
        entry["view_status"]["neighbors"] = "UNOBSERVED"
        entry["neighbors"] = []
        errors.append(str(error))
        peers = {}
    try:
        raw = capture(socket_path, "show bgp ipv4 unicast json", output / "rib.json")
        entry["rib"] = route_table(raw, "rib", None)
        entry["rib_observed_at"] = time.time()
        if any("selection" in probe for probe in materialized["injection"]["probes"]):
            default_local_pref = raw.get("defaultLocPrf")
            if type(default_local_pref) is not int:
                raise ValueError("selection observation has no integer defaultLocPrf")
            entry["rib_default_local_pref"] = default_local_pref
    except (OSError, ValueError, RuntimeError) as error:
        entry["view_status"]["rib"] = "UNOBSERVED"
        entry["rib"] = {}
        errors.append(str(error))
    for binding in router_bindings(materialized, node):
        peer = binding["remote"]["ip"]
        entry["adj_in"][peer] = {}
        entry["adj_out"][peer] = {}
        for table, option in (("adj_in", "received-routes"),
                              ("adj_out", "advertised-routes"),
                              ("filtered", "filtered-routes")):
            try:
                raw = capture(socket_path, "show ip bgp neighbors %s %s json" % (peer, option),
                              output / (table + "." + peer + ".json"))
                if table == "filtered":
                    filtered = route_table(raw, table, peer)
                    filtered_prefixes = set(filtered)
                    received = entry["adj_in"][peer]
                    for prefix, paths in received.items():
                        for path in paths:
                            path["filtered"] = prefix in filtered_prefixes
                else:
                    entry[table][peer] = route_table(raw, table, peer)
                    if table == "adj_in" and entry["adj_in"][peer]:
                        for paths in entry["adj_in"][peer].values():
                            for path in paths:
                                path["filtered"] = False
            except (OSError, ValueError, RuntimeError) as error:
                if table != "filtered":
                    entry["view_status"][table] = "UNOBSERVED"
                    errors.append(str(error))
                else:
                    for paths in entry["adj_in"][peer].values():
                        for path in paths:
                            path["filtered"] = None
                    errors.append(str(error))
    if any(feature["type"] == "path_attribute_withdraw" for feature in materialized["features"]):
        try:
            config = query(socket_path, "show running-config", enable=True)
            (output / "path-attribute-running-config.txt").write_text(config, encoding="utf-8")
            observed = {}
            for binding in router_bindings(materialized, node):
                peer = binding["remote"]["ip"]
                prefix = " neighbor %s path-attribute treat-as-withdraw " % peer
                attributes = path_attribute_configuration(config, peer)
                if attributes:
                    observed[peer] = attributes
            entry["path_attribute_config"] = observed
        except (OSError, ValueError, RuntimeError) as error:
            entry["path_attribute_config"] = {}
            errors.append(str(error))
    return entry, errors


def collect_observation(materialized, runtime, phase, output, wire=None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    nodes = {}
    errors = []
    evidence = []
    for node in materialized["topology"]["nodes"]:
        if node["kind"] != "router":
            continue
        entry, node_errors = collect_node(materialized, runtime, node["id"], output / node["id"])
        entry["name"] = node["id"]
        entry["observed_at"] = time.time()
        nodes[node["id"]] = entry
        errors.extend("%s: %s" % (node["id"], error) for error in node_errors)
    for path in output.rglob("*.json"):
        evidence.append(str(path))
    for path in output.rglob("path-attribute-running-config.txt"):
        evidence.append(str(path))
    collection = {"status": "COMPLETE" if not errors else "INCOMPLETE",
                  "stable": False, "phase": phase, "errors": errors,
                  "observed_at": time.time()}
    if wire is not None:
        collection["wire"] = wire
    return {
        "schema_version": SCHEMA,
        "experiment_sha256": materialized["experiment_sha256"],
        "evidence_refs": evidence,
        "collection": collection,
        "nodes": nodes,
    }


def collect_stable(materialized, runtime, phase, output, probe, wire=None,
                   attempts=None, settle_seconds=None):
    attempts = OBSERVER_PROFILE["max_attempts"] if attempts is None else attempts
    settle_seconds = OBSERVER_PROFILE["settle_seconds"] if settle_seconds is None else settle_seconds
    output = Path(output)
    last = None
    for attempt in range(1, attempts + 1):
        current = collect_observation(materialized, runtime, phase,
                                      output / ("attempt-%02d" % attempt), wire)
        if last is not None and semantic_sha256(canonical_nodes(last)) == \
                semantic_sha256(canonical_nodes(current)):
            if current["collection"]["status"] == "COMPLETE" and last["collection"]["status"] == "COMPLETE":
                current["collection"]["stable"] = True
                current["collection"]["wire"] = wire if wire is not None else current["collection"].get("wire")
                if wire is None:
                    current["collection"].pop("wire", None)
                current["evidence_refs"] = sorted(set(last["evidence_refs"] + current["evidence_refs"]))
                write_json(output / (phase + ".json"), current)
                return current
        last = current
        time.sleep(settle_seconds)
    if last is not None:
        last["collection"]["status"] = "INCOMPLETE"
        last["collection"]["errors"] = list(last["collection"]["errors"]) + [
            "observation did not stabilize"]
        write_json(output / (phase + ".json"), last)
        return last
    raise RuntimeError("no observation was collected")


def canonical_nodes(observation, include_sessions=True):
    nodes = copy.deepcopy(observation["nodes"])
    for node in nodes.values():
        node.pop("name", None)
        node.pop("observed_at", None)
        node.pop("rib_observed_at", None)
        if not include_sessions:
            node["neighbors"] = []
        for table_name in ("rib", "adj_in", "adj_out"):
            tables = [node[table_name]] if table_name == "rib" else list(node[table_name].values())
            for table in tables:
                for paths in table.values():
                    for path in paths:
                        path.pop("raw", None)
    return nodes
