import json
from pathlib import Path
import re
import time

from .errors import ExperimentError
from .frr_observer import capture, collect_stable, path_from_raw
from .jsonutil import read_json, write_json
from .vty import configure, query


def read_list(text, list_id):
    entries = re.findall(r"^bgp community-list standard %s (?:seq \d+ )?permit (\d+:\d+)$" %
                         re.escape(list_id), text, re.MULTILINE)
    if not entries or len(entries) != len(set(entries)):
        raise ExperimentError("effective community-list is missing or duplicated")
    return sorted(entries)


def path_communities(node, prefix, source=None):
    paths = node["rib"].get(prefix, [])
    if source is not None:
        paths = [path for path in paths if path.get("peer") == source]
    if len(paths) != 1 or not isinstance(paths[0].get("communities"), list):
        raise ExperimentError("community path is missing or ambiguous")
    return sorted(paths[0]["communities"])


def detail_communities(socket, command, output, prefix, peer, expected_peer=None):
    raw = capture(socket, command, output)
    candidates = raw.get("paths", [])
    if "advertisedRoutes" in raw:
        candidates = raw["advertisedRoutes"].get(prefix, [])
        if isinstance(candidates, dict):
            candidates = candidates.get("paths", [])
    if not isinstance(candidates, list) or len(candidates) != 1:
        raise ExperimentError("community detail does not contain one attributable path")
    path = path_from_raw(prefix, candidates[0], "detail", peer)
    if path["peer"] != (expected_peer or peer) or not isinstance(path["communities"], list):
        raise ExperimentError("community detail path identity differs")
    return sorted(path["communities"])


def community_wire_states(messages, prefix):
    states = []
    for message in messages:
        from .fuzzer import parse_ipv4_nlri, parse_malformed_update
        decoded = parse_malformed_update(message)
        if not decoded["complete"] or decoded["errors"]:
            raise ExperimentError("community export UPDATE is not complete")
        if prefix in parse_ipv4_nlri(bytes.fromhex(decoded["withdrawn_hex"])):
            raise ExperimentError("community evidence includes an intervening withdrawal")
        if prefix not in parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])):
            continue
        attributes = [attribute for attribute in decoded["attributes"] if attribute["type"] == 8]
        if len(attributes) != 1:
            raise ExperimentError("community export requires exactly one COMMUNITY attribute")
        value = bytes.fromhex(attributes[0]["value"])
        if len(value) % 4:
            raise ExperimentError("COMMUNITY length is not a multiple of four")
        states.append(sorted("%d:%d" % (int.from_bytes(value[index:index + 2], "big"),
                                       int.from_bytes(value[index + 2:index + 4], "big"))
                             for index in range(0, len(value), 4)))
    return states


def community_update_rule(materialized, binding, after, export_messages, probe_id):
    result = {"rule": "R3/R5:COMMUNITY_LIST_REFERENCE_UPDATE",
              "source": "effective community-list and route-map readback"}
    if after.get("experiment_sha256") != materialized.get("experiment_sha256") or \
            after.get("collection", {}).get("status") != "COMPLETE" or \
            not after.get("collection", {}).get("stable") or \
            after.get("collection", {}).get("wire", {}).get("update_confirmed") is not True:
        return dict(result, status="INCOMPLETE", reason="community update observation is incomplete")
    try:
        update = after["policy_update"]
        if update.get("status") != "COMPLETE":
            raise ExperimentError("community-list update evidence is incomplete")
        seed = next(item for item in binding["seeds"] if item["id"] == probe_id)
        prefix = seed["prefix"]
        dut = materialized["injection"]["dut"]
        initial = update["initial_entries"]
        expected = update["updated_entries"]
        if not isinstance(initial, list) or not isinstance(expected, list) or initial == expected or \
                not set(initial).issubset(expected):
            raise ExperimentError("community-list update evidence is not an additive change")
        before_path = update["pre_update_path"]
        if before_path != initial:
            return dict(result, status="INCOMPLETE", reason="initial policy output differs from the list")
        rules = update["route_map"].get("rules", [])
        clause = "comm-list-replace " + update["list"] + " replace"
        if len([rule for rule in rules if clause in rule.get("setClauses", [])]) != 1:
            raise ExperimentError("effective set comm-list reference is missing or duplicated")
        actual = update["post_import_path"]
        result.update(prefix=prefix, list=update["list"], initial=initial,
                      expected=expected, actual_import=actual,
                      trigger_route_map=update["trigger_route_map"])
        wire = community_wire_states(export_messages, prefix)
        if not wire or wire[0] != initial:
            raise ExperimentError("initial export community evidence is missing or incorrect")
        actual_wire = wire[-1]
        export_peer = update["export_peer"]
        actual_adj_out = update["post_adj_out_path"]
        downstream = update["post_downstream_path"]
        if any(not isinstance(value, list) or value != sorted(value)
               for value in (actual, actual_adj_out, downstream)):
            raise ExperimentError("community detail views are not complete normalized lists")
        result.update(actual_adj_out=actual_adj_out, actual_export=actual_wire,
                      actual_downstream=downstream)
        if any(value != expected for value in (actual, actual_adj_out, actual_wire, downstream)):
            return dict(result, status="CONSTRAINT_VIOLATION", code="STALE_POLICY_SET_REFERENCE",
                        expected=expected,
                        actual={"rib": actual, "adj_out": actual_adj_out,
                                "wire": actual_wire, "downstream": downstream})
    except (ExperimentError, KeyError, TypeError, ValueError, StopIteration) as error:
        return dict(result, status="INCOMPLETE", reason=str(error))
    return dict(result, status="NO_VIOLATION")


def observe_community_update(compiled, runtime, probe_id, output, wire_path):
    compiled = Path(compiled).resolve()
    runtime = Path(runtime).resolve()
    output = Path(output).resolve()
    materialized = read_json(compiled / "materialized.json")
    features = [feature for feature in materialized["features"]
                if feature["type"] == "community_list_update" and
                any(probe["id"] == probe_id for probe in feature["probes"])]
    if len(features) != 1:
        raise ExperimentError("expected one community-list update feature for " + probe_id)
    feature = features[0]
    wire = read_json(wire_path)
    before = collect_stable(materialized, runtime, "after-pre-list-update",
                            output / "pre-update", probe_id, wire=wire)
    if before["collection"]["status"] != "COMPLETE" or not before["collection"]["stable"]:
        raise ExperimentError("community-list pre-update observation is not stable")
    dut = materialized["injection"]["dut"]
    socket = runtime / dut / "bgpd.vty"
    bgp_socket = socket
    initial_running = query(bgp_socket, "show running-config", enable=True)
    (output / "before-running-config.txt").write_text(initial_running, encoding="utf-8")
    initial_entries = read_list(initial_running, feature["list"])
    prefix = next(probe["prefix"] for probe in materialized["injection"]["probes"]
                  if probe["id"] == probe_id)
    source_ip = read_json(compiled / "fuzzer-binding.json")["transport"]["source_ip"]
    initial_path = detail_communities(
        bgp_socket, "show bgp ipv4 unicast %s json" % prefix,
        output / "pre-update" / "community-rib-detail.json", prefix, source_ip)
    policy = next(policy for policy in materialized["topology"]["policies"]
                  if policy["node"] == dut and policy["direction"] == "import" and
                  any(statement.get("set", {}).get("community_list_replace", {}).get("list") ==
                      feature["list"] for statement in policy["statements"]))
    initial_map = capture(bgp_socket, "show route-map %s json" % policy["id"],
                          output / "before-route-map.json")
    expected_clause = "comm-list-replace " + feature["list"] + " replace"
    rule = next(rule for policy_map in initial_map.values() for rule in policy_map["rules"]
                if expected_clause in rule.get("setClauses", []))
    commands = ["configure terminal"]
    commands += ["bgp community-list standard %s permit %s" % (feature["list"], entry)
                 for entry in feature["updated"] if entry not in initial_entries]
    if feature.get("trigger_route_map", False):
        commands += ["route-map %s permit %d" % (policy["id"], rule["sequenceNumber"]),
                     "set metric 0"]
    commands.append("end")
    responses = configure(socket, commands)
    after_running = query(bgp_socket, "show running-config", enable=True)
    (output / "after-running-config.txt").write_text(after_running, encoding="utf-8")
    updated_entries = read_list(after_running, feature["list"])
    route_map = capture(bgp_socket, "show route-map %s json" % policy["id"],
                        output / "after-route-map.json")
    time.sleep(6)
    after = collect_stable(materialized, runtime, "after", output, probe_id, wire=wire)
    export_session = next(session for session in materialized["topology"]["sessions"]
                          if session["id"] != materialized["injection"]["session"] and
                          dut in (session["left"], session["right"]))
    export_side = "left" if export_session["left"] == dut else "right"
    other_side = "right" if export_side == "left" else "left"
    export_peer = export_session[other_side + "_endpoint"]["ip"]
    downstream_node = export_session[other_side]
    detail_files = {
        "import": output / "after-import-detail.json",
        "adj_out": output / "after-adj-out-detail.json",
        "downstream": output / "after-downstream-detail.json",
    }
    post_import = detail_communities(
        bgp_socket, "show bgp ipv4 unicast %s json" % prefix,
        detail_files["import"], prefix, source_ip)
    post_adj_out = detail_communities(
        bgp_socket, "show ip bgp neighbors %s advertised-routes %s json" % (export_peer, prefix),
        detail_files["adj_out"], prefix, export_peer, expected_peer=source_ip)
    post_downstream = detail_communities(
        runtime / downstream_node / "bgpd.vty", "show bgp ipv4 unicast %s json" % prefix,
        detail_files["downstream"], prefix, export_session[export_side + "_endpoint"]["ip"])
    after["policy_update"] = {
        "status": "COMPLETE", "list": feature["list"], "commands": commands,
        "responses": responses, "initial_entries": initial_entries,
        "updated_entries": updated_entries, "pre_update_path": initial_path,
        "post_import_path": post_import, "post_adj_out_path": post_adj_out,
        "post_downstream_path": post_downstream,
        "detail_files": {key: str(value) for key, value in detail_files.items()},
        "route_map": route_map[policy["id"]], "trigger_route_map": feature.get("trigger_route_map", False),
        "export_peer": export_session[other_side + "_endpoint"]["ip"],
        "downstream_node": export_session[other_side],
        "settle_seconds": 6,
        "pre_update_observation": str(output / "pre-update" / "after-pre-list-update.json"),
    }
    write_json(output / "after.json", after)
    return after
