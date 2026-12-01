import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import traceback

from bgptopofuzz.aggregate_oracle import (
    aggregate_community_rule, contributor_union as current_contributor_union,
)
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.frr_effective import route_map_check
from bgptopofuzz.frr_observer import path_from_raw, route_table
from bgptopofuzz.fuzzer import make_withdraw, parse_open
from bgptopofuzz.frr_runtime import binary_metadata, run_script, wait_for_sessions, write_plan
from bgptopofuzz.jsonutil import write_json
from bgptopofuzz.runner import pcap_rows, start_capture, stop_group
from bgptopofuzz.vty import execute, query


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_event(path, text):
    temporary = Path(str(path) + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def vty_config(socket_path, commands):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(str(socket_path))
    replies = []
    try:
        for command in ["enable", *commands]:
            response = execute(client, command)
            status = response[-1]
            replies.append({"command": command, "status": status,
                            "response": response[:-4].decode("utf-8", "replace")})
            if status > 1:
                raise ExperimentError("VTY configuration failed: " + command)
    finally:
        client.close()
    return replies


def aggregate_path(snapshot, prefix):
    paths = snapshot["aggregate_detail"].get("paths", [])
    if len(paths) != 1 or not isinstance(paths[0], dict):
        raise ExperimentError("aggregate requires exactly one observed path")
    path = path_from_raw(prefix, paths[0], "rib", None)
    if path["valid"] is not True or path["raw"].get("local") is not True or \
            path["raw"].get("aggregated") is not True or \
            path["raw"].get("aggregatorAs") != snapshot["dut_as"] or \
            path["raw"].get("aggregatorId") != snapshot["dut_router_id"]:
        raise ExperimentError("the DUT path is not the expected valid locally originated aggregate")
    return path


def aggregate_metric(snapshot, prefix):
    return aggregate_path(snapshot, prefix)["raw"].get("metric")


def aggregate_communities(snapshot, prefix):
    return set(aggregate_path(snapshot, prefix)["communities"])


def contributor_communities(snapshot, prefix):
    paths = snapshot["contributor_details"][prefix].get("paths", [])
    if len(paths) != 1 or not isinstance(paths[0], dict):
        raise ExperimentError("contributor has no unique RIB path: " + prefix)
    path = path_from_raw(prefix, paths[0], "rib", None)
    if path["peer"] != snapshot["injection_peer"]:
        raise ExperimentError("contributor peer differs from the injection peer")
    if path["valid"] is not True or path["raw"].get("local") is True or \
            path["raw"].get("aggregated") is True or any(
                path["raw"].get(field) is True for field in ("history", "damped", "removed")):
        raise ExperimentError("contributor is not a valid usable external input path")
    communities = path["communities"]
    if not isinstance(communities, list) or any(not isinstance(item, str) for item in communities):
        raise ExperimentError("contributor community representation is not observable")
    return set(communities)


def rib_paths(materialized, snapshot):
    aggregate = next(probe["prefix"] for probe in materialized["injection"]["probes"]
                     if probe["id"] == "P-AGG")
    network = ipaddress.ip_network(aggregate)
    table = route_table(snapshot["dut_rib"], "rib", None)
    result = []
    for prefix, paths in table.items():
        if prefix == aggregate or not ipaddress.ip_network(prefix).subnet_of(network):
            result.extend(paths)
            continue
        detail = snapshot["contributor_details"].get(prefix)
        if not isinstance(detail, dict) or not isinstance(detail.get("paths"), list):
            raise ExperimentError("contributor per-prefix detail is missing: " + prefix)
        result.extend(path_from_raw(prefix, original, "rib", snapshot["injection_peer"])
                      for original in detail["paths"])
    return result


def contributor_union(materialized, snapshot):
    aggregate = next(probe for probe in materialized["injection"]["probes"] if probe["id"] == "P-AGG")
    return current_contributor_union(materialized, aggregate["prefix"], rib_paths(materialized, snapshot))


def aggregate_snapshot_rule(materialized, initial, withdrawn, aggregate, export=None):
    observation = {"initial_rib": rib_paths(materialized, initial),
                   "current_rib": rib_paths(materialized, withdrawn),
                   "dut": aggregate_path(withdrawn, aggregate),
                   "downstream": downstream_path(withdrawn, aggregate)}
    if export is not None:
        observation["export"] = {"prefix": aggregate, "communities": export}
    return aggregate_community_rule(materialized, aggregate, observation)


def aggregate_signature(snapshot, prefix):
    path = aggregate_path(snapshot, prefix)
    return {"prefix": path["prefix"], "peer": path["peer"], "path_id": path["path_id"],
            "as_path": path["as_path"], "communities": sorted(path["communities"]),
            "metric": path["med"], "valid": path["valid"], "best": path["best"]}


def downstream_path(snapshot, prefix):
    paths = snapshot["downstream_aggregate_detail"].get("paths", [])
    if not isinstance(paths, list) or len(paths) != 1 or not isinstance(paths[0], dict):
        raise ExperimentError("downstream has no unique aggregate path")
    path = path_from_raw(prefix, paths[0], "rib", None)
    if path["valid"] is not True or path["peer"] != snapshot["downstream_peer"]:
        raise ExperimentError("downstream aggregate is not a valid path from the expected DUT peer")
    return path


def downstream_communities(snapshot, prefix):
    communities = downstream_path(snapshot, prefix)["communities"]
    if not isinstance(communities, list) or any(not isinstance(item, str) for item in communities):
        raise ExperimentError("downstream community representation is not observable")
    return set(communities)


def route_map_has_metric(snapshot, metric):
    if set(snapshot["route_map"]) != {"AGG"}:
        return False
    rules = snapshot["route_map"]["AGG"].get("rules", [])
    return len(rules) == 1 and rules[0].get("sequenceNumber") == 10 and \
        rules[0].get("type") == "permit" and rules[0].get("matchClauses") == [] and \
        rules[0].get("setClauses") == ["metric %d" % metric] and \
        snapshot["route_map"]["AGG"].get("processedChange") is False


def session_identities(raw):
    if not isinstance(raw.get("peers"), dict):
        raise ExperimentError("BGP summary has no peers object")
    result = {}
    for peer, item in raw["peers"].items():
        if not isinstance(item, dict):
            raise ExperimentError("BGP summary peer is not an object")
        result[peer] = {key: item.get(key) for key in (
            "state", "bgpState", "remoteAs", "connectionsEstablished", "peerUptimeEstablishedEpoch")}
    return result


def sessions_established(snapshot):
    states = session_identities(snapshot["dut_summary"])
    expected = {snapshot["injection_peer"], snapshot["dut_downstream_peer"]}
    if set(states) != expected or any("established" not in str(item["state"]).lower()
                                     for item in states.values()):
        return False
    downstream = session_identities(snapshot["downstream_summary"])
    return set(downstream) == {snapshot["downstream_peer"]} and \
        "established" in str(downstream[snapshot["downstream_peer"]]["state"]).lower()


def capture_phase(materialized, runtime, output, aggregate):
    output.mkdir(parents=True, exist_ok=True)
    injection = materialized["injection"]
    dut = injection["dut"]
    sessions = materialized["topology"]["sessions"]
    downstream_session = next(session for session in sessions
                              if session["id"] != injection["session"] and dut in
                              (session["left"], session["right"]))
    downstream = downstream_session["right"] if downstream_session["left"] == dut \
        else downstream_session["left"]
    dut_node = next(node for node in materialized["topology"]["nodes"] if node["id"] == dut)
    dut_side = "left" if downstream_session["left"] == dut else "right"
    other_side = "right" if dut_side == "left" else "left"
    result = {"dut_as": dut_node["as"], "dut_router_id": dut_node["router_id"],
              "downstream_peer": downstream_session[dut_side + "_endpoint"]["ip"],
              "dut_downstream_peer": downstream_session[other_side + "_endpoint"]["ip"]}
    export_policy = next(policy for policy in materialized["topology"]["policies"]
                         if policy["node"] == dut and policy["session"] == downstream_session["id"] and
                         policy["direction"] == "export")
    for node in (dut, downstream):
        socket_path = runtime / node / "bgpd.vty"
        for name, command in (
                ("running-config", "show running-config"),
                ("summary", "show bgp ipv4 unicast summary json"),
                ("rib", "show bgp ipv4 unicast json")):
            text = query(socket_path, command, enable=True)
            (output / (node + "-" + name + ".txt")).write_text(text, encoding="utf-8")
            role = "dut" if node == dut else "downstream"
            parsed = json.loads(text) if name != "running-config" else text
            if name == "rib":
                route_table(parsed, "rib", None)
            result[role + "_" + name] = parsed
    socket_path = runtime / dut / "bgpd.vty"
    for name, command in (
            ("route-map", "show route-map AGG json"),
            ("aggregate-detail", "show bgp ipv4 unicast " + aggregate + " json")):
        text = query(socket_path, command, enable=True)
        (output / (name + ".txt")).write_text(text, encoding="utf-8")
        result[name.replace("-", "_")] = json.loads(text)
    injection_session = next(session for session in sessions
                             if session["id"] == injection["session"])
    speaker_side = "left" if injection_session["left"] == injection["speaker"] else "right"
    result["injection_peer"] = injection_session[speaker_side + "_endpoint"]["ip"]
    result["contributor_details"] = {}
    for probe in materialized["injection"]["probes"]:
        if probe["id"] == "P-AGG":
            continue
        text = query(socket_path, "show bgp ipv4 unicast " + probe["prefix"] + " json",
                     enable=True)
        filename = "contributor-" + probe["id"] + ".txt"
        (output / filename).write_text(text, encoding="utf-8")
        result["contributor_details"][probe["prefix"]] = json.loads(text)
    downstream_socket = runtime / downstream / "bgpd.vty"
    text = query(downstream_socket, "show bgp ipv4 unicast " + aggregate + " json",
                 enable=True)
    (output / "downstream-aggregate-detail.txt").write_text(text, encoding="utf-8")
    result["downstream_aggregate_detail"] = json.loads(text)
    text = query(socket_path, "show route-map %s json" % export_policy["id"], enable=True)
    (output / "export-route-map.txt").write_text(text, encoding="utf-8")
    result["export_policy_check"] = route_map_check(export_policy, text)
    return result


def config_matches(snapshot, aggregate, metric, has_route_map=True):
    lines = {line.strip() for line in snapshot["dut_running-config"].splitlines()}
    suffix = "route-map AGG" if has_route_map else ""
    aggregate_configured = ("aggregate-address %s as-set %s" % (aggregate, suffix)).strip() in lines
    if has_route_map:
        return "route-map AGG permit 10" in lines and aggregate_configured and \
            route_map_has_metric(snapshot, metric)
    return metric is None and aggregate_configured and \
        "aggregate-address %s as-set route-map" % aggregate not in lines


def route_present(snapshot, prefix):
    return prefix in route_table(snapshot["dut_rib"], "rib", None)


def stable_after(materialized, runtime, output, aggregate, predicate):
    deadline = time.monotonic() + 15
    last = None
    sample = 0
    while time.monotonic() < deadline:
        current = capture_phase(materialized, runtime,
                                output / ("sample-%03d" % sample), aggregate)
        trace = {"sample": sample, "keys": sorted(current),
                 "epoch": time.time(), "has_previous": last is not None}
        sample += 1
        try:
            satisfied = predicate(current) and current["export_policy_check"]["status"] == "SATISFIED"
        except (ExperimentError, KeyError, ValueError) as error:
            satisfied = False
            trace["error"] = str(error)
            trace["traceback"] = traceback.format_exc()
        trace["satisfied"] = satisfied
        comparisons = {}
        if satisfied and last is not None:
            comparisons = {
                "same_aggregate": aggregate_signature(current, aggregate) == aggregate_signature(last, aggregate),
                "same_dut_rib": current["dut_rib"] == last["dut_rib"],
                "same_downstream_rib": current["downstream_rib"] == last["downstream_rib"],
                "same_contributors": current["contributor_details"] == last["contributor_details"],
                "same_downstream_path": downstream_path(current, aggregate)["raw"] ==
                                        downstream_path(last, aggregate)["raw"],
                "same_sessions": all(session_identities(current[role]) == session_identities(last[role])
                                     for role in ("dut_summary", "downstream_summary")),
                "same_config": all(current[key] == last[key] for key in
                                   ("dut_running-config", "downstream_running-config", "export_policy_check")),
            }
        trace.update(comparisons)
        with (output / "stability.jsonl").open("a", encoding="utf-8") as history:
            history.write(json.dumps(trace, sort_keys=True) + "\n")
        if not satisfied:
            last = None
        elif comparisons and all(comparisons.values()):
            return current
        else:
            last = current
        time.sleep(0.2)
    raise ExperimentError("phase did not reach a complete stable state")


def reassembled_bgp(pcap, source, target):
    fields = ["frame.number", "tcp.stream", "tcp.seq", "ip.src", "ip.dst", "tcp.payload"]
    command = ["tshark", "-r", str(pcap), "-Y", "tcp", "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    text = subprocess.check_output(command, text=True, timeout=30)
    segments = []
    for line in text.splitlines():
        values = line.split("\t")
        values += [""] * (len(fields) - len(values))
        row = dict(zip(fields, values))
        if row["ip.src"] != source or row["ip.dst"] != target or not row["tcp.payload"]:
            continue
        segments.append((int(row["tcp.seq"]), int(row["frame.number"]),
                         bytes.fromhex(row["tcp.payload"].replace(":", "")), row["tcp.stream"]))
    if len({item[3] for item in segments}) != 1:
        raise ExperimentError("expected exactly one injection TCP stream")
    segments.sort()
    data = bytearray()
    base = None
    for sequence, _, payload, _ in segments:
        if base is None:
            base = sequence
        offset = sequence - base
        if offset > len(data):
            raise ExperimentError("TCP stream has a sequence gap")
        overlap = min(len(payload), len(data) - offset)
        if overlap > 0 and data[offset:offset + overlap] != payload[:overlap]:
            raise ExperimentError("conflicting TCP retransmission")
        data.extend(payload[overlap:])
    messages = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 19 or data[offset:offset + 16] != b"\xff" * 16:
            raise ExperimentError("reassembled stream has an incomplete BGP header")
        length = int.from_bytes(data[offset + 16:offset + 18], "big")
        if length < 19 or offset + length > len(data):
            raise ExperimentError("reassembled stream has an incomplete BGP message")
        messages.append(bytes(data[offset:offset + length]))
        offset += length
    return {"messages": messages, "stream": segments[0][3]}


def validate_wire(pcap, binding, expected, ready):
    source = binding["transport"]["source_ip"]
    target = binding["transport"]["target_ip"]
    speaker_flow = reassembled_bgp(pcap, source, target)
    peer_flow = reassembled_bgp(pcap, target, source)
    actual = speaker_flow["messages"]
    peer = peer_flow["messages"]
    peer_open = parse_open(bytes.fromhex(ready["peer_open_hex"]))
    peer_valid = peer_open["my_as"] == binding["dut"]["as"] and \
        peer_open["bgp_identifier"] == binding["dut"]["router_id"]
    handshake_valid = speaker_flow["stream"] == peer_flow["stream"] and len(peer) >= 2 and \
        peer[0] == bytes.fromhex(ready["peer_open_hex"]) and \
        peer[1] == bytes.fromhex(ready["peer_keepalive_hex"]) and peer_valid
    return {
        "update_confirmed": actual == expected and handshake_valid,
        "same_stream_and_bidirectional_handshake": handshake_valid,
        "expected_sha256": [hashlib.sha256(packet).hexdigest() for packet in expected],
        "actual_sha256": [hashlib.sha256(packet).hexdigest() for packet in actual],
        "peer_sha256": [hashlib.sha256(packet).hexdigest() for packet in peer],
        "pcap_sha256": hashlib.sha256(Path(pcap).read_bytes()).hexdigest(),
        "rows": pcap_rows(pcap),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("compiled")
    parser.add_argument("projection_a")
    parser.add_argument("projection_b")
    parser.add_argument("frr_root")
    parser.add_argument("output")
    parser.add_argument("--rescan", action="store_true")
    parser.add_argument("--no-route-map", action="store_true")
    parser.add_argument("--startup-settle", type=float, default=10.0)
    args = parser.parse_args()
    if args.rescan and args.no_route_map:
        raise ExperimentError("a route-map rescan requires an aggregate route-map")
    if args.startup_settle < 0:
        raise ExperimentError("startup settle cannot be negative")
    compiled = Path(args.compiled).resolve()
    output = Path(args.output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty")
    output.mkdir(parents=True)
    materialized = read_json(compiled / "materialized.json")
    binding = read_json(compiled / "fuzzer-binding.json")
    probes = {item["id"]: item for item in materialized["injection"]["probes"]}
    aggregate = probes["P-AGG"]["prefix"]
    runtime = output / "runtime"
    plan = output / "plan"
    speaker_workdir = output / "speaker"
    speaker_workdir.mkdir()
    wire_a = read_json(Path(args.projection_a) / "seeds/P-A/wire.json")
    wire_b = read_json(Path(args.projection_b) / "seeds/P-B/wire.json")
    withdraw_nlri = bytes.fromhex(wire_a["packets"][2]["update"]["nlri_hex"])
    withdraw = make_withdraw(withdraw_nlri)
    expected_wire = [bytes.fromhex(wire_a["packets"][index]["hex"]) for index in (0, 1, 2)] + [
        bytes.fromhex(wire_b["packets"][2]["hex"]), withdraw]
    record = {"schema_version": "bgptopofuzz.aggregate-diagnostic/v2", "rescan": args.rescan,
              "has_aggregate_route_map": not args.no_route_map,
              "stack": binary_metadata(Path(args.frr_root).resolve()), "evidence": []}
    write_json(output / "execution-command.json", {
        "command": [sys.executable, *sys.argv], "cwd": str(Path.cwd()), "pid": os.getpid()})
    captures = []
    speaker = None
    try:
        write_plan(compiled, materialized, output)
        run_script("up", plan, runtime, Path(args.frr_root).resolve())
        _, session_checks = wait_for_sessions(materialized, output, output)
        record["session_checks"] = session_checks
        if any(item["status"] != "SATISFIED" for item in session_checks):
            raise ExperimentError("router-router session is not Established")
        dut = materialized["injection"]["dut"]
        dut_as = next(node["as"] for node in materialized["topology"]["nodes"] if node["id"] == dut)
        downstream_session = next(session for session in materialized["topology"]["sessions"]
                                  if session["id"] != materialized["injection"]["session"] and
                                  dut in (session["left"], session["right"]))
        downstream_peer = downstream_session["right_endpoint"]["ip"] \
            if downstream_session["left"] == dut else downstream_session["left_endpoint"]["ip"]
        route_map_commands = [] if args.no_route_map else ["route-map AGG permit 10", "set metric 100"]
        aggregate_suffix = "" if args.no_route_map else " route-map AGG"
        initial_commands = ["debug bgp updates", "debug bgp neighbor-events", "debug bgp zebra",
                            "configure terminal", "log stdout debugging", *route_map_commands,
                            "router bgp %d" % dut_as, "no bgp reject-as-sets",
                            "address-family ipv4 unicast",
                            "aggregate-address %s as-set%s" % (aggregate, aggregate_suffix),
                            "neighbor %s send-community" % downstream_peer, "end"]
        record["initial_config"] = vty_config(runtime / dut / "bgpd.vty", initial_commands)
        if any("Ignoring as-set" in reply["response"] for reply in record["initial_config"]):
            raise ExperimentError("FRR ignored the requested as-set aggregate")
        injection_interface = next(endpoint["interface"] for link in materialized["topology"]["links"]
                                   if link["id"] == next(session["link"] for session in
                                                         materialized["topology"]["sessions"]
                                                         if session["id"] == materialized["injection"]["session"])
                                   for endpoint in link["endpoints"]
                                   if endpoint["node"] == materialized["injection"]["speaker"])
        export_interface = next(endpoint["interface"] for link in materialized["topology"]["links"]
                                if link["id"] == downstream_session["link"]
                                for endpoint in link["endpoints"] if endpoint["node"] == dut)
        captures.append(start_capture(runtime, materialized["injection"]["speaker"],
                                      injection_interface, output / "injection.pcap"))
        captures.append(start_capture(runtime, dut, export_interface, output / "export.pcap"))
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[3])
        speaker_pid_file = runtime / (materialized["injection"]["speaker"] + ".pid")
        speaker_command = ["nsenter", "-t", str(int(speaker_pid_file.read_text().strip())),
                           "-U", "-n", "--preserve-credentials", sys.executable,
                           str(Path(__file__).with_name("speaker.py").resolve()),
                           "--binding", str(compiled / "fuzzer-binding.json"),
                           "--wire-a", str(Path(args.projection_a).resolve() / "seeds/P-A/wire.json"),
                           "--wire-b", str(Path(args.projection_b).resolve() / "seeds/P-B/wire.json"),
                           "--workdir", str(speaker_workdir)]
        record["speaker_command"] = speaker_command
        record["startup_quiesce"] = {"seconds": args.startup_settle, "epoch_before": time.time()}
        time.sleep(args.startup_settle)
        record["startup_quiesce"]["epoch_after"] = time.time()
        if not args.no_route_map and args.startup_settle:
            log_text = (runtime / dut / "bgpd.log").read_text(encoding="utf-8")
            event = "Processing route_map AGG(IPv4:unicast) update on aggregate-address route"
            record["startup_quiesce"]["aggregate_processed_before_injection"] = event in log_text
            if not record["startup_quiesce"]["aggregate_processed_before_injection"]:
                raise ExperimentError("the initial aggregate route-map processing was not observed")
        record["speaker_started_epoch"] = time.time()
        speaker_log = (output / "speaker.log").open("w", encoding="utf-8")
        speaker = subprocess.Popen(speaker_command, cwd=output, env=environment,
                                   stdout=speaker_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while not (speaker_workdir / "ready.json").exists() and speaker.poll() is None \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        if not (speaker_workdir / "ready.json").exists():
            raise ExperimentError("speaker did not establish and publish both contributors")
        record["speaker_ready"] = read_json(speaker_workdir / "ready.json")
        initial = stable_after(materialized, runtime, output / "initial", aggregate,
                               lambda state: sessions_established(state) and
                               config_matches(state, aggregate, None if args.no_route_map else 100,
                                              not args.no_route_map) and
                               all(route_present(state, probes[probe_id]["prefix"])
                                   for probe_id in ("P-A", "P-B")) and
                               aggregate_communities(state, aggregate) ==
                               contributor_union(materialized, state) and
                               downstream_communities(state, aggregate) ==
                               contributor_union(materialized, state))
        record["initial_contributor_communities"] = {
            probe_id: sorted(contributor_communities(initial, probes[probe_id]["prefix"]))
            for probe_id in ("P-A", "P-B")}
        initial_union = sorted(contributor_union(materialized, initial))
        write_json(output / "initial-observation.json", initial)
        write_json(output / "initial-summary.json", {
            "communities": initial_union, "metric": aggregate_metric(initial, aggregate)})
        if args.rescan:
            record["rescan_config"] = vty_config(runtime / dut / "bgpd.vty", [
                "configure terminal", "route-map AGG permit 10", "set metric 200", "end"])
            rescanned = stable_after(materialized, runtime, output / "rescan", aggregate,
                                     lambda state: sessions_established(state) and
                                     config_matches(state, aggregate, 200) and
                                     aggregate_metric(state, aggregate) == 200 and
                                     aggregate_communities(state, aggregate) ==
                                     contributor_union(materialized, state) and
                                     downstream_communities(state, aggregate) ==
                                     contributor_union(materialized, state))
            write_json(output / "rescan-observation.json", rescanned)
            record["rescan_summary"] = {"metric": aggregate_metric(rescanned, aggregate),
                                        "communities": sorted(contributor_union(materialized, rescanned))}
        write_event(speaker_workdir / "withdraw", "withdraw\n")
        deadline = time.monotonic() + 10
        while not (speaker_workdir / "done.json").exists() and speaker.poll() is None \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        if not (speaker_workdir / "done.json").exists():
            raise ExperimentError("speaker did not confirm withdraw")
        withdrawn = stable_after(materialized, runtime, output / "withdrawn", aggregate,
                                 lambda state: sessions_established(state) and
                                 config_matches(state, aggregate,
                                                200 if args.rescan else None if args.no_route_map else 100,
                                                not args.no_route_map) and
                                 not route_present(state, probes["P-A"]["prefix"]) and
                                 route_present(state, probes["P-B"]["prefix"]) and
                                 route_present(state, aggregate))
        oracle = aggregate_snapshot_rule(materialized, initial, withdrawn, aggregate)
        expected = oracle.get("expected") or []
        removal_witness = oracle["removal_witness"]
        actual = oracle["actual"].get("dut", [])
        record["oracle"] = oracle
        record["removal_witness"] = removal_witness
        record["expected"] = {"community_after_withdraw": expected,
                              "source": "union of all currently valid non-aggregate contributor paths"}
        record["actual"] = {"communities_after_withdraw": actual,
                            "metric": aggregate_metric(withdrawn, aggregate)}
        record["downstream_rib"] = withdrawn["downstream_rib"]
        write_json(output / "withdrawn-observation.json", withdrawn)
        record["process_alive"] = os.kill(int((runtime / dut / "bgpd.pid").read_text().strip()), 0) is None
        downstream_actual = oracle["actual"].get("downstream")
        record["propagation"] = {
            "verdict": "INCOMPLETE" if downstream_actual is None else
                       "CONSTRAINT_VIOLATION" if "downstream" in oracle["mismatches"] else "NO_VIOLATION",
            "expected": expected, "actual": downstream_actual}
        if downstream_actual is None:
            record["propagation"]["reason"] = oracle.get("reason", "downstream view is unobserved")
        verdicts = {"CONSTRAINT_VIOLATION": "CONSTRAINT_VIOLATION", "SATISFIED": "NO_VIOLATION"}
        record["verdict"] = verdicts.get(oracle["status"], "INCOMPLETE")
        if oracle["status"] == "CONSTRAINT_VIOLATION":
            record["code"] = oracle["code"]
        elif oracle["status"] == "INCOMPLETE":
            record["incomplete_reason"] = oracle.get("reason")
        record["rule"] = oracle["rule"]
    except Exception as error:
        if "actual" not in record or "expected" not in record:
            record["verdict"] = "INCOMPLETE"
        elif not record.get("removal_witness"):
            record["verdict"] = "INCOMPLETE"
        record["error"] = str(error)
    finally:
        cleanup_errors = []
        for capture in captures:
            try:
                stop_group(capture)
            except Exception as error:
                cleanup_errors.append("capture: " + str(error))
        if speaker is not None:
            try:
                write_event(speaker_workdir / "finish", "finish\n")
                speaker.wait(timeout=10)
            except Exception as error:
                cleanup_errors.append("speaker wait: " + str(error))
                try:
                    speaker.terminate()
                except Exception as terminate_error:
                    cleanup_errors.append("speaker signal: " + str(terminate_error))
                try:
                    speaker.wait(timeout=5)
                except Exception as error:
                    cleanup_errors.append("speaker terminate: " + str(error))
            record["speaker_returncode"] = speaker.returncode
        if (speaker_workdir / "speaker-result.json").exists():
            record["speaker"] = read_json(speaker_workdir / "speaker-result.json")
        try:
            run_script("down", plan, runtime, Path(args.frr_root).resolve())
        except Exception as error:
            cleanup_errors.append("topology: " + str(error))
        if cleanup_errors:
            record["cleanup_errors"] = cleanup_errors
        try:
            if not (output / "injection.pcap").is_file():
                raise ExperimentError("injection pcap is missing")
            record["wire"] = validate_wire(output / "injection.pcap", binding, expected_wire,
                                           record["speaker_ready"])
            if not record["wire"]["update_confirmed"]:
                record["verdict"] = "INCOMPLETE"
                record["incomplete_reason"] = "wire sequence or bidirectional handshake differs"
        except Exception as error:
            record["verdict"] = "INCOMPLETE"
            record["wire_error"] = str(error)
        if record.get("speaker", {}).get("status") != "COMPLETE" and \
                record["verdict"] != "CONSTRAINT_VIOLATION":
            record["verdict"] = "INCOMPLETE"
        record["evidence"] = sorted(str(path) for path in output.rglob("*") if path.is_file())
    write_json(output / "run-record.json", record)
    print(json.dumps({"status": record["verdict"], "output": str(output),
                      "actual": record.get("actual")}, sort_keys=True))
    return 3 if record["verdict"] == "INCOMPLETE" else 0


if __name__ == "__main__":
    raise SystemExit(main())
