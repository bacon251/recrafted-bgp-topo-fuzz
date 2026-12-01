import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import signal
import subprocess
import sys
import time

from .attributes import declared_attribute_wire_rule
from .as_path import seed_segments
from .policy_transform import frr_prepend_rule
from .as4_disposition import as4_path_disposition
from .path_attribute_filter import path_attribute_withdraw_rule
from .community_update import community_update_rule
from .compiler import validate_config_manifest
from .constraints import extract_constraints
from .errors import ExperimentError
from .frr_observer import canonical_nodes, collect_stable
from .frr_runtime import binary_metadata, effective_checks, run_script, sha256_file, write_plan
from .fuzzer import file_sha256, parse_ipv4_nlri, parse_malformed_update, parse_open, parse_update
from .jsonutil import read_json, semantic_sha256, write_json
from .oracle import baseline_issues, evaluate_seed

PCAP_SCRIPT = Path(__file__).resolve().parent / "assets" / "pcap_sniff.py"
PATCH_FILE = Path(__file__).resolve().parent / "assets" / "protocol-fuzzer-rootless.patch"


def stop_group(process):
    if process is None or process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def start_capture(runtime, node, interface, output):
    pid = int((runtime / (node + ".pid")).read_text().strip())
    ready = Path(str(output) + ".ready")
    if ready.exists():
        ready.unlink()
    process = subprocess.Popen([
        "nsenter", "-t", str(pid), "-U", "-n", "--preserve-credentials",
        sys.executable, str(PCAP_SCRIPT), interface, str(output), "179",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if ready.exists():
            return process
        if process.poll() is not None:
            stop_group(process)
            raise ExperimentError("pcap capture exited before becoming ready: " + str(output))
        time.sleep(0.05)
    stop_group(process)
    raise ExperimentError("pcap capture did not become ready: " + str(output))


def run_process(command, cwd, environment, timeout=60):
    process = subprocess.Popen(command, cwd=cwd, env=environment, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        stop_group(process)
        raise
    return process.returncode, output


def pcap_rows(path, display_filter="bgp"):
    fields = ["frame.number", "frame.time_epoch", "tcp.stream", "tcp.seq", "ip.src", "ip.dst", "tcp.payload",
              "bgp.notify.major_error", "bgp.notify.minor_error_update"]
    command = ["tshark", "-r", str(path), "-Y", display_filter, "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    text = subprocess.check_output(command, text=True, timeout=30)
    rows = []
    for line in text.splitlines():
        values = line.split("\t")
        values += [""] * (len(fields) - len(values))
        rows.append(dict(zip(fields, values)))
    return rows


def bgp_messages(payload):
    data = bytes.fromhex(payload.replace(":", "").replace(" ", ""))
    messages = []
    offset = 0
    while offset < len(data):
        if offset + 19 > len(data):
            raise ExperimentError("truncated BGP header in TCP payload")
        if data[offset:offset + 16] != b"\xff" * 16:
            raise ExperimentError("BGP Marker mismatch in TCP payload")
        length = int.from_bytes(data[offset + 16:offset + 18], "big")
        if length < 19 or offset + length > len(data):
            raise ExperimentError("BGP Length exceeds TCP payload")
        message = data[offset:offset + length]
        messages.append({"data": message, "type": message[18],
                         "sha256": hashlib.sha256(message).hexdigest()})
        offset += length
    return messages


def expected_wire_packets(expected_wire, declared_sequence_sha256):
    packets = []
    for packet in expected_wire["packets"]:
        data = bytes.fromhex(packet["hex"])
        if hashlib.sha256(data).hexdigest() != packet["sha256"]:
            raise ExperimentError("projection wire packet hash mismatch")
        packets.append({"data": data, "type": data[18], "sha256": packet["sha256"],
                        "update": packet.get("update")})
    if [packet["type"] for packet in packets] != [1, 4, 2]:
        raise ExperimentError("projection wire sequence is not OPEN, KEEPALIVE, UPDATE")
    sequence_hash = hashlib.sha256(b"".join(packet["data"] for packet in packets)).hexdigest()
    if sequence_hash != expected_wire["sequence_sha256"] \
            or sequence_hash != declared_sequence_sha256:
        raise ExperimentError("projection wire sequence hash mismatch")
    return packets


def validate_pcap_rows(rows, binding, seed, expected_wire, declared_sequence_sha256,
                       dut_open_as=None):
    source = binding["transport"]["source_ip"]
    expected_dut_as = binding["dut"]["as"] if dut_open_as is None else dut_open_as
    target = binding["transport"]["target_ip"]
    try:
        expected = expected_wire_packets(expected_wire, declared_sequence_sha256)
        expected_update_hash = expected[2]["sha256"]
        messages = []
        for row in rows:
            for message in bgp_messages(row["tcp.payload"]):
                messages.append(dict(message, frame=row["frame.number"], stream=row["tcp.stream"],
                                     src=row["ip.src"], dst=row["ip.dst"]))
        updates = [message for message in messages if message["src"] == source
                   and message["dst"] == target and message["type"] == 2
                   and message["sha256"] == expected_update_hash]
        replay_count = seed.get("replays", 1)
        if type(replay_count) is not int or replay_count < 1:
            raise ExperimentError("replay count must be a positive integer")
        if len(updates) != replay_count or len({update["stream"] for update in updates}) != replay_count:
            raise ExperimentError("speaker UPDATE count or TCP stream count differs from the replay plan")
        update = updates[0]
        stream = update["stream"]
        speaker_messages = [message for message in messages if message["stream"] == stream
                            and message["src"] == source and message["dst"] == target]
        update_index = speaker_messages.index(update)
        actual_sequence = speaker_messages[:update_index + 1]
        actual_hashes = [message["sha256"] for message in actual_sequence]
        expected_hashes = [packet["sha256"] for packet in expected]
        sequence_satisfied = actual_hashes == expected_hashes
        dut_opens = []
        for candidate in updates:
            candidate_messages = [message for message in messages
                                  if message["stream"] == candidate["stream"]
                                  and message["src"] == source and message["dst"] == target]
            if [message["sha256"] for message in candidate_messages] != expected_hashes:
                sequence_satisfied = False
            dut_opens.append(parse_open(next(message for message in messages
                                             if message["stream"] == candidate["stream"]
                                             and message["src"] == target and message["type"] == 1)["data"]))
        actual_sequence_hash = hashlib.sha256(b"".join(
            message["data"] for message in actual_sequence)).hexdigest()
        speaker_open_raw = next(message for message in messages if message["stream"] == stream
                                and message["src"] == source and message["type"] == 1)
        dut_open_raw = next(message for message in messages if message["stream"] == stream
                            and message["src"] == target and message["type"] == 1)
        speaker_open = parse_open(speaker_open_raw["data"])
        dut_open = parse_open(dut_open_raw["data"])
        if "malformed" in seed:
            update_route = parse_malformed_update(
                update["data"],
                allow_partial=seed.get("malformed", {}).get("raw_update_hex") is not None)
            expected_route = expected[2].get("update", {})
            semantic_checks = {
                "speaker_malformed_attributes": update_route["attributes"] == expected_route.get("attributes"),
                "speaker_malformed_nlri": update_route["nlri_hex"] == expected_route.get("nlri_hex"),
                "speaker_malformed_parse_errors": update_route.get("errors") == expected_route.get("errors"),
            }
            multi_probes = seed["malformed"].get("nlri_probes")
            if multi_probes:
                expected_prefixes = [next(item["prefix"] for item in binding["seeds"]
                                          if item["id"] == probe_id) for probe_id in multi_probes]
                semantic_checks["speaker_multi_nlri"] = parse_ipv4_nlri(bytes.fromhex(
                    update_route["nlri_hex"])) == expected_prefixes
        else:
            update_route = parse_update(update["data"], any(
                capability["code"] == 65 for capability in binding["open"]["capabilities"]))
            semantic_checks = {
                "speaker_as_path": update_route["as_path_segments"] == seed_segments(seed),
                "speaker_next_hop": update_route["next_hop"] == seed["next_hop"],
                "speaker_nlri": update_route["prefix"] == seed["prefix"],
                "speaker_med": update_route["med"] == seed.get("med"),
                "speaker_aigp": update_route["aigp"] == seed.get("aigp"),
            }
        checks = {
            "speaker_sequence_bytes": sequence_satisfied,
            **semantic_checks,
            "speaker_open_as": speaker_open["my_as"] == binding["open"]["my_as"],
            "speaker_open_id": speaker_open["bgp_identifier"] == binding["open"]["bgp_identifier"],
            "dut_open_as": all(item["my_as"] == expected_dut_as for item in dut_opens),
            "dut_open_id": all(item["bgp_identifier"] == binding["dut"]["router_id"]
                               for item in dut_opens),
        }
        return {
            "update_confirmed": all(checks.values()),
            "replay_count": replay_count,
            "checks": checks,
            "tcp_stream": stream,
            "update": dict(update_route, frame=update["frame"], sha256=update["sha256"]),
            "speaker_open": dict(speaker_open, frame=speaker_open_raw["frame"]),
            "dut_open": dict(dut_open, frame=dut_open_raw["frame"]),
            "sequence_sha256": actual_sequence_hash,
            "expected_sequence_sha256": expected_wire["sequence_sha256"],
            "actual_packet_hashes": actual_hashes,
            "expected_packet_hashes": expected_hashes,
            "rows": rows,
        }
    except (ExperimentError, KeyError, StopIteration, ValueError) as error:
        if seed.get("replays", 1) == 1:
            return {"update_confirmed": False, "error": str(error), "rows": rows}
        witnesses = []
        for stream in sorted({row.get("tcp.stream", "") for row in rows}):
            single = dict(seed)
            single["replays"] = 1
            selected = [row for row in rows if row.get("tcp.stream") == stream]
            witness = validate_pcap_rows(selected, binding, single, expected_wire,
                                         declared_sequence_sha256)
            if witness.get("update_confirmed"):
                witnesses.append({"tcp_stream": stream, "sequence_sha256": witness["sequence_sha256"],
                                  "update_sha256": witness["update"]["sha256"]})
        result = {"update_confirmed": False, "error": str(error), "rows": rows}
        if witnesses:
            result["complete_witnesses"] = witnesses
        return result


def validate_injection_pcap(path, binding, seed, expected_wire, declared_sequence_sha256,
                            dut_open_as=None):
    result = validate_pcap_rows(pcap_rows(path), binding, seed, expected_wire,
                                declared_sequence_sha256, dut_open_as=dut_open_as)
    result["pcap_sha256"] = file_sha256(path)
    return result


def pcap_update_messages(path, source, target, not_before=None, not_after=None):
    segments = []
    for row in pcap_rows(path, display_filter="tcp"):
        if row["ip.src"] != source or row["ip.dst"] != target or not row["tcp.payload"]:
            continue
        if not_before is not None or not_after is not None:
            if row.get("frame.time_epoch") in (None, ""):
                raise ExperimentError("attribute wire evidence lacks frame timestamps")
        if not_before is not None and float(row["frame.time_epoch"]) < not_before:
            continue
        if not_after is not None and float(row["frame.time_epoch"]) > not_after:
            continue
        if row.get("tcp.seq") in (None, ""):
            raise ExperimentError("attribute wire evidence lacks TCP sequence numbers")
        segments.append((int(row["tcp.seq"]), int(row["frame.number"]), row["tcp.stream"],
                         bytes.fromhex(row["tcp.payload"].replace(":", ""))))
    if len({item[2] for item in segments}) > 1:
        raise ExperimentError("attribute wire evidence has ambiguous TCP streams")
    if not segments:
        return []
    segments.sort()
    data = bytearray()
    base = segments[0][0]
    for sequence, _, _, payload in segments:
        offset = sequence - base
        if offset > len(data):
            raise ExperimentError("attribute wire evidence has a TCP sequence gap")
        overlap = min(len(payload), len(data) - offset)
        if data[offset:offset + overlap] != payload[:overlap]:
            raise ExperimentError("conflicting TCP retransmission in attribute evidence")
        data.extend(payload[overlap:])
    return [message["data"] for message in bgp_messages(bytes(data).hex()) if message["type"] == 2]


def required_seed_witnesses(declared_constraints, probe_id):
    action = {"accept": "permit", "reject": "deny"}
    return sorted({
        rule["direction"] + "." + action[rule["expected"]["decision"]]
        for rule in declared_constraints["rules"]
        if rule["probe"] == probe_id and rule["applicability"] == "APPLICABLE"
    })


def enforce_seed_witnesses(oracle, declared_constraints, probe_id):
    required = required_seed_witnesses(declared_constraints, probe_id)
    missing = sorted(set(required) - set(oracle["witnesses"]))
    if missing:
        oracle["coverage_missing_witnesses"] = missing
        oracle["issues"].append({
            "rule": "R0:COVERAGE",
            "code": "SEED_WITNESS_MISSING",
            "message": "probe lacks required witnesses: " + ", ".join(missing),
        })
        if oracle["verdict"] == "NO_VIOLATION":
            oracle["verdict"] = "INCOMPLETE"
    return oracle


def baseline_issues_for_probe(before, materialized, probe_id):
    probe = next(item for item in materialized["injection"]["probes"] if item["id"] == probe_id)
    return baseline_issues(before, materialized, probe)


def cleanup_result(before, cleaned, materialized):
    if before["collection"]["status"] != "COMPLETE" or not before["collection"]["stable"] \
            or cleaned["collection"]["status"] != "COMPLETE" or not cleaned["collection"]["stable"]:
        return {"status": "INCOMPLETE", "code": "CLEANUP_OBSERVATION_INCOMPLETE",
                "route_tables_equal": False, "injection_session_down": False}
    equal = canonical_nodes(before, include_sessions=False) == canonical_nodes(
        cleaned, include_sessions=False)
    injection = materialized["injection"]
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    speaker_side = "left" if session["left"] == injection["speaker"] else "right"
    speaker_ip = session[speaker_side + "_endpoint"]["ip"]
    dut = cleaned["nodes"][injection["dut"]]
    states = [item["session_state"] for item in dut["neighbors"] if item["peer"] == speaker_ip]
    down = len(states) == 1 and states[0] != "established"
    if equal and down:
        status = "SATISFIED"
        code = None
    elif not equal:
        status = "CLEANUP_RESIDUAL"
        code = "CLEANUP_RESIDUAL"
    else:
        status = "INCOMPLETE"
        code = "INJECTION_SESSION_NOT_DOWN"
    return {"status": status, "code": code, "route_tables_equal": equal,
            "injection_session_down": down}


def oracle_malformed_case(seed):
    case = seed.get("malformed")
    return case if case and case.get("disposition") != "valid" else None


def record_oracles(record):
    return [record["oracle"], *record.get("additional_oracles", {}).values()]


def replay_semantics(attempt):
    result = {}
    for record in attempt["seeds"]:
        result[record["probe"]] = {
            "sequence_sha256": record["sequence_sha256"],
            "before": canonical_nodes(record["before"]),
            "after": canonical_nodes(record["after"]),
            "cleaned": canonical_nodes(record["cleaned"], include_sessions=False),
            "verdict": record["oracle"]["verdict"],
            "witnesses": record["oracle"]["witnesses"],
            "cleanup": record["cleanup"]["status"],
        }
        if record.get("additional_oracles"):
            result[record["probe"]]["additional_oracles"] = {
                probe: {"verdict": oracle["verdict"], "witnesses": oracle["witnesses"]}
                for probe, oracle in record["additional_oracles"].items()}
    return result


def run_attempt(compiled, projection, constraints_path, frr_root, protofuzzer, output, replay_id):
    materialized = read_json(compiled / "materialized.json")
    binding = read_json(compiled / "fuzzer-binding.json")
    projection_manifest = read_json(projection / "manifest.json")
    constraints = read_json(constraints_path)
    declared_constraints = read_json(compiled / "constraints.json")
    output.mkdir(parents=True, exist_ok=True)
    runtime = output / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    plan = write_plan(compiled, materialized, output)
    captures = []
    records = []
    errors = []
    cleanup_failure = False
    has_prepend = any("as_path_prepend" in statement.get("set", {})
                      for policy in materialized["topology"]["policies"]
                      for statement in policy["statements"])
    try:
        run_script("up", plan, runtime, frr_root)
        from .frr_runtime import wait_for_sessions
        collected, session_checks = wait_for_sessions(materialized, output, output)
        config_checks = session_checks + effective_checks(materialized, compiled, collected)
        write_json(output / "effective-checks.json", {"checks": config_checks})
        if any(check["status"] != "SATISFIED" for check in config_checks):
            raise ExperimentError("runtime effective configuration differs from the compiled experiment")
        for seed_manifest in projection_manifest["ordered_seeds"]:
            probe = seed_manifest["probe"]
            seed = next(item for item in binding["seeds"] if item["id"] == probe)
            if "malformed" in seed_manifest:
                seed = copy.deepcopy(seed)
                seed["malformed"] = seed_manifest["malformed"]
            seed_output = output / "seeds" / probe
            seed_output.mkdir(parents=True, exist_ok=True)
            before = collect_stable(materialized, runtime, "before", seed_output / "before", probe)
            if before["collection"]["status"] != "COMPLETE" or not before["collection"]["stable"]:
                raise ExperimentError(probe + " before observation is not complete and stable")
            multi_probes = seed.get("malformed", {}).get("nlri_probes", [])
            for baseline_probe in dict.fromkeys([probe, *multi_probes]):
                if any(problem["code"] == "INVALID_BASELINE"
                       for problem in baseline_issues_for_probe(before, materialized, baseline_probe)):
                    raise ExperimentError(baseline_probe + " before observation contains a residual probe route")
            injection_pcap = seed_output / "injection.pcap"
            export_pcap = seed_output / "export.pcap"
            export_node, export_interface = export_capture_target(materialized)
            captures = [
                start_capture(runtime, injection_speaker(materialized), injection_interface(materialized),
                              injection_pcap),
                start_capture(runtime, export_node, export_interface, export_pcap),
            ]
            wire = {"probe": probe, "prefix": seed["prefix"], "operation": "announce",
                    "update_confirmed": False, "sequence_sha256": seed_manifest["sequence_sha256"]}
            if multi_probes:
                wire["nlri_probes"] = multi_probes
                wire["nlri_prefixes"] = {item: next(
                    bound["prefix"] for bound in binding["seeds"] if bound["id"] == item)
                    for item in multi_probes}
            wire_path = seed_output / "wire-input.json"
            write_json(wire_path, wire)
            replay = seed_output / "replay"
            replay.mkdir(exist_ok=True)
            template = projection / seed_manifest["replay_template"]
            shutil.copyfile(template, replay / template.name)
            environment = dict(os.environ)
            environment.pop("BGP_TOPO_RESULT", None)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
            environment["PROTO_FUZZER_DISABLE_PRIVILEGED"] = "1"
            environment["PROTO_FUZZER_DISABLE_BUILTIN_PCAP"] = "1"
            community_probe = any(feature["type"] == "community_list_update" and
                                  any(item["id"] == probe for item in feature["probes"])
                                  for feature in materialized["features"])
            after_command = [
                sys.executable, "-m", "bgptopofuzz", "observe-frr", str(compiled),
                str(runtime), "after", str(seed_output / "after"), "--wire-json", str(wire_path),
            ]
            if community_probe:
                after_command = [
                    sys.executable, "-m", "bgptopofuzz", "observe-frr-community-update",
                    str(compiled), str(runtime), probe, str(seed_output / "after"),
                    "--wire-json", str(wire_path),
                ]
            environment["BGP_TOPO_AFTER_CMD"] = shlex.join(after_command) + \
                " > " + shlex.quote(str(seed_output / "after-hook.log")) + " 2>&1"
            command = [
                "nsenter", "-t", str(int((runtime / (injection_speaker(materialized) + ".pid")).read_text())),
                "-U", "-n", "--preserve-credentials", str(protofuzzer),
                "-p", "app_tcp", "-f", str(template),
                "-x", str(projection / "reference.xml"),
                "-R", str(projection / "response.xml"),
                "-c", str(projection / "resource.xml"),
                "-l", str(replay), "-L", "info",
            ]
            return_code, fuzzer_log = run_process(command, seed_output, environment)
            (seed_output / "fuzzer.log").write_text(fuzzer_log, encoding="utf-8")
            after = read_json(seed_output / "after" / "after.json")
            expected_wire = read_json((projection / seed_manifest["resolved"]).with_name("wire.json"))
            pcap_evidence = validate_injection_pcap(
                injection_pcap, binding, seed, expected_wire, seed_manifest["sequence_sha256"])
            write_json(seed_output / "pcap-evidence.json", pcap_evidence)
            after["collection"]["wire"]["update_confirmed"] = pcap_evidence["update_confirmed"]
            if "sequence_sha256" in pcap_evidence:
                after["collection"]["wire"]["sequence_sha256"] = pcap_evidence["sequence_sha256"]
            after["evidence_refs"] = sorted(set(after["evidence_refs"] + [
                str(injection_pcap), str(export_pcap)]))
            write_json(seed_output / "after" / "after.json", after)
            oracle = evaluate_seed(before, after, constraints, materialized, probe,
                                   malformed_case=oracle_malformed_case(seed))
            oracle = enforce_seed_witnesses(oracle, declared_constraints, probe)
            as4_result = as4_path_disposition(
                binding, expected_wire, pcap_evidence, after,
                next(item for item in materialized["injection"]["probes"] if item["id"] == probe),
                before)
            if as4_result["status"] != "NOT_APPLICABLE":
                oracle["rules"].append(as4_result)
                if as4_result["status"] == "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "CONSTRAINT_VIOLATION"
                    oracle["issues"].append({
                        "rule": as4_result["rule"], "code": as4_result["code"],
                        "message": "malformed AS4_PATH was not discarded before route processing",
                        "details": as4_result,
                    })
                elif as4_result["status"] == "INCOMPLETE" and \
                        oracle["verdict"] != "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "INCOMPLETE"
                    oracle["issues"].append({
                        "rule": as4_result["rule"], "code": "AS4_PATH_DISPOSITION_INCOMPLETE",
                        "message": as4_result.get("reason"),
                    })
            attribute_filter_result = path_attribute_withdraw_rule(
                materialized, binding, before, after, expected_wire, pcap_evidence,
                next(item for item in materialized["injection"]["probes"] if item["id"] == probe),
                constraints)
            if attribute_filter_result["status"] != "NOT_APPLICABLE":
                if attribute_filter_result["status"] == "NO_VIOLATION" and \
                        "attributes" in attribute_filter_result:
                    remaining = [rule for rule in oracle["rules"]
                                 if not rule["rule"].startswith(("R1:", "R2:"))]
                    issues = [issue for issue in oracle["issues"] if issue.get("code") not in {
                        "IMPORT_ROUTE_PERMIT_MISSING", "EXPORT_ROUTE_PERMIT_MISSING",
                        "SEED_WITNESS_MISSING"}]
                    if any(rule["status"] == "CONSTRAINT_VIOLATION" for rule in remaining):
                        verdict = "CONSTRAINT_VIOLATION"
                    elif issues or any(rule["status"] == "INCOMPLETE" for rule in remaining):
                        verdict = "INCOMPLETE"
                    else:
                        verdict = "NO_VIOLATION"
                    oracle.update(verdict=verdict, rules=remaining + [attribute_filter_result],
                                  issues=issues, witnesses=["path_attribute.withdraw"])
                    if verdict == "NO_VIOLATION":
                        oracle["finding"] = None
                else:
                    oracle["rules"].append(attribute_filter_result)
                if attribute_filter_result["status"] == "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "CONSTRAINT_VIOLATION"
                    oracle["issues"].append({
                        "rule": attribute_filter_result["rule"],
                        "code": attribute_filter_result["code"],
                        "message": "configured path-attribute withdrawal was not applied",
                        "details": attribute_filter_result,
                    })
                elif attribute_filter_result["status"] == "INCOMPLETE" and \
                        oracle["verdict"] != "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "INCOMPLETE"
                    oracle["issues"].append({
                        "rule": attribute_filter_result["rule"],
                        "code": "PATH_ATTRIBUTE_WITHDRAW_INCOMPLETE",
                        "message": attribute_filter_result.get("reason"),
                    })
            if has_prepend:
                if type(after["collection"].get("observed_at")) not in (int, float):
                    raise ExperimentError("after observation has no collection timestamp")
                write_json(seed_output / "after" / "after.json", after)
                export_session = selected_export_session(materialized)
                dut_side = "left" if export_session["left"] == materialized["injection"]["dut"] else "right"
                other_side = "right" if dut_side == "left" else "left"
                input_frame = pcap_evidence.get("update", {}).get("frame")
                input_time = next((row.get("frame.time_epoch") for row in pcap_evidence.get("rows", [])
                                   if row.get("frame.number") == input_frame), None)
                export_messages = pcap_update_messages(
                    export_pcap, export_session[dut_side + "_endpoint"]["ip"],
                    export_session[other_side + "_endpoint"]["ip"],
                    not_before=float(input_time) if input_time else None,
                    not_after=after["collection"]["observed_at"]) if input_time else None
                prepend_result = frr_prepend_rule(
                    constraints, materialized, binding, after, export_messages, probe)
                if prepend_result is not None:
                    oracle["rules"].append(prepend_result)
                    if prepend_result["status"] == "CONSTRAINT_VIOLATION":
                        oracle["verdict"] = "CONSTRAINT_VIOLATION"
                        oracle["issues"].append({
                            "rule": prepend_result["rule"], "code": prepend_result["code"],
                            "message": "effective AS_PATH prepend violates its transformation or propagation constraint",
                            "details": prepend_result,
                        })
                    elif prepend_result["status"] == "INCOMPLETE" and \
                            oracle["verdict"] != "CONSTRAINT_VIOLATION":
                        oracle["verdict"] = "INCOMPLETE"
                        oracle["issues"].append({
                            "rule": prepend_result["rule"], "code": "AS_PATH_TRANSFORM_INCOMPLETE",
                            "message": prepend_result.get("reason", "incomplete AS_PATH transformation"),
                        })
            attribute_result = None
            case = seed.get("malformed", {})
            if pcap_evidence["update_confirmed"] and case.get("preserve_path_attributes"):
                after["collection"]["observed_at"] = time.time()
                write_json(seed_output / "after" / "after.json", after)
                export_session = selected_export_session(materialized)
                dut_side = "left" if export_session["left"] == materialized["injection"]["dut"] else "right"
                other_side = "right" if dut_side == "left" else "left"
                input_packet = expected_wire["packets"][2]
                if pcap_evidence["update"]["sha256"] != input_packet["sha256"]:
                    raise ExperimentError("attribute rule input is not the validated injection UPDATE")
                attribute_result = declared_attribute_wire_rule(
                    case, [bytes.fromhex(input_packet["hex"])],
                    pcap_update_messages(export_pcap, export_session[dut_side + "_endpoint"]["ip"],
                                         export_session[other_side + "_endpoint"]["ip"],
                                         not_after=after["collection"]["observed_at"]),
                    seed["prefix"])
            if attribute_result is not None:
                oracle["rules"].append(attribute_result)
                if attribute_result["status"] == "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "CONSTRAINT_VIOLATION"
                    oracle["issues"].append({
                        "rule": attribute_result["rule"], "code": "DECLARED_ATTRIBUTE_WIRE_MISMATCH",
                        "message": "declared path attribute differs between input and export wire",
                        "details": attribute_result["rules"],
                    })
                elif attribute_result["status"] == "INCOMPLETE" and \
                        oracle["verdict"] != "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "INCOMPLETE"
                    oracle["issues"].append({
                        "rule": attribute_result["rule"], "code": "DECLARED_ATTRIBUTE_WIRE_INCOMPLETE",
                        "message": "declared path attribute lacks complete input/export evidence",
                    })
            if community_probe:
                observed_at = after["collection"].get("observed_at")
                if type(observed_at) not in (int, float):
                    raise ExperimentError("community update observation has no timestamp")
                input_frame = pcap_evidence.get("update", {}).get("frame")
                input_time = next((row.get("frame.time_epoch") for row in pcap_evidence.get("rows", [])
                                   if row.get("frame.number") == input_frame), None)
                export_session = selected_export_session(materialized)
                dut_side = "left" if export_session["left"] == materialized["injection"]["dut"] else "right"
                other_side = "right" if dut_side == "left" else "left"
                messages = pcap_update_messages(
                    export_pcap, export_session[dut_side + "_endpoint"]["ip"],
                    export_session[other_side + "_endpoint"]["ip"],
                    not_before=float(input_time) if input_time else None,
                    not_after=observed_at) if input_time else None
                community_result = community_update_rule(
                    materialized, binding, after, messages, probe)
                oracle["rules"].append(community_result)
                if community_result["status"] == "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "CONSTRAINT_VIOLATION"
                    oracle["issues"].append({
                        "rule": community_result["rule"], "code": community_result["code"],
                        "message": "effective community-list update left a stale policy result",
                        "details": community_result,
                    })
                elif community_result["status"] == "INCOMPLETE" and \
                        oracle["verdict"] != "CONSTRAINT_VIOLATION":
                    oracle["verdict"] = "INCOMPLETE"
                    oracle["issues"].append({
                        "rule": community_result["rule"], "code": "POLICY_UPDATE_INCOMPLETE",
                        "message": community_result.get("reason", "incomplete policy update evidence"),
                    })
            write_json(seed_output / "verdict.json", oracle)
            additional_oracles = {}
            for additional_probe in multi_probes:
                if additional_probe == probe:
                    continue
                additional = evaluate_seed(
                    before, after, constraints, materialized, additional_probe)
                additional = enforce_seed_witnesses(
                    additional, declared_constraints, additional_probe)
                additional_oracles[additional_probe] = additional
                write_json(seed_output / ("verdict-" + additional_probe + ".json"), additional)
            cleaned = collect_stable(materialized, runtime, "cleaned", seed_output / "cleaned", probe)
            for capture in captures:
                stop_group(capture)
            captures = []
            pcap_evidence["capture_completed"] = True
            pcap_evidence["final_pcap_sha256"] = file_sha256(injection_pcap)
            pcap_evidence["final_export_pcap_sha256"] = file_sha256(export_pcap)
            write_json(seed_output / "pcap-evidence.json", pcap_evidence)
            cleanup = cleanup_result(before, cleaned, materialized)
            if return_code != 0:
                errors.append("%s ProtocolFuzzer returned %d" % (probe, return_code))
            record = {
                "probe": probe,
                "sequence_sha256": seed_manifest["sequence_sha256"],
                "fuzzer_return_code": return_code,
                "before": before,
                "after": after,
                "cleaned": cleaned,
                "oracle": oracle,
                "additional_oracles": additional_oracles,
                "cleanup": cleanup,
                "pcap": pcap_evidence,
            }
            write_json(seed_output / "run-record.json", record)
            records.append(record)
            if cleanup["status"] != "SATISFIED":
                cleanup_failure = True
                errors.append(probe + " cleanup failed: " + cleanup["status"])
                break
            if any(item["verdict"] == "INCOMPLETE" for item in record_oracles(record)):
                errors.append(probe + " oracle is INCOMPLETE; stopping this configuration group")
                break
    except Exception as error:
        errors.append(str(error))
    finally:
        for capture in captures:
            stop_group(capture)
        try:
            run_script("down", plan, runtime)
        except Exception as error:
            errors.append("cleanup failed: " + str(error))
    witnesses = sorted({witness for record in records for oracle in record_oracles(record)
                        for witness in oracle["witnesses"]})
    violations = [record for record in records if any(
        oracle["verdict"] == "CONSTRAINT_VIOLATION" for oracle in record_oracles(record))]
    incomplete = [record for record in records if any(
        oracle["verdict"] == "INCOMPLETE" for oracle in record_oracles(record))]
    if violations:
        verdict = "CONSTRAINT_VIOLATION"
    elif errors or incomplete or cleanup_failure or len(records) != len(projection_manifest["ordered_seeds"]):
        verdict = "INCOMPLETE"
    else:
        verdict = "NO_VIOLATION"
    return {
        "replay": replay_id,
        "verdict": verdict,
        "errors": errors,
        "seeds": records,
        "witnesses": witnesses,
        "cleanup": "TOPO_DOWN",
    }


def selected_export_session(materialized):
    injection = materialized["injection"]
    dut = injection["dut"]
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    for session in materialized["topology"]["sessions"]:
        if session["id"] == injection["session"] or dut not in (session["left"], session["right"]):
            continue
        peer = session["right"] if session["left"] == dut else session["left"]
        if nodes[peer]["kind"] != "router":
            continue
        selection = next((probe.get("selection") for probe in injection["probes"]
                          if "selection" in probe), None)
        if selection and peer in selection["candidates"]:
            continue
        return session
    raise ExperimentError("no router-router export session is available for pcap")


def export_capture_target(materialized):
    session = selected_export_session(materialized)
    dut = materialized["injection"]["dut"]
    link = next(link for link in materialized["topology"]["links"] if link["id"] == session["link"])
    endpoint = next(endpoint for endpoint in link["endpoints"] if endpoint["node"] == dut)
    return dut, endpoint["interface"]


def injection_speaker(materialized):
    return materialized["injection"]["speaker"]


def injection_interface(materialized):
    injection = materialized["injection"]
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    link = next(link for link in materialized["topology"]["links"] if link["id"] == session["link"])
    endpoint = next(endpoint for endpoint in link["endpoints"] if endpoint["node"] == injection["speaker"])
    return endpoint["interface"]


def compare_attempts(attempts):
    if len(attempts) < 2:
        return {"compared": False, "equal": None}
    left, right = attempts[0], attempts[1]
    equal = left["verdict"] == right["verdict"] and left["witnesses"] == right["witnesses"] \
        and replay_semantics(left) == replay_semantics(right)
    return {"compared": True, "equal": equal,
            "left_sha256": semantic_sha256(replay_semantics(left)),
            "right_sha256": semantic_sha256(replay_semantics(right))}


def run_group(compiled, projection, constraints_path, frr_root, protofuzzer, output, replays=2):
    compiled = Path(compiled).resolve()
    projection = Path(projection).resolve()
    constraints_path = Path(constraints_path).resolve()
    frr_root = Path(frr_root).resolve()
    protofuzzer = Path(protofuzzer).resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    if replays < 1:
        raise ExperimentError("replays must be at least one")
    materialized = read_json(compiled / "materialized.json")
    config_manifest = validate_config_manifest(compiled, materialized)
    metadata = binary_metadata(frr_root)
    if metadata["version"] != "bgpd version " + config_manifest["target_version"]:
        raise ExperimentError("FRR runtime version differs from the compiled target: " + metadata["version"])
    binding = read_json(compiled / "fuzzer-binding.json")
    manifest = read_json(projection / "manifest.json")
    constraints = read_json(constraints_path)
    if manifest["binding_sha256"] != binding["binding_sha256"]:
        raise ExperimentError("projection and FuzzerBinding hashes differ")
    if constraints["experiment_sha256"] != materialized["experiment_sha256"] \
            or constraints["materialized_sha256"] != materialized["materialized_sha256"]:
        raise ExperimentError("runtime constraints and materialized experiment hashes differ")
    output.mkdir(parents=True, exist_ok=True)
    attempts = []
    for replay_id in range(1, replays + 1):
        attempts.append(run_attempt(compiled, projection, constraints_path, frr_root,
                                    protofuzzer, output / ("replay-%02d" % replay_id), replay_id))
        write_json(output / ("replay-%02d-summary.json" % replay_id), attempts[-1])
    comparison = compare_attempts(attempts)
    verdicts = {attempt["verdict"] for attempt in attempts}
    if "CONSTRAINT_VIOLATION" in verdicts:
        verdict = "CONSTRAINT_VIOLATION"
    elif "INCOMPLETE" in verdicts or comparison.get("equal") is not True:
        verdict = "INCOMPLETE"
    else:
        verdict = "NO_VIOLATION"
    required = read_json(compiled / "constraints.json")["required_witnesses"]
    for attempt in attempts:
        if not set(required).issubset(attempt["witnesses"]):
            if verdict == "NO_VIOLATION":
                verdict = "INCOMPLETE"
    summary = {
        "schema_version": "bgptopofuzz.configuration-group-result/v1",
        "verdict": verdict,
        "experiment_sha256": materialized["experiment_sha256"],
        "projection_sha256": manifest["projection_sha256"],
        "constraints_sha256": constraints["constraints_sha256"],
        "protocol_fuzzer_sha256": sha256_file(protofuzzer),
        "rootless_patch_sha256": sha256_file(PATCH_FILE),
        "stack": metadata,
        "required_witnesses": required,
        "attempts": [{"replay": attempt["replay"], "verdict": attempt["verdict"],
                      "witnesses": attempt["witnesses"], "errors": attempt["errors"]}
                     for attempt in attempts],
        "comparison": comparison,
        "online_oracle_evaluated": bool(attempts) and all(
            len(attempt["seeds"]) == len(manifest["ordered_seeds"]) for attempt in attempts),
    }
    write_json(output / "group-result.json", summary)
    write_json(output / "replay-comparison.json", comparison)
    return summary
