import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from .compiler import validate_config_manifest
from .constraints import extract_constraints
from .errors import ExperimentError
from .frr_observer import canonical_nodes, collect_stable
from .frr_runtime import binary_metadata, effective_checks, run_script, sha256_file, write_plan
from .fuzzer import file_sha256, parse_malformed_update, parse_open, parse_update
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


def pcap_rows(path):
    fields = ["frame.number", "tcp.stream", "ip.src", "ip.dst", "tcp.payload",
              "bgp.notify.major_error", "bgp.notify.minor_error_update"]
    command = ["tshark", "-r", str(path), "-Y", "bgp", "-T", "fields"]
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
        if len(updates) != 1:
            raise ExperimentError("expected speaker UPDATE bytes were not observed exactly once")
        update = updates[0]
        stream = update["stream"]
        speaker_messages = [message for message in messages if message["stream"] == stream
                            and message["src"] == source and message["dst"] == target]
        update_index = speaker_messages.index(update)
        actual_sequence = speaker_messages[:update_index + 1]
        actual_hashes = [message["sha256"] for message in actual_sequence]
        expected_hashes = [packet["sha256"] for packet in expected]
        sequence_satisfied = actual_hashes == expected_hashes
        actual_sequence_hash = hashlib.sha256(b"".join(
            message["data"] for message in actual_sequence)).hexdigest()
        speaker_open_raw = next(message for message in messages if message["stream"] == stream
                                and message["src"] == source and message["type"] == 1)
        dut_open_raw = next(message for message in messages if message["stream"] == stream
                            and message["src"] == target and message["type"] == 1)
        speaker_open = parse_open(speaker_open_raw["data"])
        dut_open = parse_open(dut_open_raw["data"])
        if "malformed" in seed:
            update_route = parse_malformed_update(update["data"])
            expected_route = expected[2].get("update", {})
            semantic_checks = {
                "speaker_malformed_attributes": update_route["attributes"] == expected_route.get("attributes"),
                "speaker_malformed_nlri": update_route["nlri_hex"] == expected_route.get("nlri_hex"),
            }
        else:
            update_route = parse_update(update["data"], any(
                capability["code"] == 65 for capability in binding["open"]["capabilities"]))
            semantic_checks = {
                "speaker_as_path": update_route["as_path"] == seed["as_path"],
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
            "dut_open_as": dut_open["my_as"] == expected_dut_as,
            "dut_open_id": dut_open["bgp_identifier"] == binding["dut"]["router_id"],
        }
        return {
            "update_confirmed": all(checks.values()),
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
        return {"update_confirmed": False, "error": str(error), "rows": rows}


def validate_injection_pcap(path, binding, seed, expected_wire, declared_sequence_sha256,
                            dut_open_as=None):
    result = validate_pcap_rows(pcap_rows(path), binding, seed, expected_wire,
                                declared_sequence_sha256, dut_open_as=dut_open_as)
    result["pcap_sha256"] = file_sha256(path)
    return result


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
            if any(problem["code"] == "INVALID_BASELINE"
                   for problem in baseline_issues_for_probe(before, materialized, probe)):
                raise ExperimentError(probe + " before observation contains a residual probe route")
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
            environment["BGP_TOPO_AFTER_CMD"] = "%s -m bgptopofuzz observe-frr %s %s after %s --wire-json %s > %s 2>&1" % (
                sys.executable, compiled, runtime, seed_output / "after", wire_path,
                seed_output / "after-hook.log")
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
                                   malformed_case=seed.get("malformed"))
            oracle = enforce_seed_witnesses(oracle, declared_constraints, probe)
            write_json(seed_output / "verdict.json", oracle)
            cleaned = collect_stable(materialized, runtime, "cleaned", seed_output / "cleaned", probe)
            for capture in captures:
                stop_group(capture)
            captures = []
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
                "cleanup": cleanup,
                "pcap": pcap_evidence,
            }
            write_json(seed_output / "run-record.json", record)
            records.append(record)
            if cleanup["status"] != "SATISFIED":
                cleanup_failure = True
                errors.append(probe + " cleanup failed: " + cleanup["status"])
                break
            if oracle["verdict"] == "INCOMPLETE":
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
    witnesses = sorted({witness for record in records for witness in record["oracle"]["witnesses"]})
    violations = [record for record in records if record["oracle"]["verdict"] == "CONSTRAINT_VIOLATION"]
    incomplete = [record for record in records if record["oracle"]["verdict"] == "INCOMPLETE"]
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


def export_capture_target(materialized):
    injection = materialized["injection"]
    dut = injection["dut"]
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    for session in materialized["topology"]["sessions"]:
        if session["id"] == injection["session"] or dut not in (session["left"], session["right"]):
            continue
        peer = session["right"] if session["left"] == dut else session["left"]
        if nodes[peer]["kind"] != "router":
            continue
        if "selection" in next((probe for probe in materialized["injection"]["probes"]
                                if "selection" in probe), {}):
            if peer in next(probe for probe in materialized["injection"]["probes"]
                            if "selection" in probe)["selection"]["candidates"]:
                continue
        link = next(link for link in materialized["topology"]["links"] if link["id"] == session["link"])
        endpoint = next(endpoint for endpoint in link["endpoints"] if endpoint["node"] == dut)
        return dut, endpoint["interface"]
    raise ExperimentError("no router-router export interface is available for pcap")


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
