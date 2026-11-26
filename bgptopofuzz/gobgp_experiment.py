import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

from .errors import ExperimentError
from .gobgp_lab import binary_metadata, run_script, sha256_file, write_plan
from .jsonutil import read_json, write_json
from .runner import run_process, start_capture, stop_group, validate_injection_pcap


def process_alive(pid_file):
    try:
        os.kill(int(Path(pid_file).read_text().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def observe_rib(gobgp_cli, socket_path, prefix, peer=None):
    if gobgp_cli is None:
        return {"status": "INCOMPLETE", "reason": "GoBGP CLI was not supplied"}
    query = ["global", "rib"] if peer is None else ["neighbor", peer, "adj-in"]
    command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
               "-j", *query, prefix, "-a", "ipv4"]
    try:
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10, check=False,
                                   cwd=Path(socket_path).parent)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"status": "INCOMPLETE", "reason": str(error), "command": command}
    result = {"command": command, "returncode": completed.returncode,
              "stdout": completed.stdout, "stderr": completed.stderr}
    if completed.returncode != 0:
        result.update(status="INCOMPLETE", reason="GoBGP RIB query failed")
        return result
    try:
        destinations = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        result.update(status="INCOMPLETE", reason=str(error))
        return result
    paths = None
    if destinations == {}:
        paths = []
    elif isinstance(destinations, dict) and set(destinations) <= {prefix}:
        paths = destinations.get(prefix, [])
    elif isinstance(destinations, list) and all(
            isinstance(destination, dict) and destination.get("prefix") == prefix
            and isinstance(destination.get("paths", []), list)
            for destination in destinations):
        paths = [path for destination in destinations
                 for path in destination.get("paths", [])]
    if not isinstance(paths, list) or any(not isinstance(path, dict) for path in paths):
        result.update(status="INCOMPLETE", reason="RIB response is not a prefix-scoped destination list")
        return result
    result.update(status="COMPLETE", prefix=prefix, destinations=destinations,
                  paths=paths, route_present=bool(paths))
    return result


def observe_policy(gobgp_cli, socket_path):
    commands = {
        "definitions": ["policy"],
        "prefix_sets": ["policy", "prefix"],
        "import_assignment": ["global", "policy", "import"],
        "export_assignment": ["global", "policy", "export"],
    }
    evidence = {"status": "COMPLETE", "queries": {}}
    for name, query in commands.items():
        command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
                   "-j", *query]
        try:
            completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=10, check=False,
                                       cwd=Path(socket_path).parent)
            result = {"command": command, "returncode": completed.returncode,
                      "stdout": completed.stdout, "stderr": completed.stderr}
            if completed.returncode == 0:
                result["data"] = json.loads(completed.stdout)
            else:
                evidence["status"] = "INCOMPLETE"
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            result = {"command": command, "error": str(error)}
            evidence["status"] = "INCOMPLETE"
        evidence["queries"][name] = result
    return evidence


def string_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from string_values(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from string_values(item)


def validate_policy_evidence(materialized, node_id, evidence):
    if evidence["status"] != "COMPLETE":
        raise ExperimentError("GoBGP policy readback is incomplete")
    definitions = evidence["queries"]["definitions"].get("data")
    if not isinstance(definitions, list):
        raise ExperimentError("GoBGP policy definitions are not a list")
    by_name = {definition.get("name"): definition for definition in definitions
               if isinstance(definition, dict)}
    for policy in materialized["topology"]["policies"]:
        if policy["node"] != node_id:
            continue
        definition = by_name.get(policy["id"])
        if definition is None:
            raise ExperimentError("GoBGP policy is not installed: " + policy["id"])
        actual = [statement.get("name") for statement in definition.get("statements", [])]
        expected = [statement["id"] for statement in policy["statements"]]
        expected.append(policy["id"] + "__default")
        if actual != expected:
            raise ExperimentError("GoBGP policy statement order differs for " + policy["id"])
        expected_actions = {"accept": 1, "reject": 2}
        for statement, expected_action in zip(
                definition["statements"],
                [item["action"] for item in policy["statements"]] + [policy["default"]]):
            if statement.get("actions", {}).get("route_action") != expected_actions[expected_action]:
                raise ExperimentError("GoBGP policy action differs for " + statement["name"])
        prefix_sets = evidence["queries"]["prefix_sets"].get("data")
        if not isinstance(prefix_sets, list):
            raise ExperimentError("GoBGP prefix-set readback is not a list")
        prefix_sets = {item.get("name") or item.get("prefix_set_name"): item
                       for item in prefix_sets if isinstance(item, dict)}
        for statement in policy["statements"]:
            prefix = statement["match"].get("prefix")
            if prefix is None:
                continue
            condition = definition["statements"][policy["statements"].index(statement)]
            if condition.get("conditions", {}).get("prefix_set", {}).get("name") != policy["id"]:
                raise ExperimentError("GoBGP prefix-set condition differs for " + statement["id"])
            defined_set = prefix_sets.get(policy["id"])
            if defined_set is None or prefix not in set(string_values(defined_set)):
                raise ExperimentError("GoBGP prefix-set differs for " + statement["id"])
        assignment = evidence["queries"][policy["direction"] + "_assignment"]["data"]
        assigned = [item.get("name") for item in assignment.get("policies", [])]
        if assigned != [policy["id"]]:
            raise ExperimentError("GoBGP %s assignment differs for %s" % (
                policy["direction"], policy["id"]))
        if assignment.get("default_action") != 1:
            raise ExperimentError("GoBGP %s default action differs" % policy["direction"])


def observe_neighbor(gobgp_cli, socket_path, peer):
    command = [str(gobgp_cli), "--target", "unix:" + Path(socket_path).name,
               "-j", "neighbor", peer]
    try:
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10, check=False,
                                   cwd=Path(socket_path).parent)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"status": "INCOMPLETE", "reason": str(error), "command": command}
    result = {"command": command, "returncode": completed.returncode,
              "stdout": completed.stdout, "stderr": completed.stderr}
    if completed.returncode != 0:
        result.update(status="INCOMPLETE", reason="GoBGP neighbor query failed")
        return result
    try:
        neighbor = json.loads(completed.stdout)
        session_state = neighbor["state"]["session_state"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        result.update(status="INCOMPLETE", reason="invalid neighbor observation: " + str(error))
        return result
    result.update(status="COMPLETE", neighbor=neighbor, session_state=session_state,
                  established=session_state == 6 or session_state == "established")
    return result


def observe_gobgp(gobgp_cli, socket_path, peer, prefix, settle=False,
                  require_established=True):
    def collect():
        neighbor = observe_neighbor(gobgp_cli, socket_path, peer)
        global_rib = observe_rib(gobgp_cli, socket_path, prefix)
        adj_in = observe_rib(gobgp_cli, socket_path, prefix, peer=peer) \
            if neighbor.get("established") else {
                "status": "NOT_APPLICABLE", "reason": "injection session is not Established"}
        complete = (neighbor.get("status") == "COMPLETE"
                    and global_rib.get("status") == "COMPLETE"
                    and (not require_established or
                         (neighbor["established"] and adj_in.get("status") == "COMPLETE")))
        return {
            "status": "COMPLETE" if complete else "INCOMPLETE",
            "route_present": global_rib.get("route_present"),
            "pre_policy_route_present": adj_in.get("route_present"),
            "neighbor": neighbor, "global_rib": global_rib, "adj_in": adj_in,
        }

    observation = collect()
    if settle and observation["status"] == "COMPLETE":
        time.sleep(0.2)
        second = collect()
        observation["stable"] = all(observation[key] == second[key] for key in (
            "status", "route_present", "pre_policy_route_present"))
        observation["confirmation"] = second
        if not observation["stable"]:
            observation["status"] = "INCOMPLETE"
    else:
        observation["stable"] = observation["status"] == "COMPLETE"
    return observation


def wait_ready(gobgp_cli, socket_path, peer, prefix, timeout=15):
    deadline = time.monotonic() + timeout
    observation = None
    while time.monotonic() < deadline:
        observation = observe_gobgp(gobgp_cli, socket_path, peer, prefix,
                                    require_established=False)
        if observation["status"] == "COMPLETE":
            return observation
        time.sleep(0.1)
    return observation


def notification_evidence(pcap, expected):
    rows = [row for row in pcap["rows"] if row["bgp.notify.major_error"]]
    matched = [row for row in rows if row["bgp.notify.major_error"] == str(expected["error"])
               and row["bgp.notify.minor_error_update"] == str(expected["subcode"])]
    return {"expected": expected, "rows": rows, "matched": matched}


def evaluate_case(case, alive, log_text, pcap_evidence, before=None, after=None):
    if not pcap_evidence.get("update_confirmed"):
        return {"verdict": "INCOMPLETE", "reason": "malformed UPDATE was not confirmed on wire"}
    if '"msg":"Peer Up"' not in log_text:
        return {"verdict": "INCOMPLETE", "reason": "injection session did not reach Established"}
    if "panic: runtime error" in log_text or "SIGSEGV" in log_text:
        start = log_text.find("panic: runtime error")
        excerpt = log_text[start:] if start >= 0 else log_text[-4000:]
        return {"verdict": "CONSTRAINT_VIOLATION", "code": "GOBGP_PROCESS_PANIC",
                "expected": "no process panic", "actual": "panic", "evidence": excerpt}
    if not alive:
        return {"verdict": "INCOMPLETE", "reason": "daemon exited without a panic fingerprint"}
    if before is None or before.get("status") != "COMPLETE":
        return {"verdict": "INCOMPLETE", "reason": "pre-trigger RIB observation is incomplete"}
    if before["route_present"]:
        return {"verdict": "INCOMPLETE", "reason": "pre-trigger RIB already contains the probe"}
    if after is None or after.get("status") != "COMPLETE":
        return {"verdict": "INCOMPLETE", "reason": "post-trigger RIB observation is incomplete"}
    if "notification" in case:
        evidence = notification_evidence(pcap_evidence, case["notification"])
        if not evidence["matched"]:
            return {"verdict": "CONSTRAINT_VIOLATION", "code": "NOTIFICATION_MISMATCH",
                    "expected": case["notification"], "actual": evidence["rows"]}
        disposition_evidence = evidence["matched"]
    else:
        disposition_messages = {
            "treat-as-withdraw": "the received Update message was treated as withdraw",
            "attribute-discard": "Some attributes were discarded",
        }
        if case["disposition"] == "valid":
            disposition_evidence = "valid control; no malformed disposition is required"
            expected_present = case["disposition"] in ("attribute-discard", "valid")
            if after["route_present"] != expected_present:
                return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_ROUTE_DISPOSITION_MISMATCH",
                        "expected": {"route_present": expected_present},
                        "actual": {"route_present": after["route_present"]}}
            return {"verdict": "NO_VIOLATION", "code": None,
                    "disposition_evidence": disposition_evidence,
                    "rib_evidence": {"before": before["route_present"], "after": after["route_present"]}}
        if case["disposition"] not in disposition_messages:
            return {"verdict": "INCOMPLETE", "reason": "unsupported malformed disposition"}
        message = disposition_messages[case["disposition"]]
        if message not in log_text:
            return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_DISPOSITION_MISMATCH",
                    "expected": case["disposition"], "actual": "disposition log absent"}
        disposition_evidence = message
    expected_present = case["disposition"] in ("attribute-discard", "valid")
    if case["disposition"] == "valid":
        disposition_evidence = "valid control; no malformed disposition is required"
    pre_policy_present = after.get("pre_policy_route_present")
    if pre_policy_present is None:
        pre_policy_present = after["route_present"]
    if after["route_present"] != expected_present or pre_policy_present != expected_present:
        return {"verdict": "CONSTRAINT_VIOLATION", "code": "MALFORMED_ROUTE_DISPOSITION_MISMATCH",
                "expected": {"global_rib": expected_present, "adj_in": expected_present},
                "actual": {"global_rib": after["route_present"], "adj_in": pre_policy_present}}
    return {"verdict": "NO_VIOLATION", "code": None,
            "disposition_evidence": disposition_evidence,
            "rib_evidence": {"before": before["route_present"], "after": after["route_present"],
                             "adj_in": pre_policy_present}}


def run_case(compiled, projection, gobgp_binary, output, confederation=None,
             gobgp_cli=None, protofuzzer=None):
    compiled = Path(compiled).resolve()
    projection = Path(projection).resolve()
    gobgp_binary = Path(gobgp_binary).resolve()
    gobgp_cli = Path(gobgp_cli).resolve() if gobgp_cli is not None else None
    protofuzzer = Path(protofuzzer).resolve() if protofuzzer is not None else Path(
        "build/protocol-fuzzer-rootless/protofuzzer").resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    materialized = read_json(compiled / "materialized.json")
    binding = read_json(compiled / "fuzzer-binding.json")
    manifest = read_json(projection / "manifest.json")
    case = manifest["ordered_seeds"][0]["malformed"]
    confederation = case.get("confederation", confederation)
    probe = manifest["ordered_seeds"][0]["probe"]
    seed = dict(next(item for item in binding["seeds"] if item["id"] == probe))
    seed["malformed"] = case
    output.mkdir(parents=True)
    runtime = output / "runtime"
    plan = write_plan(compiled, materialized, output, gobgp_binary, confederation)
    dut = materialized["injection"]["dut"]
    speaker = binding["speaker"]["node"]
    rib_socket = runtime / dut / "gobgp.sock"
    capture = None
    alive = False
    before = None
    after = None
    record = {
        "case": case["id"], "probe": probe, "disposition": case["disposition"],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "binding_sha256": binding["binding_sha256"],
        "projection_sha256": manifest["projection_sha256"],
        "stack": binary_metadata(gobgp_binary),
        "protofuzzer_sha256": sha256_file(protofuzzer),
        "config_manifest": read_json(plan / "config-manifest.json"),
    }
    try:
        run_script("up", plan, runtime, gobgp_binary)
        before = wait_ready(gobgp_cli, rib_socket,
                            binding["transport"]["source_ip"], seed["prefix"])
        record["before_rib"] = before
        record["policy_evidence"] = observe_policy(gobgp_cli, rib_socket)
        validate_policy_evidence(materialized, dut, record["policy_evidence"])
        if before is None or before["status"] != "COMPLETE":
            raise ExperimentError("injection session did not become Established")
        injection = next(session for session in materialized["topology"]["sessions"]
                         if session["id"] == binding["session"])
        link = next(link for link in materialized["topology"]["links"]
                    if link["id"] == injection["link"])
        interface = next(endpoint["interface"] for endpoint in link["endpoints"]
                         if endpoint["node"] == speaker)
        capture = start_capture(runtime, speaker, interface, output / "injection.pcap")
        replay = output / "replay"
        replay.mkdir()
        template = projection / manifest["ordered_seeds"][0]["replay_template"]
        shutil.copyfile(template, replay / template.name)
        environment = dict(os.environ)
        environment.pop("BGP_TOPO_RESULT", None)
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        environment["PROTO_FUZZER_DISABLE_PRIVILEGED"] = "1"
        environment["PROTO_FUZZER_DISABLE_BUILTIN_PCAP"] = "1"
        after_path = output / "after-observation.json"
        after_command = [
            sys.executable, "-m", "bgptopofuzz", "observe-gobgp",
            "--gobgp-cli", str(gobgp_cli), "--socket", str(rib_socket),
            "--peer", binding["transport"]["source_ip"], "--prefix", seed["prefix"],
            "--output", str(after_path), "--settle",
        ]
        if "notification" in case:
            after_command.append("--allow-not-established")
        environment["BGP_TOPO_AFTER_CMD"] = shlex.join(after_command) + \
            " > " + shlex.quote(str(output / "after-hook.log")) + " 2>&1"
        speaker_pid = int((runtime / (speaker + ".pid")).read_text().strip())
        command = [
            "nsenter", "-t", str(speaker_pid), "-U", "-n", "--preserve-credentials",
            str(protofuzzer), "-p", "app_tcp", "-f", str(template),
            "-x", str(projection / "reference.xml"),
            "-R", str(projection / "response.xml"),
            "-c", str(projection / "resource.xml"),
            "-l", str(replay), "-L", "debug",
        ]
        return_code, log = run_process(command, output, environment)
        (output / "fuzzer.log").write_text(log, encoding="utf-8")
        write_json(output / "execution-command.json", {
            "command": command, "cwd": str(Path.cwd()), "exit_status": return_code,
            "environment": {key: environment[key] for key in (
                "PYTHONPATH", "PROTO_FUZZER_DISABLE_PRIVILEGED",
                "PROTO_FUZZER_DISABLE_BUILTIN_PCAP", "BGP_TOPO_AFTER_CMD")},
        })
        expected_wire = read_json((projection / manifest["ordered_seeds"][0]["resolved"]).with_name(
            "wire.json"))
        pcap = validate_injection_pcap(output / "injection.pcap", binding, seed, expected_wire,
                                       manifest["ordered_seeds"][0]["sequence_sha256"])
        pcap["rows"] = pcap.get("rows", [])
        record["fuzzer_return_code"] = return_code
        record["fuzzer_command"] = command
        record["pcap"] = pcap
        alive = process_alive(runtime / dut / "gobgpd.pid")
        after = read_json(after_path) if after_path.is_file() else {
            "status": "INCOMPLETE", "reason": "after hook did not produce an observation"}
        record["after_rib"] = after
    except ExperimentError as error:
        record["experiment_error"] = str(error)
        after = {"status": "NOT_APPLICABLE", "reason": "experiment did not reach the trigger"}
    finally:
        if capture is not None:
            stop_group(capture)
        run_script("down", plan, runtime, gobgp_binary)
    log_path = runtime / dut / "gobgpd.log"
    log_text = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
    (output / "gobgpd.log").write_text(log_text, encoding="utf-8")
    record["cleanup_alive"] = process_alive(runtime / dut / "gobgpd.pid")
    record["process_alive"] = alive
    record["daemon_log"] = str(output / "gobgpd.log")
    record["oracle"] = evaluate_case(case, alive, log_text, pcap if "pcap" in record else {},
                                     before, after)
    write_json(output / "run-record.json", record)
    return record
