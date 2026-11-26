import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from .errors import ExperimentError
from .frr import ACCEPT_ALL, router_bindings
from .frr_effective import directive_check, effective_peer_checks, route_map_check, session_check
from .frr_observer import route_table
from .jsonutil import read_json, semantic_sha256, write_json
from .vty import query


SCRIPT = Path(__file__).resolve().parent / "assets" / "frr_netns.sh"


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_plan(compiled, materialized, output):
    plan = output / "plan"
    configs = plan / "configs"
    configs.mkdir(parents=True, exist_ok=True)
    lines = []
    for node in materialized["topology"]["nodes"]:
        lines.append("node %s %s" % (node["id"], node["kind"]))
    for link in materialized["topology"]["links"]:
        first, second = link["endpoints"]
        lines.append("link %s %s %s %s %s %s" % (
            first["node"], first["interface"], first["address"],
            second["node"], second["interface"], second["address"]))
    (plan / "topo.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for node in materialized["topology"]["nodes"]:
        if node["kind"] != "router":
            continue
        source = compiled / "frr" / (node["id"] + ".conf")
        if not source.is_file():
            raise ExperimentError("missing generated FRR config: " + str(source))
        shutil.copyfile(source, configs / source.name)
        expected_hash = hashlib.sha256(source.read_bytes()).hexdigest()
        actual_hash = hashlib.sha256((configs / source.name).read_bytes()).hexdigest()
        if expected_hash != actual_hash:
            raise ExperimentError("failed to freeze FRR config for " + node["id"])
        static_routes = [line.strip() for line in source.read_text(encoding="utf-8").splitlines()
                         if line.strip().startswith("ip route ")]
        base_config = ["frr version 10.7.1", "frr defaults traditional",
                       "hostname " + node["id"]]
        (configs / (node["id"] + "-zebra.conf")).write_text(
            "\n".join(base_config + ["end"]) + "\n", encoding="utf-8")
        (configs / (node["id"] + "-static.conf")).write_text(
            "\n".join(base_config + static_routes + ["end"]) + "\n", encoding="utf-8")
    return plan


def binary_metadata(frr_root):
    bgpd = frr_root / "usr/lib/frr/bgpd"
    zebra = frr_root / "usr/lib/frr/zebra"
    if not bgpd.is_file() or not zebra.is_file():
        raise ExperimentError("FRR_ROOT must contain usr/lib/frr/bgpd and zebra")
    library = frr_root / "usr/lib/x86_64-linux-gnu"
    environment = dict(os.environ)
    environment["LD_LIBRARY_PATH"] = str(library / "frr") + ":" + str(library)
    version = subprocess.check_output([str(bgpd), "--version"], text=True,
                                      stderr=subprocess.STDOUT, env=environment,
                                      timeout=15).splitlines()[0].strip()
    return {
        "version": version,
        "bgpd_sha256": sha256_file(bgpd),
        "zebra_sha256": sha256_file(zebra),
    }


def run_script(action, plan, runtime, frr_root=None):
    command = ["bash", str(SCRIPT), action, str(plan), str(runtime)]
    if frr_root is not None:
        command.append(str(frr_root))
    completed = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30, check=False)
    (runtime / (action + ".stdout.txt")).write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError("FRR runtime %s failed with exit %d; see %s" % (
            action, completed.returncode, runtime / "topo_up.log"))
    return completed


def collect_node(materialized, runtime, node):
    node_dir = runtime / "evidence" / node
    node_dir.mkdir(parents=True, exist_ok=True)
    outputs = {}
    for name, command in (
            ("running-config.txt", "show running-config"),
            ("route-map.txt", "show route-map"),
            ("prefix-list.txt", "show ip prefix-list"),
            ("summary.json", "show bgp ipv4 unicast summary json"),
            ("bgp-rib.json", "show bgp ipv4 unicast json")):
        text = query(runtime / "runtime" / node / "bgpd.vty", command, enable=True)
        (node_dir / name).write_text(text, encoding="utf-8")
        outputs[name] = text
    outputs["mgmtd-running-config.txt"] = query(
        runtime / "runtime" / node / "run/frr/lab/mgmtd.vty",
        "show running-config", enable=True)
    (node_dir / "mgmtd-running-config.txt").write_text(
        outputs["mgmtd-running-config.txt"], encoding="utf-8")
    outputs["policy_json"] = {}
    policy_ids = {ACCEPT_ALL}
    policy_ids.update(policy["id"] for policy in materialized["topology"]["policies"]
                      if policy["node"] == node)
    for policy_id in sorted(policy_ids):
        text = query(runtime / "runtime" / node / "bgpd.vty",
                     "show route-map %s json" % policy_id, enable=True)
        filename = "route-map-%s.json" % policy_id
        (node_dir / filename).write_text(text, encoding="utf-8")
        outputs["policy_json"][policy_id] = text
    return outputs


def effective_checks(materialized, compiled, collected):
    checks = []
    for node, outputs in sorted(collected.items()):
        intended = (compiled / "frr" / (node + ".conf")).read_text(encoding="utf-8")
        checks.append(directive_check(
            node, intended,
            outputs["running-config.txt"] + "\n" + outputs["mgmtd-running-config.txt"]))
        checks.extend(effective_peer_checks(materialized, node, outputs["running-config.txt"]))
        checks.append(route_map_check(
            {"id": ACCEPT_ALL, "default": "accept", "statements": []},
            outputs["policy_json"][ACCEPT_ALL]))
        for policy in materialized["topology"]["policies"]:
            if policy["node"] == node:
                checks.append(route_map_check(policy, outputs["policy_json"][policy["id"]]))
    return checks


def selection_origin_checks(materialized, raw_bgp):
    probes = [probe for probe in materialized["injection"]["probes"] if "selection" in probe]
    if not probes:
        return []
    rib = route_table(raw_bgp, "rib", None)
    checks = []
    for probe in probes:
        for candidate_node, candidate in sorted(probe["selection"]["candidates"].items()):
            if not candidate["originate"]:
                continue
            peer = candidate["next_hop"]
            observed = [path for path in rib.get(probe["prefix"], [])
                        if path["peer"] == peer]
            check = {
                "type": "DAEMON_SELECTION_ORIGIN",
                "node": materialized["injection"]["dut"],
                "probe": probe["id"],
                "candidate": candidate_node,
                "prefix": probe["prefix"],
            }
            if len(observed) != 1:
                check.update({
                    "status": "INCOMPLETE",
                    "reason": "expected exactly one static origin candidate",
                    "actual_path_count": len(observed),
                })
                checks.append(check)
                continue
            expected = {
                "valid": True,
                "med": candidate["med"],
                "as_path": ([{"type": 2, "asns": candidate["as_path"]}]
                            if candidate["as_path"] else []),
                "origin": candidate["origin"],
                "next_hops": [peer],
            }
            actual = {key: observed[0].get(key) for key in expected}
            check.update({
                "expected": expected,
                "actual": actual,
                "status": "SATISFIED" if actual == expected else "CONFIG_MISMATCH",
            })
            checks.append(check)
    return checks


def wait_for_sessions(materialized, runtime, output, timeout=45):
    nodes = {node["id"]: node for node in materialized["topology"]["nodes"]}
    required = []
    for node in nodes.values():
        if node["kind"] != "router":
            continue
        for binding in router_bindings(materialized, node["id"]):
            if nodes[binding["remote"]["node"]]["kind"] == "router":
                required.append((node["id"], binding["remote"]["node"], binding["remote"]["ip"]))
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            collected = {node: collect_node(materialized, runtime, node) for node in nodes
                         if nodes[node]["kind"] == "router"}
            session_checks = []
            for node, remote_node, remote_ip in required:
                summary = json.loads(collected[node]["summary.json"])
                session_checks.append(session_check(node, remote_node, remote_ip, summary))
            origin_checks = selection_origin_checks(
                materialized,
                json.loads(collected[materialized["injection"]["dut"]]["bgp-rib.json"]))
            sessions_ready = all(check["status"] == "SATISFIED" for check in session_checks)
            origins_ready = all(check["status"] == "SATISFIED" for check in origin_checks)
            origins_mismatched = any(check["status"] == "CONFIG_MISMATCH"
                                     for check in origin_checks)
            if sessions_ready and (origins_ready or origins_mismatched):
                return collected, session_checks + origin_checks
            last_error = "router-router sessions or static origin candidates are not ready"
        except (OSError, ValueError, RuntimeError) as error:
            last_error = str(error)
        time.sleep(1)
    raise RuntimeError("timed out waiting for daemon evidence: " + str(last_error))


def injection_connectivity(materialized, runtime, output):
    injection = materialized["injection"]
    speaker = injection["speaker"]
    session = next(session for session in materialized["topology"]["sessions"]
                   if session["id"] == injection["session"])
    dut_side = "right" if session["left"] == speaker else "left"
    target = session[dut_side + "_endpoint"]["ip"]
    pid = int((runtime / "runtime" / (speaker + ".pid")).read_text().strip())
    completed = subprocess.run([
        "nsenter", "-t", str(pid), "-U", "-n", "--preserve-credentials",
        "ping", "-c", "1", "-W", "1", target,
    ], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
    text = completed.stdout + completed.stderr
    (output / "evidence" / "injection-ping.txt").write_text(text, encoding="utf-8")
    return {
        "type": "INJECTION_REACHABILITY",
        "speaker": speaker,
        "target_ip": target,
        "return_code": completed.returncode,
        "status": "SATISFIED" if completed.returncode == 0 else "INCOMPLETE",
    }


def cleanup_status(runtime):
    alive = []
    for path in list(runtime.glob("*.pid")) + list(runtime.glob("*/*.pid")):
        try:
            pid = int(path.read_text().strip())
            os.kill(pid, 0)
        except (OSError, ValueError):
            continue
        alive.append({"pid": pid, "pid_file": path.name})
    return {"type": "RUNTIME_CLEANUP", "alive_processes": alive,
            "status": "SATISFIED" if not alive else "INCOMPLETE"}


def daemon_check(compiled, frr_root, output):
    compiled = Path(compiled).resolve()
    frr_root = Path(frr_root).resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    output.mkdir(parents=True, exist_ok=True)
    materialized = read_json(compiled / "materialized.json")
    checks = []
    errors = []
    metadata = None
    plan = output / "plan"
    runtime = output / "runtime"
    try:
        metadata = binary_metadata(frr_root)
        plan = write_plan(compiled, materialized, output)
        runtime.mkdir(parents=True, exist_ok=True)
        run_script("up", plan, runtime, frr_root)
        collected, session_checks = wait_for_sessions(materialized, output, output)
        checks.extend(session_checks)
        checks.append(injection_connectivity(materialized, output, output))
        checks.extend(effective_checks(materialized, compiled, collected))
    except Exception as error:
        errors.append(str(error))
    finally:
        if runtime.exists():
            try:
                run_script("down", plan, runtime)
            except Exception as error:
                errors.append("cleanup failed: " + str(error))
            checks.append(cleanup_status(runtime))
    statuses = {check["status"] for check in checks}
    status = "INCOMPLETE" if errors or "INCOMPLETE" in statuses else \
        "CONFIG_MISMATCH" if "CONFIG_MISMATCH" in statuses else "SATISFIED"
    evidence = {
        "schema_version": "bgptopofuzz.daemon-evidence/v1",
        "level": "daemon-effective",
        "status": status,
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "stack": metadata,
        "checks": checks,
        "errors": errors,
        "runtime_evidence": True,
        "route_or_finding_verdict": False,
    }
    evidence["evidence_sha256"] = semantic_sha256(evidence)
    write_json(output / "daemon-evidence.json", evidence)
    return evidence
