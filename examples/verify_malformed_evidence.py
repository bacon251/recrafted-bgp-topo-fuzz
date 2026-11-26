import hashlib
import json
from datetime import datetime
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bgptopofuzz.gobgp_experiment import validate_policy_evidence
from bgptopofuzz.jsonutil import read_json, write_json

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/t10-findings"
MATERIALIZED = read_json(ROOT / "build/t02-base/materialized.json")
CASES = {case["id"]: case for case in read_json(ROOT / "examples/malformed-cases.json")}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def commit(path):
    return subprocess.check_output(["git", "-C", str(ROOT / path), "rev-parse", "HEAD"], text=True).strip()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def go_finding(finding_id, stem, case_id, old_version, new_version, marker, route_expected):
    old = read_json(OUT / (stem + "-original/run-record.json"))
    new = read_json(OUT / (stem + "-fixed/run-record.json"))
    require(old["case"] == case_id == new["case"], finding_id + ": case mismatch")
    require(old["pcap"]["update_confirmed"] and new["pcap"]["update_confirmed"], finding_id + ": wire")
    require(old["pcap"]["update"]["sha256"] == new["pcap"]["update"]["sha256"], finding_id + ": input changed")
    require(old["oracle"]["code"] == "GOBGP_PROCESS_PANIC", finding_id + ": original verdict")
    require(not old["process_alive"], finding_id + ": original process")
    require('"msg":"Peer Up"' in (OUT / (stem + "-original/gobgpd.log")).read_text(), finding_id + ": no Established")
    require(marker in (OUT / (stem + "-original/gobgpd.log")).read_text(), finding_id + ": panic site")
    require(new["oracle"]["verdict"] == "NO_VIOLATION", finding_id + ": fixed verdict")
    require(new["process_alive"] and not new["cleanup_alive"], finding_id + ": fixed process")
    require(new["before_rib"]["status"] == "COMPLETE", finding_id + ": before")
    require(new["after_rib"]["status"] == "COMPLETE" and new["after_rib"]["stable"], finding_id + ": after")
    require(new["after_rib"]["route_present"] == route_expected, finding_id + ": global RIB")
    if case_id == "gobgp-confed-empty-aspath":
        require(new["after_rib"]["adj_in"]["status"] == "NOT_APPLICABLE", finding_id + ": notification view")
        require(new["after_rib"]["pre_policy_route_present"] is None, finding_id + ": terminal adj-in")
        require(new["oracle"]["disposition_evidence"][0]["bgp.notify.minor_error_update"] == "11",
                finding_id + ": notification subcode")
    else:
        require(new["after_rib"]["pre_policy_route_present"] == route_expected, finding_id + ": adj-in")
    if case_id == "gobgp-prefix-sid-structure-length":
        require(all(attribute.get("type") != 40
                    for path in new["after_rib"]["global_rib"]["paths"]
                    for attribute in path.get("attrs", [])),
                finding_id + ": Prefix-SID was not discarded")
    for suffix, record in (("original", old), ("fixed", new)):
        directory = OUT / (stem + "-" + suffix)
        require(record["before_rib"]["status"] == "COMPLETE", finding_id + ": preflight")
        require(record["policy_evidence"]["status"] == "COMPLETE", finding_id + ": policy")
        validate_policy_evidence(MATERIALIZED, "X", record["policy_evidence"])
        version = record["stack"]["version"].removeprefix("gobgpd version ")
        require(record["stack"]["sha256"] == sha(ROOT / ("build/gobgp-v%s-bin" % version)), finding_id + ": binary")
        require(record["pcap"]["pcap_sha256"] == sha(directory / "injection.pcap"), finding_id + ": pcap hash")
        require((directory / "execution-command.json").is_file(), finding_id + ": command")
        require((directory / "fuzzer.log").is_file(), finding_id + ": fuzzer log")
    print("PASS", finding_id, case_id, old["pcap"]["update"]["sha256"])
    return {
        "id": finding_id, "case": case_id, "stack": "gobgp",
        "vulnerable_version": old_version, "fixed_version": new_version,
        "vulnerable_binary_sha256": old["stack"]["sha256"], "fixed_binary_sha256": new["stack"]["sha256"],
        "vulnerable_source_commit": commit("build/gobgp-v" + old_version),
        "fixed_source_commit": commit("build/gobgp-v" + new_version),
        "update_sha256": old["pcap"]["update"]["sha256"], "panic_site": marker,
        "expected_route_present_on_fixed": route_expected,
        "vulnerable_verdict": old["oracle"]["verdict"], "fixed_verdict": new["oracle"]["verdict"],
        "vulnerable_evidence": "build/t10-findings/" + stem + "-original/",
        "fixed_evidence": "build/t10-findings/" + stem + "-fixed/",
        "specification": CASES[case_id]["spec"],
    }


findings = [
    go_finding("T10-F002", "gobgp-next-hop", "gobgp-next-hop-length", "4.3.0", "4.7.0", "validate.go:137", False),
    go_finding("T10-F003", "gobgp-as4", "gobgp-as4-path-index", "4.2.0", "4.7.0", "message.go:206", False),
    go_finding("T10-F004", "gobgp-confed", "gobgp-confed-empty-aspath", "4.3.0", "4.7.0", "validate.go:162", False),
    go_finding("T10-F005", "gobgp-prefix-sid", "gobgp-prefix-sid-structure-length", "4.3.0", "4.8.0", "prefix_sid.go:561", True),
]
control = read_json(OUT / "gobgp-prefix-sid-valid/run-record.json")
require(control["oracle"]["verdict"] == "NO_VIOLATION", "valid Prefix-SID")
require(control["after_rib"]["route_present"] and control["after_rib"]["pre_policy_route_present"], "valid RIB")
require(any(attribute.get("type") == 40 for path in control["after_rib"]["global_rib"]["paths"]
            for attribute in path.get("attrs", [])), "valid Prefix-SID was not preserved")
validate_policy_evidence(MATERIALIZED, "X", control["policy_evidence"])
print("PASS valid Prefix-SID control and policy readback")

old_root = ROOT / "build/t10-frr-aigp-group-original-final"
new_root = ROOT / "build/t10-frr-aigp-group-fixed-final"
old_group = read_json(old_root / "group-result.json")
new_group = read_json(new_root / "group-result.json")
require(old_group["verdict"] == "CONSTRAINT_VIOLATION", "FRR original group")
require(new_group["verdict"] == "NO_VIOLATION", "FRR fixed group")
require(len(old_group["attempts"]) == len(new_group["attempts"]) == 2, "FRR replay count")
require(old_group["comparison"]["equal"] and new_group["comparison"]["equal"], "FRR replay comparison")
old_wire = new_wire = None
for replay in (1, 2):
    old_summary = read_json(old_root / ("replay-%02d-summary.json" % replay))
    new_summary = read_json(new_root / ("replay-%02d-summary.json" % replay))
    require(len(old_summary["seeds"]) == len(new_summary["seeds"]) == 4, "FRR base witnesses")
    old_seed = next(seed for seed in old_summary["seeds"] if seed["probe"] == "P-AIGP-ALLOW")
    new_seed = next(seed for seed in new_summary["seeds"] if seed["probe"] == "P-AIGP-ALLOW")
    require(old_seed["oracle"]["verdict"] == "CONSTRAINT_VIOLATION", "FRR original replay")
    require(new_seed["oracle"]["verdict"] == "NO_VIOLATION", "FRR fixed replay")
    require(old_seed["pcap"]["update_confirmed"] and new_seed["pcap"]["update_confirmed"], "FRR wire")
    require(old_seed["cleanup"]["status"] == new_seed["cleanup"]["status"] == "SATISFIED", "FRR cleanup")
    require(any(issue["code"] == "MALFORMED_ROUTE_WITHDRAWN" for issue in old_seed["oracle"]["issues"]), "FRR disposition")
    for stage in new_seed["oracle"]["rules"][0]["actual"]["stages"]:
        require(stage["paths"], "FRR route missing at " + stage["stage"])
        require(all(path["aigp"] is None for path in stage["paths"]), "FRR AIGP retained")
    if old_wire is None:
        old_wire, new_wire = old_seed["pcap"]["update"]["sha256"], new_seed["pcap"]["update"]["sha256"]
    require(old_seed["pcap"]["update"]["sha256"] == old_wire, "FRR original wire changes")
    require(new_seed["pcap"]["update"]["sha256"] == new_wire, "FRR fixed wire changes")
require(old_wire == new_wire, "FRR trigger changed")
require(old_group["stack"]["bgpd_sha256"] == "cfa58bd259fdea204be03044097390770740801540c7d12683dc1a8ec3b5ed56", "FRR original binary")
require(new_group["stack"]["bgpd_sha256"] == sha(ROOT / "build/frr-10.7.1-aigp-fix-standard-root/usr/lib/frr/bgpd"), "FRR fixed binary")
actual_patch = subprocess.check_output(["git", "-C", str(ROOT / "build/frr-10.7.1-aigp-fix"), "diff", "--", "bgpd/bgp_attr.c"], text=True)
require(actual_patch == (ROOT / "bgptopofuzz/assets/frr-aigp-malformed-fix.patch").read_text(), "FRR patch differs")
print("PASS T10-F001 FRR AIGP two original and two fixed full-witness groups")
findings.insert(0, {
    "id": "T10-F001", "case": "frr-aigp-flag-trans", "stack": "frr",
    "vulnerable_version": "10.7.1", "fixed_version": "10.7.1 + one-line upstream backport",
    "vulnerable_binary_sha256": old_group["stack"]["bgpd_sha256"],
    "fixed_binary_sha256": new_group["stack"]["bgpd_sha256"],
    "vulnerable_source_commit": "f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1",
    "fixed_source_commit": "f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1",
    "upstream_fix_commit": "1f731e4f993b57681f307e74d5a3aedd21bcfc8d",
    "update_sha256": old_wire, "panic_site": None,
    "expected_route_present_on_fixed": True,
    "vulnerable_verdict": old_group["verdict"], "fixed_verdict": new_group["verdict"],
    "vulnerable_evidence": "build/t10-frr-aigp-group-original-final/",
    "fixed_evidence": "build/t10-frr-aigp-group-fixed-final/",
    "specification": CASES["frr-aigp-flag-trans"]["spec"],
})
for finding in findings:
    finding.update(
        classification="historical-fixed-version regression reproduction; not a new disclosure",
        reachability="config-gated local network namespaces; no external-live claim",
        evidence_level="runtime-confirmed",
        same_class="BGP UPDATE malformed path-attribute error handling")
write_json(OUT / "verification.json", {
    "schema_version": "bgptopofuzz.malformed-evidence-verification/v1",
    "status": "VERIFIED", "verified_at": datetime.now().astimezone().isoformat(),
    "command": "python3 examples/verify_malformed_evidence.py",
    "stacks": ["frr", "gobgp"], "defect_count": len(findings),
    "go_toolchain": subprocess.check_output(["build/go-toolchain/go/bin/go", "version"], text=True).strip(),
    "findings": findings,
    "valid_control": "build/t10-findings/gobgp-prefix-sid-valid/run-record.json",
    "scope": "Five independently triggered historical error-handling defects; not five new CVEs.",
    "rollback": "git -C build/frr-10.7.1-aigp-fix apply -R \"$PWD/bgptopofuzz/assets/frr-aigp-malformed-fix.patch\"",
    "coverage_boundary": "No external-live or arbitrary per-peer-policy claim. GoBGP global-RIB policy is limited to one import and one export policy per node.",
})
print("VERIFIED", len(findings), "defects across two stacks")
