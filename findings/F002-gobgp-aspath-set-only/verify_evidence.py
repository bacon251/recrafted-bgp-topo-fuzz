import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.fuzzer import parse_ipv4_nlri, parse_malformed_update
from bgptopofuzz.gobgp_experiment import observed_as_path_text
from bgptopofuzz.runner import pcap_update_messages


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    identity = json.loads((package / "source-identity.json").read_text())
    groups = []
    for label in ("head", "release", "release-repeat", "sequence", "allow"):
        record = json.loads((args.evidence_root / label / "run-record.json").read_text())
        positive = label in ("head", "release", "release-repeat")
        verdict = "CONSTRAINT_VIOLATION" if positive else "NO_VIOLATION"
        require(record["oracle"]["verdict"] == verdict, label + ": wrong verdict")
        if positive:
            require(record["oracle"]["code"] == "IMPORT_ROUTE_DENIED_PRESENT", label + ": wrong rule")
        expected_hash = identity["head_bgpd_sha256"] if label == "head" else identity["release_bgpd_sha256"]
        require(record["stack"]["sha256"] == expected_hash, label + ": binary identity differs")
        require(record["process_alive"] is True and record["cleanup_alive"] is False,
                label + ": process lifecycle differs")
        require(record["cleanup_history"]["status"] == "COMPLETE", label + ": cleanup incomplete")
        require((args.evidence_root / label / "runtime-down.log").read_text().strip() == "TOPO_DOWN",
                label + ": topology was not stopped")
        before, after = record["before_rib"], record["after_rib"]
        require(before["status"] == "COMPLETE" and before["route_present"] is False,
                label + ": dirty baseline")
        require(after["status"] == "COMPLETE" and after["stable"] is True,
                label + ": unstable observation")
        received, accepted = after["adj_in"]["paths"], after["global_rib"]["paths"]
        require(len(received) == 1, label + ": missing unique received path")
        prefix = received[0]["nlri"]["prefix"]
        require(prefix == ("203.0.113.0/24" if label == "allow" else "198.51.100.0/24"),
                label + ": wrong prefix")
        text = observed_as_path_text(received[0])
        expected = prefix == "203.0.113.0/24" or re.fullmatch(r"^0$", text) is not None
        require(record["expected_import"] == {prefix: expected}, label + ": expected policy differs")
        require(bool(accepted) == (not expected if positive else expected),
                label + ": actual import decision differs")
        if expected:
            require(len(accepted) == 1 and accepted[0]["peer-address"] == received[0]["peer-address"],
                    label + ": accepted path attribution is ambiguous")
        definitions = record["policy_evidence"]["queries"]["definitions"]["data"]
        definition = next(item for item in definitions if item["name"] == "X-import-T")
        require([(item["name"], item["actions"]["route_action"]) for item in definition["statements"]] ==
                [("allow-P-ALLOW", 1), ("accept-zero-only", 1), ("X-import-T__default", 2)],
                label + ": effective statements differ")
        sets = record["policy_evidence"]["queries"]["as_path_sets"]["data"]
        require(any(item.get("list") == ["^0$"] for item in sets), label + ": effective regex differs")
        pcap = record["pcap"]
        require(pcap["update_confirmed"] is True, label + ": input UPDATE was not confirmed")
        require(hashlib.sha256((args.evidence_root / label / "injection.pcap").read_bytes()).hexdigest() ==
                pcap["pcap_sha256"], label + ": copied pcap differs")
        messages = pcap_update_messages(args.evidence_root / label / "injection.pcap",
                                        "10.0.12.1", "10.0.12.2")
        require(len(messages) == 1, label + ": ambiguous input UPDATE")
        decoded = parse_malformed_update(messages[0])
        require(decoded["attributes"] == pcap["update"]["attributes"], label + ": raw attributes differ")
        require(parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])) == [prefix],
                label + ": raw NLRI differs")
        if positive:
            require(text == "{65010}" and re.fullmatch(r"^0$", text) is None,
                    label + ": the input is not a nonmatching AS_SET")
            as_path = next(item for item in decoded["attributes"] if item["type"] == 2)
            require(as_path["value"] == "01 01 fd f2", label + ": wrong raw AS_SET")
        else:
            require(re.fullmatch(r"^0$", text) is None, label + ": control unexpectedly matches")
        groups.append({"label": label, "verdict": verdict, "as_path_text": text,
                       "expected_import": expected, "actual_import": bool(accepted),
                       "bgpd_sha256": record["stack"]["sha256"]})
    result = {"status": "PASS", "groups": groups,
              "scope": "import-policy bypass in local namespaces; no external-live or FIB claim",
              "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
