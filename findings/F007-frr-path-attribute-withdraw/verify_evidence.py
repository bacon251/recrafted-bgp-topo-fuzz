import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.path_attribute_filter import path_attribute_withdraw_rule
from bgptopofuzz.frr_observer import path_attribute_configuration


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--intermediate", type=Path,
                        default=Path(__file__).resolve().parent / "intermediate")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    identity = json.loads((package / "source-identity.json").read_text())
    groups = []
    for label in ("withdraw", "baseline"):
        expected = "CONSTRAINT_VIOLATION" if label == "withdraw" else "NO_VIOLATION"
        group = json.loads((args.evidence_root / label / "group-result.json").read_text())
        require(group["verdict"] == expected and group["comparison"]["equal"] is True,
                label + ": group verdict or replay comparison differs")
        require(group["stack"]["bgpd_sha256"] == identity["bgpd_sha256"] and
                group["stack"]["zebra_sha256"] == identity["zebra_sha256"],
                label + ": binary identity differs")
        require(group["protocol_fuzzer_sha256"] == identity["protocol_fuzzer_sha256"],
                label + ": fuzzer identity differs")
        require(len(group["attempts"]) == 2 and all(
            attempt["verdict"] == expected and not attempt["errors"] and
            set(group["required_witnesses"]).issubset(attempt["witnesses"])
            for attempt in group["attempts"]), label + ": replay or witness coverage failed")
        materialized = json.loads((args.intermediate / (label + "-compiled") /
                                   "materialized.json").read_text())
        binding = json.loads((args.intermediate / (label + "-compiled") /
                              "fuzzer-binding.json").read_text())
        constraints = json.loads((args.intermediate / (label + "-constraints.json")).read_text())
        wire = json.loads((args.intermediate / (label + "-projection") /
                           "seeds/P-ALLOW/wire.json").read_text())
        for replay in ("replay-01", "replay-02"):
            root = args.evidence_root / label / replay / "seeds/P-ALLOW"
            record = json.loads((root / "run-record.json").read_text())
            require(record["cleanup"]["status"] == "SATISFIED", label + ": cleanup failed")
            require(record["pcap"]["update_confirmed"] is True, label + ": wire not confirmed")
            require(record["pcap"].get("capture_completed") is True and
                    hashlib.sha256((root / "injection.pcap").read_bytes()).hexdigest() ==
                    record["pcap"].get("final_pcap_sha256"), label + ": final pcap hash differs")
            actual_attrs = record["pcap"]["update"]["attributes"]
            originator = [item for item in actual_attrs if item["type"] == 9]
            require(len(originator) == 1 and originator[0]["flags"] == 128 and
                    originator[0]["value"] == "c0 00 02 09", label + ": invalid ORIGINATOR_ID witness")
            after = record["after"]
            config = after["nodes"]["X"].get("path_attribute_config", {})
            running = (args.intermediate / (label + "-daemon") / "evidence/X" /
                       "running-config.txt").read_text()
            require(path_attribute_configuration(running, "10.0.12.1") ==
                    ([9] if label == "withdraw" else []), label + ": raw daemon configuration differs")
            if label == "withdraw":
                require(config == {"10.0.12.1": [9]}, label + ": effective configuration missing")
            else:
                require("10.0.12.1" not in config, label + ": control unexpectedly enables withdrawal")
            recomputed = path_attribute_withdraw_rule(
                materialized, binding, record["before"], after, wire, record["pcap"],
                next(item for item in materialized["injection"]["probes"] if item["id"] == "P-ALLOW"),
                constraints)
            wanted_rule = expected if label == "withdraw" else "NOT_APPLICABLE"
            require(recomputed["status"] == wanted_rule, label + ": independent Oracle differs")
            require(any(rule.get("code") == "PATH_ATTRIBUTE_WITHDRAW_BYPASSED"
                        for rule in record["oracle"]["rules"]) == (label == "withdraw"),
                    label + ": saved rule differs")
            actual = after["nodes"]["X"]["rib"].get("203.0.113.0/24", [])
            require(len(actual) == 1 and actual[0]["peer"] == "10.0.12.1" and
                    actual[0]["valid"] is True and actual[0]["as_path"] ==
                    [{"type": 2, "asns": [65010]}], label + ": accepted path differs")
        groups.append({"label": label, "verdict": expected, "replays": 2,
                       "accepted_path": True, "input_attribute": 9,
                       "effective_config": config})
    result = {"status": "PASS", "source_commit": identity["source_commit"],
              "scope": "config-gated eBGP attribute-disposition bypass; not external-live",
              "groups": groups, "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
