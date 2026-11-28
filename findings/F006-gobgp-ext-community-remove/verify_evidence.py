import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.policy_transform import (
    api_extended_communities, evaluate_extended_community_remove,
)
from bgptopofuzz.runner import pcap_update_messages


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
    results = []
    for label in ("unmatched-01", "unmatched-02", "baseline-01", "baseline-02", "matched"):
        root = args.evidence_root / label
        record = json.loads((root / "run-record.json").read_text())
        require(record["stack"] == {"version": identity["version"],
                                    "sha256": identity["bgpd_sha256"]}, label + ": binary differs")
        require(record["protofuzzer_sha256"] == identity["protocol_fuzzer_sha256"],
                label + ": fuzzer differs")
        require(record["replays"] == 1 and record["fuzzer_return_code"] == 0,
                label + ": execution differs")
        require(record["process_alive"] is True and record["cleanup_alive"] is False,
                label + ": process lifecycle differs")
        require(record["after_history"]["status"] == "COMPLETE" and
                len(record["after_history"]["observations"]) == 1 and
                record["after_history"]["observations"][0]["stable"] is True,
                label + ": replay observation is incomplete")
        require(record["cleanup_history"]["status"] == "COMPLETE" and
                record["cleaned"]["status"] == "COMPLETE", label + ": cleanup incomplete")
        before, after = record["before_rib"], record["after_rib"]
        require(before["status"] == "COMPLETE" and before["route_present"] is False,
                label + ": baseline is dirty")
        require(after["status"] == "COMPLETE" and after["stable"] is True,
                label + ": unstable after observation")
        require(len(after["adj_in"]["paths"]) == len(after["global_rib"]["paths"]) == 1,
                label + ": path attribution is ambiguous")
        received, accepted = after["adj_in"]["paths"][0], after["global_rib"]["paths"][0]
        require(received["nlri"] == accepted["nlri"] == {"prefix": "203.0.113.0/24"},
                label + ": prefix differs")
        require(received["peer-address"] == accepted["peer-address"] == "10.0.12.1" and
                after["neighbor"]["established"] is True, label + ": source or session differs")
        require(hashlib.sha256((root / "injection.pcap").read_bytes()).hexdigest() ==
                record["pcap"]["pcap_sha256"], label + ": pcap hash differs")
        require(record["pcap"]["update_confirmed"] is True and
                record["pcap"]["checks"]["speaker_malformed_attributes"],
                label + ": input wire differs")
        messages = pcap_update_messages(root / "injection.pcap", "10.0.12.1", "10.0.12.2")
        require(len(messages) == 1, label + ": input UPDATE is not unique")
        expected_verdict = "CONSTRAINT_VIOLATION" if label.startswith("unmatched") else "NO_VIOLATION"
        require(record["oracle"]["verdict"] == expected_verdict, label + ": wrong verdict")
        compiled = args.intermediate / ("baseline-compiled" if label.startswith("baseline") else "compiled")
        if not compiled.is_dir():
            compiled = args.intermediate / ("accept-compiled" if label.startswith("baseline")
                                            else "remove-compiled")
        binding = json.loads((compiled / "fuzzer-binding.json").read_text())
        require(binding["transport"] == {"role": "active", "source_ip": "10.0.12.1",
                                        "source_port": 0, "target_ip": "10.0.12.2", "target_port": 179},
                label + ": binding differs")
        transform = record.get("extended_community_transformation")
        input_values = api_extended_communities(received)
        actual_values = api_extended_communities(accepted)
        if label.startswith("baseline"):
            require(transform is None and input_values == actual_values,
                    label + ": no-action path changed ECs")
        else:
            recomputed = evaluate_extended_community_remove(
                record["policy_evidence"], "X", after, messages)
            require(recomputed["verdict"] == expected_verdict and
                    recomputed["input"] == input_values and recomputed["actual"] == actual_values,
                    label + ": recomputed Oracle differs")
            require(transform == recomputed, label + ": saved transformation differs")
        if label.startswith("unmatched"):
            require(sorted(input_values) == ["0002fdf200000032", "4003fdf2000000c8"] and
                    actual_values == ["0002fdf200000032"], label + ": wrong positive evidence")
            require(transform["expected"] == sorted(input_values), label + ": wrong expectation")
        if label == "matched":
            require(input_values == ["0002fdf200000064"] and actual_values == [],
                    label + ": exact-removal control differs")
        results.append({"label": label, "verdict": expected_verdict,
                        "input_ec": input_values, "accepted_ec": actual_values})
    result = {"status": "PASS", "scope": "config-gated policy transformation; not external-live",
              "source_commit": identity["source_commit"], "groups": results,
              "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
