import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.community_update import community_update_rule, community_wire_states
from bgptopofuzz.runner import pcap_update_messages


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--source-identity", type=Path)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    identity_path = args.source_identity or package / "source-identity.json"
    identity = json.loads(identity_path.read_text())
    results = []
    for label in ("positive", "control"):
        root = args.evidence_root / label
        group = json.loads((root / "group-result.json").read_text())
        wanted = "CONSTRAINT_VIOLATION" if label == "positive" else "NO_VIOLATION"
        require(group["verdict"] == wanted, label + ": wrong group verdict")
        require(group["comparison"]["equal"] is True, label + ": replay mismatch")
        require(group["stack"]["bgpd_sha256"] == identity["bgpd_sha256"], label + ": wrong binary")
        require(all(not attempt["errors"] for attempt in group["attempts"]), label + ": execution errors")
        binding = json.loads((package / "intermediate" /
                              ("base-compiled" if label == "positive" else "control-compiled") /
                              "fuzzer-binding.json").read_text())
        for replay in ("replay-01", "replay-02"):
            seed = root / replay / "seeds/P-ALLOW"
            record = json.loads((seed / "run-record.json").read_text())
            after = record["after"]
            update = after["policy_update"]
            require(record["cleanup"]["status"] == "SATISFIED", label + ": cleanup failed")
            require(record["pcap"]["update_confirmed"] is True, label + ": input not confirmed")
            require(update["initial_entries"] == ["65000:1"], label + ": wrong initial list")
            require(update["updated_entries"] == ["65000:1", "65000:2"],
                    label + ": updated list was not effective")
            require(update["pre_update_path"] == ["65000:1"], label + ": wrong initial transform")
            require(update["status"] == "COMPLETE", label + ": incomplete policy update")
            input_frame = record["pcap"]["update"]["frame"]
            input_time = next(row["frame.time_epoch"] for row in record["pcap"]["rows"]
                              if row["frame.number"] == input_frame)
            export = json.loads((package / "intermediate" /
                                 ("base-compiled" if label == "positive" else "control-compiled") /
                                 "materialized.json").read_text())
            session = next(item for item in export["topology"]["sessions"] if item["id"] == "X-N-v4")
            messages = pcap_update_messages(seed / "export.pcap", "10.0.23.1", "10.0.23.2",
                                            not_before=float(input_time),
                                            not_after=after["collection"]["observed_at"])
            states = community_wire_states(messages, "203.0.113.0/24")
            require(states and states[-1] == (["65000:1"] if label == "positive" else
                                              ["65000:1", "65000:2"]), label + ": raw export differs")
            result = community_update_rule(
                export, binding, after, messages, "P-ALLOW")
            require(result["status"] == wanted, label + ": recomputed Oracle differs")
            if label == "positive":
                require(result["code"] == "STALE_POLICY_SET_REFERENCE", "positive: wrong code")
                require(update["trigger_route_map"] is False, "positive: unexpected trigger")
            else:
                require(update["trigger_route_map"] is True, "control: missing trigger")
                require("set metric 0" in update["commands"], "control: missing route-map event")
        results.append({"label": label, "verdict": wanted, "replays": 2,
                        "raw_export": states[-1], "effective_list": update["updated_entries"]})
    result = {"status": "PASS", "groups": results,
              "scope": "ordinary peer config-gated stale policy result; not external-live",
              "source_identity": str(identity_path.resolve()),
              "bgpd_sha256": identity["bgpd_sha256"],
              "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
