import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bgptopofuzz.policy_transform import wire_segments


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_group(root, label, imported, exported):
    record = json.loads((root / label / "run-record.json").read_text(encoding="utf-8"))
    expected_verdict = "CONSTRAINT_VIOLATION" if label == "as0" else "NO_VIOLATION"
    require(record["oracle"]["verdict"] == expected_verdict, label + ": wrong oracle verdict")
    require(record["process_alive"] is True, label + ": daemon did not survive input")
    require(record["cleanup_history"]["status"] == "COMPLETE", label + ": cleanup incomplete")
    require(record["cleanup_alive"] is False, label + ": runner retained a live daemon")
    require((root / label / "runtime-down.log").read_text(encoding="utf-8").strip() == "TOPO_DOWN",
            label + ": runner topology-down record is absent")
    require(record["pcap"]["update_confirmed"] is True, label + ": input UPDATE not verified")
    require(record["pcap"]["pcap_sha256"] == sha256(root / label / "injection.pcap"),
            label + ": input pcap differs from the run record")
    require(record["pcap"]["update"]["sha256"] == record["pcap"]["expected_packet_hashes"][2],
            label + ": projected input differs from captured input")
    after = record["after_rib"]
    require(after["status"] == "COMPLETE" and after["stable"] is True,
            label + ": runtime observation is not stable")
    require(after["route_present"] is True, label + ": expected imported path is absent")
    transform = record["transformation"]
    require(transform["actual_import"][0]["asns"] == imported, label + ": wrong imported AS_PATH")
    require(transform["actual_export"][0]["asns"] == exported, label + ": wrong exported AS_PATH")
    evidence = record["export_pcap"]
    messages = wire_segments_from_capture(root / label / "export.pcap", evidence)
    require([segment["asns"] for segment in messages] == [exported],
            label + ": exported raw AS_PATH differs")
    require(sha256(root / label / "export.pcap"), label + ": export pcap is missing")
    downstream = after["export"]["downstream_rib"]
    require(downstream["status"] == "COMPLETE", label + ": downstream RIB is incomplete")
    require(downstream["route_present"] is (label != "as0"), label + ": wrong downstream result")
    log = (root / label / "gobgpd-N.log").read_text(encoding="utf-8")
    if label == "as0":
        require(transform["code"] == "RESERVED_AS_IN_AS_PATH", "AS0: wrong finding code")
        require('"Error":"AS_PATH contains AS 0"' in log, "AS0: no receiver disposition log")
        require("treated as withdraw" in log, "AS0: receiver did not treat route as withdrawn")
        require(transform["policy_checks"][0]["verdict"] == "INCOMPLETE",
                "AS0: omitted proto3 scalar must not become exact readback proof")
    else:
        require(transform["policy_checks"][0]["verdict"] == "COMPLETE",
                "control: exact nonzero policy action was not verified")
        require("AS_PATH contains AS 0" not in log, "control: unexpected AS 0 rejection")
    return {"label": label, "verdict": expected_verdict, "imported_as_path": imported,
            "exported_as_path": exported, "bgpd_sha256": record["stack"]["sha256"],
            "cleanup": "COMPLETE", "adj_out": "not verified; raw export UPDATE is used"}


def wire_segments_from_capture(path, evidence):
    from bgptopofuzz.runner import pcap_update_messages
    messages = pcap_update_messages(path, evidence["source"], evidence["target"],
                                    not_before=float(evidence["not_before"]),
                                    not_after=evidence["not_after"])
    return wire_segments(messages, "203.0.113.0/24")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--allow-other-binary", action="store_true")
    args = parser.parse_args()
    identity = json.loads((Path(__file__).resolve().parent / "source-identity.json").read_text())
    results = [verify_group(args.evidence_root, "as0", [0, 65010], [65020, 0, 65010]),
               verify_group(args.evidence_root, "control", [65020, 65010],
                            [65020, 65020, 65010])]
    binary_identity_match = all(item["bgpd_sha256"] == identity["bgpd_sha256"] for item in results)
    if not args.allow_other_binary:
        require(binary_identity_match, "bgpd differs from the frozen baseline")
    result = {"status": "PASS", "groups": results,
              "scope": "local config-gated semantic violation; not external-live",
              "baseline_source_commit": identity["source_commit"],
              "binary_identity_match": binary_identity_match,
              "source_note": "hash identity does not independently prove build provenance",
              "evidence_root": str(args.evidence_root.resolve())}
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


if __name__ == "__main__":
    main()
