import argparse
import json
from pathlib import Path
import sys

FINDING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FINDING))
from verify_evidence import verify_group


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    record = json.loads((args.evidence_root / "as0/run-record.json").read_text(encoding="utf-8"))
    log = (args.evidence_root / "as0/runtime/X/gobgpd.log").read_text(encoding="utf-8")
    require(record["oracle"]["verdict"] == "INCOMPLETE", "rejected config must not become NO_VIOLATION")
    require(record.get("experiment_error") == "GoBGP policy readback is incomplete",
            "unexpected experiment failure")
    require("pcap" not in record, "rejected config must not reach ProtocolFuzzer injection")
    require(record["process_alive"] is False and record["cleanup_alive"] is False,
            "fixed AS0 daemon unexpectedly remains alive")
    require('"Error":"AS number 0 is reserved"' in log and
            '"Failed to apply initial configuration"' in log,
            "fixed AS0 config was not rejected by policy construction")
    control = verify_group(args.evidence_root, "control", [65020, 65010], [65020, 65020, 65010])
    require(record["stack"]["sha256"] == control["bgpd_sha256"],
            "fixed AS0 and control used different binaries")
    result = {"status": "PASS", "fixed_bgpd_sha256": record["stack"]["sha256"],
              "as0": "POLICY_REJECTED_BEFORE_INJECTION", "control": control,
              "note": "config rejection is an expected fix result, not a second finding"}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
