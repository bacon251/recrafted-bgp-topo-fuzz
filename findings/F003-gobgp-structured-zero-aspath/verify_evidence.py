import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.gobgp_structured import contains_zero_segment


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    identity = json.loads((package / "source-identity.json").read_text())
    patch_hash = sha256(package / "fix/apiutil-zero-segment.patch")
    results = []
    records = []
    for label in ("original", "fixed"):
        record = json.loads((args.evidence_root / label / "run-record.json").read_text())
        original = label == "original"
        records.append(record)
        expected = "CONSTRAINT_VIOLATION" if original else "NO_VIOLATION"
        require(record["oracle"]["verdict"] == expected, label + ": wrong verdict")
        require(record["api"]["status"] == ("ACCEPTED" if original else "REJECTED"),
                label + ": wrong API outcome")
        require(record["before_rib"]["status"] == "COMPLETE" and
                record["before_rib"]["route_present"] is False, label + ": nonempty baseline")
        require(record["after_rib"]["status"] == "COMPLETE", label + ": RIB query failed")
        stored = contains_zero_segment(record["after_rib"]["paths"])
        require(stored is original, label + ": zero-ASN RIB state differs")
        require(contains_zero_segment(record["api"]) is original, label + ": API RIB differs")
        require(record["process_alive"] is True and record["cleanup_alive"] is False and
                record["topology_down"] == "TOPO_DOWN", label + ": process cleanup differs")
        require(record["client_returncode"] == 0, label + ": management client failed")
        require(record["source_commit"] == identity["head_commit"], label + ": source identity differs")
        require(record["stack"]["sha256"] == identity[label + "_bgpd_sha256"],
                label + ": bgpd identity differs")
        if not original:
            require(record["source_patch_sha256"] == patch_hash, "fixed: wrong patch identity")
            require("at least one AS number" in record["api"]["error"],
                    "fixed: missing validation error")
        results.append({"label": label, "verdict": expected, "api": record["api"]["status"],
                        "stored_zero_segment": stored, "bgpd_sha256": record["stack"]["sha256"]})
    require(records[0]["client_sha256"] == records[1]["client_sha256"],
            "original/fixed client binaries differ")
    require(records[0]["case"] == records[1]["case"] and
            records[0]["prefix"] == records[1]["prefix"],
            "original/fixed structured inputs differ")
    result = {"status": "PASS", "groups": results, "same_client": True,
              "scope": "local-control bug-only; no remote or peer-UPDATE claim",
              "native_wire_invariant": "native/original.log records parser rejection of the serialized zero-count segment",
              "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
