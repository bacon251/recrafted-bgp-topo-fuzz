import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from bgptopofuzz.frr_runtime import binary_metadata
from bgptopofuzz.fuzzer import make_withdraw, parse_malformed_update
from bgptopofuzz.jsonutil import write_json
from scenario import (
    aggregate_communities, aggregate_snapshot_rule, contributor_union,
    downstream_communities, sessions_established,
)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def prefixes(raw):
    result = []
    while raw:
        length = raw[0]
        size = (length + 7) // 8
        if length > 32 or len(raw) < size + 1:
            raise ValueError("invalid IPv4 NLRI")
        address = ipaddress.IPv4Address(raw[1:size + 1].ljust(4, b"\0"))
        result.append(str(ipaddress.IPv4Network((address, length))))
        raw = raw[size + 1:]
    return result


def export_state(path, source, target):
    fields = ["frame.number", "frame.time_epoch", "tcp.stream", "tcp.seq", "tcp.payload"]
    command = ["tshark", "-r", str(path), "-Y",
               "bgp.type == 2 && ip.src == %s && ip.dst == %s" % (source, target),
               "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    lines = subprocess.check_output(command, text=True, timeout=30).splitlines()
    segments = []
    for line in lines:
        values = line.split("\t")
        if len(values) != len(fields) or not values[-1]:
            raise ValueError("incomplete export TCP segment")
        frame, epoch, stream, sequence, payload = values
        segments.append((int(sequence), int(frame), epoch, bytes.fromhex(payload), stream))
    if len({item[-1] for item in segments}) != 1:
        raise ValueError("export UPDATEs do not belong to one TCP stream")
    stream = segments[0][-1]
    segments.sort()
    data = bytearray()
    frames = []
    base = segments[0][0]
    for sequence, frame, epoch, payload, _ in segments:
        offset = sequence - base
        if offset > len(data):
            raise ValueError("export TCP stream has a gap")
        overlap = min(len(payload), len(data) - offset)
        if data[offset:offset + overlap] != payload[:overlap]:
            raise ValueError("conflicting TCP retransmission")
        data.extend(payload[overlap:])
        frames.append({"number": frame, "epoch": epoch,
                       "payload_sha256": hashlib.sha256(payload).hexdigest()})
    state = {}
    messages = []
    decoded_updates = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 19 or data[offset:offset + 16] != b"\xff" * 16:
            raise ValueError("invalid export BGP marker or header")
        size = int.from_bytes(data[offset + 16:offset + 18], "big")
        if size < 19 or offset + size > len(data):
            raise ValueError("incomplete export BGP message")
        message = bytes(data[offset:offset + size])
        if message[18] != 2:
            raise ValueError("update-only stream has a different message type")
        decoded = parse_malformed_update(message)
        if not decoded["complete"] or decoded["errors"]:
            raise ValueError("invalid export UPDATE")
        attributes = {item["type"]: bytes.fromhex(item["value"]) for item in decoded["attributes"]}
        community = attributes.get(8, b"")
        if len(community) % 4:
            raise ValueError("invalid community length")
        values = sorted("%d:%d" % (int.from_bytes(community[index:index + 2], "big"),
                                   int.from_bytes(community[index + 2:index + 4], "big"))
                        for index in range(0, len(community), 4))
        for prefix in prefixes(bytes.fromhex(decoded["nlri_hex"])):
            state[prefix] = values
        withdrawn_length = int.from_bytes(message[19:21], "big")
        for prefix in prefixes(message[21:21 + withdrawn_length]):
            state.pop(prefix, None)
        messages.append(hashlib.sha256(message).hexdigest())
        decoded_updates.append({"hex": message.hex(), "attributes": decoded["attributes"],
                                "nlri": prefixes(bytes.fromhex(decoded["nlri_hex"])),
                                "withdrawn": prefixes(bytes.fromhex(decoded["withdrawn_hex"]))})
        offset += size
    return {"state": state, "messages": messages, "frames": frames, "updates": decoded_updates,
            "tcp_stream": stream, "pcap_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("positive")
    parser.add_argument("quiesced")
    parser.add_argument("no_map")
    parser.add_argument("--compiled", default=str(Path(__file__).resolve().parents[1] / "intermediate"))
    parser.add_argument("--frr-root", action="append", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    binaries = [binary_metadata(Path(root).resolve()) for root in args.frr_root]
    checks = []
    records = []
    for name, root, wanted in (("rescan", args.positive, "CONSTRAINT_VIOLATION"),
                               ("quiesced", args.quiesced, "NO_VIOLATION"),
                               ("no-map", args.no_map, "NO_VIOLATION")):
        root = Path(root).resolve()
        record = read_json(root / "run-record.json")
        materialized = read_json(Path(args.compiled) / "materialized.json")
        binding = read_json(Path(args.compiled) / "fuzzer-binding.json")
        assert record["stack"] in binaries
        wire_a = read_json(Path(args.compiled) / "P-A-wire.json")
        wire_b = read_json(Path(args.compiled) / "P-B-wire.json")
        withdraw = make_withdraw(bytes.fromhex(wire_a["packets"][2]["update"]["nlri_hex"]))
        expected_wire = [bytes.fromhex(wire_a["packets"][index]["hex"]) for index in (0, 1, 2)] + [
            bytes.fromhex(wire_b["packets"][2]["hex"]), withdraw]
        actual_hashes = [hashlib.sha256(item).hexdigest() for item in expected_wire]
        assert record["wire"]["actual_sha256"] == actual_hashes == record["wire"]["expected_sha256"]
        assert record["wire"]["update_confirmed"] and record["wire"]["same_stream_and_bidirectional_handshake"]
        assert not any(row.get("bgp.notify.major_error") or row.get("bgp.notify.minor_error_update")
                       for row in record["wire"]["rows"])
        assert record["speaker"]["status"] == "COMPLETE" and record["speaker_returncode"] == 0
        assert record["process_alive"] is True and not record.get("cleanup_errors")
        assert record["session_checks"] and all(item["status"] == "SATISFIED"
                                                 for item in record["session_checks"])
        initial = read_json(root / "initial-observation.json")
        final = read_json(root / "withdrawn-observation.json")
        aggregate = next(item["prefix"] for item in materialized["injection"]["probes"]
                         if item["id"] == "P-AGG")
        initial_union = sorted(contributor_union(materialized, initial))
        expected = sorted(contributor_union(materialized, final))
        assert initial_union and set(initial_union) - set(expected)
        assert record["removal_witness"] == sorted(set(initial_union) - set(expected))
        assert record["expected"]["community_after_withdraw"] == expected
        actual = sorted(aggregate_communities(final, aggregate))
        assert actual == record["actual"]["communities_after_withdraw"]
        assert downstream_communities(final, aggregate) == set(record["propagation"]["actual"])
        assert final["export_policy_check"]["status"] == "SATISFIED"
        assert sessions_established(final)
        for phase in ("initial", "withdrawn") + (("rescan",) if name == "rescan" else ()):
            history = [json.loads(line) for line in (root / phase / "stability.jsonl").read_text().splitlines()]
            complete = [row for row in history if row["satisfied"]]
            assert len(complete) >= 2
            last = complete[-1]
            comparisons = {key: value for key, value in last.items() if key.startswith("same_")}
            assert comparisons and all(comparisons.values())
            snapshot = read_json(root / (phase + "-observation.json"))
            assert sessions_established(snapshot)
            assert snapshot["export_policy_check"]["status"] == "SATISFIED"
            if phase != "withdrawn":
                assert aggregate_communities(snapshot, aggregate) == contributor_union(materialized, snapshot)
        if name == "rescan":
            assert record["startup_quiesce"]["aggregate_processed_before_injection"] is True
            assert record["rescan_summary"]["metric"] == 200
            assert any(item["command"] == "set metric 200" and item["status"] == 0
                       for item in record["rescan_config"])
            assert not record["has_aggregate_route_map"] is False
        if name == "no-map":
            assert record["has_aggregate_route_map"] is False
        injection_session = next(item for item in materialized["topology"]["sessions"]
                                 if item["id"] == materialized["injection"]["session"])
        export_session = next(item for item in materialized["topology"]["sessions"]
                              if item["id"] != injection_session["id"] and
                              materialized["injection"]["dut"] in (item["left"], item["right"]))
        side = "left" if export_session["left"] == materialized["injection"]["dut"] else "right"
        other = "right" if side == "left" else "left"
        exported = export_state(root / "export.pcap", export_session[side + "_endpoint"]["ip"],
                                export_session[other + "_endpoint"]["ip"])
        assert aggregate in exported["state"]
        assert exported["state"][aggregate] == expected if wanted == "NO_VIOLATION" else \
            exported["state"][aggregate] == actual
        oracle = aggregate_snapshot_rule(materialized, initial, final, aggregate,
                                         export=exported["state"][aggregate])
        expected_oracle_status = "CONSTRAINT_VIOLATION" if wanted == "CONSTRAINT_VIOLATION" \
            else "SATISFIED"
        assert oracle["status"] == expected_oracle_status
        assert oracle["expected"] == expected
        assert oracle["actual"] == {"dut": actual, "downstream": record["propagation"]["actual"],
                                    "export": exported["state"][aggregate]}
        assert oracle["coverage"] == ["downstream", "dut", "export"]
        assert record["verdict"] == wanted
        checks.append({"case": name, "status": "PASS", "verdict": wanted,
                       "initial": initial_union, "expected": expected, "actual": actual,
                       "export_actual": exported["state"][aggregate], "oracle": oracle})
        records.append({"case": name, "root": str(root), "stack": record["stack"],
                        "wire_sha256": record["wire"]["pcap_sha256"],
                        "export": exported})
    write_json(args.output, {"status": "PASS", "checks": checks, "records": records})
    print(json.dumps({"status": "PASS", "checks": checks}, sort_keys=True))


if __name__ == "__main__":
    main()
