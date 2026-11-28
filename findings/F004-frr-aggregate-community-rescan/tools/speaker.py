import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import time

from bgptopofuzz.fuzzer import make_withdraw, parse_malformed_update, parse_open


def write_atomic(path, value):
    temporary = Path(str(path) + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def receive_exact(connection, length):
    chunks = bytearray()
    while len(chunks) < length:
        chunk = connection.recv(length - len(chunks))
        if not chunk:
            raise RuntimeError("BGP peer closed the connection")
        chunks.extend(chunk)
    return bytes(chunks)


def receive_message(connection):
    header = receive_exact(connection, 19)
    if header[:16] != b"\xff" * 16 or header[18] not in (1, 3, 4):
        raise RuntimeError("unexpected BGP header from DUT")
    length = int.from_bytes(header[16:18], "big")
    if length < 19 or length > 4096:
        raise RuntimeError("invalid BGP message length from DUT")
    return header + receive_exact(connection, length - 19)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", required=True)
    parser.add_argument("--wire-a", required=True)
    parser.add_argument("--wire-b", required=True)
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args()
    workdir = Path(args.workdir)
    binding = json.loads(Path(args.binding).read_text())
    wires = [json.loads(Path(path).read_text()) for path in (args.wire_a, args.wire_b)]
    packets = [[bytes.fromhex(packet["hex"]) for packet in wire["packets"]]
               for wire in wires]
    if packets[0][:2] != packets[1][:2]:
        raise RuntimeError("A/B projections have different session headers")
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connection.settimeout(10)
    events = []
    try:
        connection.bind((binding["transport"]["source_ip"], 0))
        connection.connect((binding["transport"]["target_ip"], 179))
        connection.sendall(packets[0][0])
        peer_open_raw = receive_message(connection)
        peer_open = parse_open(peer_open_raw)
        if peer_open["my_as"] != binding["dut"]["as"] or \
                peer_open["bgp_identifier"] != binding["dut"]["router_id"]:
            raise RuntimeError("DUT OPEN identity differs from binding")
        connection.sendall(packets[0][1])
        peer_keepalive_raw = receive_message(connection)
        if peer_keepalive_raw[18] != 4:
            raise RuntimeError("DUT did not complete OPEN/KEEPALIVE")
        for wire_packets in packets:
            update = wire_packets[2]
            connection.sendall(update)
            events.append({"kind": "UPDATE", "sha256": hashlib.sha256(update).hexdigest(),
                           "hex": update.hex()})
        write_atomic(workdir / "ready.json", {
            "status": "COMPLETE", "peer_open": peer_open,
            "peer_open_hex": peer_open_raw.hex(),
            "peer_keepalive_hex": peer_keepalive_raw.hex(), "sent": events})
        deadline = time.monotonic() + 90
        command = workdir / "withdraw"
        while not command.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        if not command.exists():
            raise RuntimeError("withdraw event was not signaled")
        update = parse_malformed_update(packets[0][2])
        if not update["complete"]:
            raise RuntimeError("contributor UPDATE has a partial NLRI")
        nlri = bytes.fromhex(update["nlri_hex"])
        if not nlri:
            raise RuntimeError("contributor UPDATE has no NLRI")
        withdraw = make_withdraw(nlri)
        connection.sendall(withdraw)
        events.append({"kind": "WITHDRAW", "sha256": hashlib.sha256(withdraw).hexdigest(),
                       "hex": withdraw.hex()})
        write_atomic(workdir / "done.json", {"status": "COMPLETE", "sent": events})
        finish = workdir / "finish"
        while not finish.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        if not finish.exists():
            raise RuntimeError("finish event was not signaled")
        write_atomic(workdir / "speaker-result.json", {"status": "COMPLETE", "sent": events})
        return 0
    except Exception as error:
        write_atomic(workdir / "speaker-result.json", {
            "status": "INCOMPLETE", "error": str(error), "sent": events})
        raise
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
