from pathlib import Path
import socket
import struct
import sys
import time

iface = sys.argv[1]
out = sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 0

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sock.bind((iface, 0))
with open(out, "wb") as stream:
    stream.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    stream.flush()
    Path(out + ".ready").write_text("1", encoding="utf-8")
    while True:
        packet, _ = sock.recvfrom(65535)
        if port:
            if len(packet) < 54 or packet[12:14] != b"\x08\x00":
                continue
            ihl = (packet[14] & 0x0F) * 4
            if packet[23] != 6:
                continue
            sport, dport = struct.unpack("!HH", packet[14 + ihl:14 + ihl + 4])
            if sport != port and dport != port:
                continue
        timestamp = time.time()
        seconds = int(timestamp)
        microseconds = int((timestamp - seconds) * 1e6)
        stream.write(struct.pack("<IIII", seconds, microseconds, len(packet), len(packet)))
        stream.write(packet)
        stream.flush()
