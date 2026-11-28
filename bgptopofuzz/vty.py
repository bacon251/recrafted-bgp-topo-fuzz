import os
import socket


def connection_name(socket_path):
    name = os.fspath(socket_path)
    if os.path.isabs(name) and len(os.fsencode(name)) >= 108:
        relative = os.path.relpath(name)
        if len(os.fsencode(relative)) < len(os.fsencode(name)):
            name = relative
    if len(os.fsencode(name)) >= 108:
        raise RuntimeError("FRR VTY socket path exceeds the AF_UNIX path limit: " + name)
    return name


def execute(client, command):
    client.sendall(command.encode() + b"\n\0")
    response = b""
    while len(response) < 4 or response[-4:-1] != b"\0\0\0":
        chunk = client.recv(65536)
        if not chunk:
            raise RuntimeError("FRR VTY closed before a complete response")
        response += chunk
    return response


def configure(socket_path, commands):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(connection_name(socket_path))
    replies = []
    try:
        for command in ["enable", *commands]:
            response = execute(client, command)
            status = response[-1]
            replies.append({"command": command, "status": status,
                            "response": response[:-4].decode("utf-8", "replace")})
            if status > 1:
                raise RuntimeError("FRR VTY configuration failed: " + command + ": " +
                                   replies[-1]["response"])
    finally:
        client.close()
    return replies


def query(socket_path, command, timeout=10, enable=False):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    client.connect(connection_name(socket_path))
    try:
        if enable:
            enabled = execute(client, "enable")
            if enabled[-1] > 1:
                raise RuntimeError("FRR VTY enable failed with status %d" % enabled[-1])
        response = execute(client, command)
    finally:
        client.close()
    status = response[-1]
    if status > 1:
        raise RuntimeError("FRR VTY command %s failed with status %d: %s" % (
            command, status, response[:-4].decode("utf-8", "replace")))
    return response[:-4].decode("utf-8", "replace")
