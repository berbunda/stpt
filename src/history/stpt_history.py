"""PH003 callback for an in-process Linux shell editor. No terminal hooks."""

import os
import socket
import struct


def report_submitted(line, *, submitted=False, history_allowed=False, all_input_echoed=False):
    """Report only when the editor established all three facts for the whole line."""
    if submitted is not True or history_allowed is not True or all_input_echoed is not True:
        return False
    if not isinstance(line, str) or not 1 <= len(line) <= 4096:
        return False
    try:
        data = line.encode("utf-8", errors="strict")
        if len(data) > 4096:
            return False
        name = os.environ["STPT_HISTORY_ENDPOINT"]
        server = int(os.environ["STPT_HISTORY_SERVER_PID"])
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.set_inheritable(False)
            channel.settimeout(2)
            channel.connect("\0" + name)
            peer, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer != server or uid != 0:
                return False
            channel.sendall(struct.pack(">BH", 7, len(data)) + data)
            accepted = channel.recv(1) == b"\x01"
            channel.sendall(b"\0")
            return accepted
    except (OSError, KeyError, ValueError):
        return False
