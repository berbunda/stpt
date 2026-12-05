"""Native bound-listener handoff. Run: py -3 tests/listener_bound_windows.py"""

import mmap
import os
import socket
import struct
import subprocess
import sys
import uuid

from listener_transfer_windows import bind_exclusive, round_trip, udp


SLOT_SIZE = 4096


def expect_busy(addr):
    with udp() as contender:
        try:
            bind_exclusive(contender, addr)
        except OSError as err:
            if err.winerror in (10013, 10048):
                return
            raise
        raise RuntimeError(f"exclusive bind unexpectedly succeeded at {addr}")


def broker(pid, tag):
    with mmap.mmap(-1, SLOT_SIZE, tagname=tag) as slot, udp() as listener:
        bind_exclusive(listener, ("127.0.0.1", 0))
        print(listener.getsockname()[1], flush=True)
        if sys.stdin.buffer.readline() != b"offer\n":
            return 2
        record = listener.share(pid)
        slot[4:4 + len(record)] = record
        struct.pack_into("<I", slot, 0, len(record))
        print("ready", flush=True)
        return 0 if sys.stdin.buffer.readline() == b"imported\n" else 2


def scenario(mode):
    tag = "Local\\stpt-listener-" + uuid.uuid4().hex
    with mmap.mmap(-1, SLOT_SIZE, tagname=tag) as slot, subprocess.Popen(
        [sys.executable, "-S", __file__, "broker", str(os.getpid()), tag],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as child, udp() as peer:
        addr = ("127.0.0.1", int(child.stdout.readline()))
        expect_busy(addr)
        peer.sendto(b"queued before duplication", addr)
        child.stdin.write(b"offer\n")
        child.stdin.flush()
        if child.stdout.readline().strip() != b"ready":
            raise RuntimeError("no published offer")
        if mode == "disconnect":
            child.stdin.close()
        elif mode == "kill":
            child.kill()
        if mode != "commit":
            expected = 2 if mode == "disconnect" else None
            status = child.wait(timeout=5)
            if status == 0 or (expected is not None and status != expected):
                raise RuntimeError(f"unexpected broker exit {status}")
            # Control: an unconsumed offer still pins the port after broker exit.
            expect_busy(addr)

        size, = struct.unpack_from("<I", slot)
        if not 0 < size <= SLOT_SIZE - 4:
            raise RuntimeError("invalid Winsock record length")
        with socket.fromshare(slot[4:4 + size]) as listener:
            if listener.getsockname() != addr:
                raise RuntimeError("import did not preserve the bound address")
            if mode == "commit":
                expect_busy(addr)
                child.stdin.write(b"imported\n")
                child.stdin.close()
                if child.wait(timeout=5) != 0:
                    raise RuntimeError("broker did not commit")
                expect_busy(addr)
                listener.settimeout(3)
                if listener.recv(64) != b"queued before duplication":
                    raise RuntimeError("original socket receive queue was lost")
                round_trip(listener, addr)
            # On rollback, closing the imported socket consumes the pending right.
        with udp() as replacement:
            bind_exclusive(replacement, addr)
            round_trip(replacement, addr)
        print(f"{mode}: OK, recipient PID {os.getpid()}, port {addr[1]}")


if __name__ == "__main__":
    if sys.platform != "win32":
        sys.exit("requires Windows Winsock")
    if len(sys.argv) > 1 and sys.argv[1] == "broker":
        sys.exit(broker(int(sys.argv[2]), sys.argv[3]))
    for mode in ("commit", "disconnect", "kill"):
        scenario(mode)
