"""RL002 client-side checks. The Windows driver also runs this file in Debian."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def child(*args):
    return subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)


def forward(client, peer, target):
    proc = child(client, "forward", *peer, "--mode", "local", "--bind",
                 "127.0.0.1:0", "--target", target)
    try:
        # The driver bounds the helper's lifetime as well as the socket I/O.
        address = proc.stdout.readline().strip()
        assert address.startswith(b"forwarding Local on 127.0.0.1:")
        port = int(address.rsplit(b":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=12) as stream:
            data = secrets.token_bytes(200_000)
            stream.sendall(data)
            stream.shutdown(socket.SHUT_WR)
            with stream.makefile("rb") as reply:
                assert reply.read() == hashlib.sha256(data).digest()
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=8)


def terminal(client, peer, windows, covered, limited):
    tag = "rl" + secrets.token_hex(5)
    options = ["--terminal-cover"] if covered else []

    def exchange(action, line, end):
        proc = child(client, "connect", *peer, *options, action, tag)
        try:
            time.sleep(2)
            proc.stdin.write(line.encode() + b"\r")
            proc.stdin.flush()
            time.sleep(1.2)
            proc.stdin.write(end)
            proc.stdin.flush()
            proc.wait(timeout=18)
            out, _ = proc.communicate()
            assert proc.returncode == 0
            return out
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    exchange("--name", "$rl=317" if windows else "rl=317", b"~.")
    table = subprocess.check_output([client, "sessions", *peer], timeout=15)
    assert tag.encode() in table
    denied = subprocess.run([client, "connect", *limited, "--attach", tag],
                            input=b"", capture_output=True, timeout=15)
    assert denied.returncode and b"CHANNEL_REJECTED" in denied.stderr
    output = exchange("--attach", "echo ($rl+109)" if windows else "echo $((rl+109))",
                      b"exit\r")
    assert b"426" in output


def answer(listener, key, fingerprint, selection):
    # Mirror tests/common/reverse.rs. Never approve a path from the remote peer.
    sock, _ = listener.accept()
    with sock, sock.makefile("rb") as reader:
        sock.settimeout(8)
        a = reader.read(32)
        assert len(a) == 32
        b = secrets.token_bytes(32)

        def proof(role):
            return hmac.digest(key, bytes([role]) + a + b, "sha256")

        sock.sendall(b + proof(1))
        assert hmac.compare_digest(reader.read(32), proof(2))
        context = reader.read(int.from_bytes(reader.read(2), "big"))
        assert b"Attachment 1" in context and fingerprint.encode() in context
        path = str(selection).encode() if selection else b""
        sock.sendall(len(path).to_bytes(2, "big") + path)
        if selection:
            assert reader.read(1) == b"\x01"
            sock.sendall(b"\x01")


def consent(client, peer, server, folder):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(15)
        key = secrets.token_bytes(32)
        ticket = folder / "pair"
        with ticket.open("xb") as f:
            if os.name != "nt":
                ticket.chmod(0o600)
            f.write(listener.getsockname()[1].to_bytes(2, "big") + key)
        os.environ["STPT_CONSENT_FILE"] = str(ticket)
        args = [client, "exec", *peer, "--no-shell", server, "session"]
        mount = subprocess.run([*args, "mount"], input=b"", capture_output=True, timeout=15)
        assert mount.returncode and b"mount was not negotiated" in mount.stderr
        assert not mount.stdout and not select.select([listener], [], [], 0.2)[0]
        print("G4 refused before prompt", flush=True)
        src, dst = folder / "selected", folder / "created"
        data = secrets.token_bytes(110_000)
        src.write_bytes(data)
        for action, obj, payload in [
            (["read"], src, b""),
            (["create", str(len(data))], dst, data),
            (["create", "0"], dst, b""),
            (["read"], None, b""),
        ]:
            with child(*args, *action) as proc, ThreadPoolExecutor(1) as pool:
                result = pool.submit(proc.communicate, payload, timeout=25)
                try:
                    answer(listener, key, peer[-1], obj)
                    out, err = result.result()
                finally:
                    if proc.poll() is None:
                        proc.kill()
            if obj is None:
                assert proc.returncode and b"denied" in err and not out
            elif obj == src:
                assert proc.returncode == 0 and out == data
            else:
                assert bool(proc.returncode) == (not payload) and dst.read_bytes() == data


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    client, server, home, target, *peer = sys.argv[1:]
    restricted = peer.copy()
    restricted[4] = str(Path(home) / "limited")
    forward(client, peer, target)
    print("local forwarding and TCP half-close passed", flush=True)
    for cover in (False, True):
        terminal(client, peer, server.endswith(".exe"), cover, restricted)
        print("reattach passed, cover =", cover, flush=True)
    consent(client, peer, server, Path(home))
    print("read, create, collision and denial passed", flush=True)
