"""RL002 Windows CLI outage on loopback. Run against a clean debug binary."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from rl003_loss import exercise


def check(binary, profile):
    def probe(run, direct, config, fingerprint):
        account, port = direct.split("@")
        server = ("127.0.0.1", int(port.split(":")[1]))
        args = ["--config", config, "--fingerprint", fingerprint]
        env = dict(os.environ, HOME=str(root), APPDATA=str(root), XDG_CONFIG_HOME=str(root))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind(("127.0.0.1", 0))
            relay.settimeout(.1)
            cut, stop = threading.Event(), threading.Event()
            peers = set()

            def pump():
                peer = None
                while not stop.is_set():
                    try:
                        data, src = relay.recvfrom(65535)
                    except socket.timeout:
                        continue
                    if cut.is_set():
                        continue
                    if src == server:
                        relay.sendto(data, peer)
                    else:
                        peers.add(src)
                        peer = src
                        relay.sendto(data, server)

            dest = f"{account}@127.0.0.1:{relay.getsockname()[1]}"
            thread = threading.Thread(target=pump)
            out, err = root / "out", root / "err"
            with out.open("wb") as stdout, err.open("wb") as stderr:
                child = sp.Popen([binary, "connect", dest, *args, "--terminal-cover",
                                  "--name", "rloutage"], env=env, stdin=sp.PIPE,
                                 stdout=stdout, stderr=stderr)
            thread.start()

            def wait(path, marker, seconds):
                until = time.monotonic() + seconds
                while marker not in path.read_bytes():
                    if child.poll() is not None or time.monotonic() > until:
                        raise AssertionError((profile, marker, child.poll(), err.read_bytes()[-200:]))
                    time.sleep(.05)

            def send(line):
                child.stdin.write(line + b"\r")
                child.stdin.flush()

            try:
                send(b"$rl=317; echo ('before-'+$rl); Start-Sleep 3; echo ('during-'+($rl+1))")
                wait(out, b"before-317", 20)
                cut.set()
                start = time.monotonic()
                wait(err, b"connection lost", 85)
                elapsed = time.monotonic() - start
                assert b"during-318" not in out.read_bytes()
                send(b"echo ('dropped-'+$rl)")
                time.sleep(.25)
                cut.clear()
                wait(err, b"attached again", 40)
                wait(out, b"during-318", 10)
                table = run("sessions", direct, *args)
                rows = [r for r in table.stdout.splitlines() if b"rloutage" in r]
                assert table.returncode == 0 and len(rows) == 1 and b"1" in rows[0].split(), rows
                send(b"echo ('after-'+($rl+2))")
                wait(out, b"after-319", 10)
                send(b"exit 5")
                assert child.wait(timeout=15) == 5
                data = out.read_bytes()
                assert all(data.count(m) == 1 for m in (b"before-317", b"during-318", b"after-319"))
                assert b"dropped-317" not in data and b"bytes of output were lost" not in err.read_bytes()
                assert len(peers) >= 2
                print(f"PASS {profile} loss={elapsed:.2f}s peers={len(peers)} replay=1 dropped=0 exit=5")
            finally:
                stop.set()
                thread.join(2)
                if child.poll() is None:
                    child.kill()
                child.wait()
                child.stdin.close()

    tmp = tempfile.TemporaryDirectory(prefix="rl002-cli-")
    root = Path(tmp.name)
    try:
        exercise(binary, root, profile, False, probe)
    finally:
        # A ConPTY child can retain the inherited diagnostic file briefly.
        until = time.monotonic() + 10
        while True:
            try:
                tmp.cleanup()
                break
            except PermissionError as error:
                if error.winerror != 32 or time.monotonic() >= until:
                    raise
                time.sleep(.1)


if __name__ == "__main__":
    if not __debug__ or os.name != "nt":
        raise SystemExit("Requires Windows and enabled assertions")
    binary = Path(sys.argv[1]).resolve(strict=True)
    print(hashlib.sha256(binary.read_bytes()).hexdigest())
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda p: check(binary, p), ("baseline", "enhanced")))
