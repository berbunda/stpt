"""Exercise a lost first QUIC Initial and inspect diagnostics on loopback only."""
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time


def exercise(binary, root, profile, separate, probe=None):
    env = dict(os.environ, HOME=str(root), APPDATA=str(root), XDG_CONFIG_HOME=str(root))
    account = getpass.getuser()
    if os.name == "nt":
        subprocess.run(["icacls", root, "/inheritance:r", "/grant:r",
                        f"{account}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL)
    keys = root / "authorized_keys"
    keys.mkdir()
    if os.name != "nt":
        keys.chmod(0o755)
    cfg = root / "server.toml"
    key = root / "identity"
    cfg.write_text(f"identity_key={json.dumps(str(key))}\n"
                   f"authorized_keys={json.dumps(str(keys))}\n"
                   f"transport_profile='{profile}'\n"
                   f"restartable_transport={str(separate).lower()}\n", encoding="utf-8")
    client = root / "client.toml"
    client.write_text(f"transport_profile='{profile}'\n", encoding="utf-8")

    def run(*args):
        return subprocess.run([binary, *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=20)

    public = run("keygen")
    assert public.returncode == 0, "keygen failed"
    (keys / account).write_bytes(public.stdout)
    if os.name != "nt":
        (keys / account).chmod(0o644)
    fp = run("server", "--config", cfg, "--fingerprint")
    assert fp.returncode == 0, "fingerprint failed"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, (root / "log").open("w+b") as log:
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(0.1)
        server = subprocess.Popen([binary, "-vv", "server", "--config", cfg,
                                   "--listen", "127.0.0.1:0"], env=env, stderr=log,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        stop = threading.Event()
        peer = None
        try:
            for _ in range(150):
                line = re.search(rb"listening[^\n]*127\.0\.0\.1:(\d+)", (root / "log").read_bytes())
                if line or server.poll() is not None:
                    break
                time.sleep(0.1)
            assert line, "listener failed to start"
            address = ("127.0.0.1", int(line[1]))
            if probe is not None:
                probe(run, f"{account}@127.0.0.1:{address[1]}", client,
                      fp.stdout.decode().strip())
                return
            dropped = []
            forwarded = []

            def proxy():
                nonlocal peer
                while not stop.is_set():
                    try:
                        packet, src = relay.recvfrom(65535)
                    except socket.timeout:
                        continue
                    if src == address:
                        relay.sendto(packet, peer)
                    elif peer is None or peer == src:
                        peer = src
                        if not dropped:
                            dropped.append((len(packet), packet[0] & 0xf0))
                            continue
                        if packet[0] & 0xf0 == 0xc0:
                            forwarded.append(len(packet))
                        relay.sendto(packet, address)

            thread = threading.Thread(target=proxy)
            thread.start()
            try:
                marker = "A3" + secrets.token_hex(18)
                result = run("-vv", "exec", f"{account}@127.0.0.1:{relay.getsockname()[1]}",
                             "--config", client, "--fingerprint", fp.stdout.decode().strip(),
                             "echo " + marker)
            finally:
                stop.set()
                thread.join(2)
            assert not thread.is_alive()
            assert dropped and dropped[0][0] >= 1200 and dropped[0][1] == 0xc0 and forwarded
            assert result.returncode == 0 and result.stdout.strip() == marker.encode(), "exec failed"
        finally:
            server.kill()
            server.wait(timeout=10)
        diagnostics = (root / "log").read_bytes() + result.stderr
        assert marker.encode() not in diagnostics, "command or output leaked to diagnostics"
        for private in (key, root / "stpt" / "id_ml_dsa"):
            assert private.is_file()
            for chunk in private.read_bytes().splitlines():
                if len(chunk) >= 48 and not chunk.startswith(b"---"):
                    assert chunk not in diagnostics, "private key material in diagnostics"
        print(f"PASS {profile} separate={separate} dropped={dropped[0][0]} "
              f"later_initials={len(forwarded)} pinned exec and diagnostic checks")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    for profile in ("baseline", "enhanced"):
        for separate in (False, True):
            with tempfile.TemporaryDirectory(prefix="stpt-a3-") as tmp:
                exercise(Path(sys.argv[1]).resolve(strict=True), Path(tmp), profile, separate)
