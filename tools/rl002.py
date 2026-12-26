"""Run one RL002 Server/profile against both Clients on Windows with Docker Desktop.

Use a trusted local directory containing stpt and stpt.exe. No image pulls.
The Debian fixture uses the local python:3.12-slim image and a disposable user.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

WINDOWS, DEBIAN = "Windows", "Debian"
PROFILES = ("baseline", "enhanced")
IMAGE = "python:3.12-slim"
RESPONDER = """
import hashlib, socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(25)
    print(listener.getsockname()[1], flush=True)
    conn, _ = listener.accept()
    with conn, conn.makefile("rb") as source:
        conn.settimeout(15)
        data = source.read()
        assert len(data) == 200000
        conn.sendall(hashlib.sha256(data).digest())
"""


def run(argv, *, env=None, data=b"", success=True, timeout=32):
    result = sp.run(argv, env=env, input=data, capture_output=True, timeout=timeout)
    if success and result.returncode:
        # CLI failures may contain key material or terminal output.
        raise RuntimeError(f"{Path(argv[0]).name} failed ({result.returncode})")
    return result


def docker(*args):
    return run(["docker", *args]).stdout.decode().strip()


def port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Endpoint:
    def __init__(self, os_name, directory, binary, prefix, account):
        self.os = os_name
        self.directory = directory
        self.binary = str(binary)
        self.prefix = prefix
        self.account = account
        self.env = dict(os.environ, APPDATA=directory, HOME=directory)
        self.env.pop("STPT_CONSENT_FILE", None)
        self.python = [*prefix, "python" if prefix else sys.executable, "-u", "-c"]

    def path(self, file):
        return self.directory + ("/" if self.prefix else os.sep) + file

    def cli(self, *args, **kw):
        return run([*self.prefix, self.binary, *args], env=self.env, **kw)

    def put(self, path, data):
        if self.prefix:
            run([*self.python, "import sys;open(sys.argv[1],'xb').write(sys.stdin.buffer.read())",
                 path], data=data)
        else:
            with open(path, "xb") as f:
                f.write(data)

    def digest(self, path):
        if self.prefix:
            return docker(*self.prefix[1:], "sha256sum", path).split()[0]
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    def prepare(self):
        print(self.os, self.cli("--version").stdout.decode().strip(), self.digest(self.binary))
        for profile in PROFILES:
            self.put(self.path(profile + ".toml"), f'transport_profile="{profile}"\n'.encode())
        self.put(self.path("ech.toml"), b"ech=true\n")
        for key in ("44", "65", "87", "limited"):
            algorithm = "65" if key == "limited" else key
            public = self.cli("keygen", "--algorithm", "ml-dsa-" + algorithm,
                              "-i", self.path(key)).stdout.strip()
            yield (b"allow=create,list " if key == "limited" else b"") + public


@contextmanager
def endpoints(payload, tmp):
    run(["icacls", tmp, "/inheritance:r", "/grant:r", "*S-1-3-4:(OI)(CI)F",
         "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
    win = Endpoint(WINDOWS, str(tmp), payload / "stpt.exe", [], os.environ["USERNAME"])
    (tmp / "keys").mkdir()
    published = port()
    cid = docker("run", "--rm", "--pull=never", "--init", "-d", "-p",
                 f"127.0.0.1:{published}:41109/udp", IMAGE, "sleep", "600")
    try:
        docker("cp", str(payload / "stpt"), cid + ":/tmp/stpt")
        docker("exec", cid, "chmod", "755", "/tmp/stpt")
        docker("exec", cid, "useradd", "-m", "-s", "/bin/bash", "tester")
        prefix = ["docker", "exec", "-i", "-u", "tester", "-e", "HOME=/home/tester", cid]
        linux = Endpoint(DEBIAN, "/home/tester", "/tmp/stpt", prefix, "tester")
        docker(*prefix[1:], "mkdir", "/home/tester/keys")
        yield (win, linux), published
    finally:
        docker("rm", "-f", cid)


@contextmanager
def process(args, env):
    proc = sp.Popen(args, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)
        proc.stdout.close()


def exercise(client, server, addr, profile, fingerprint, pool):
    print("START", profile, client.os, "->", server.os)
    peer = [server.account + "@" + addr, "--config", client.path(profile + ".toml"),
            "-i", client.path("65"), "--fingerprint", fingerprint]
    cli = client.cli
    result = cli("sessions", "-v", *peer)
    assert b"0xff000001" in result.stderr.lower()
    for key in ("44", "87"):
        other = peer.copy()
        other[4] = client.path(key)
        cli("sessions", *other)
    wrong = peer.copy()
    wrong[2] = client.path("ech.toml")
    unknown = cli("sessions", *wrong, success=False)
    assert unknown.returncode and b"unknown field" in unknown.stderr
    wrong[2] = client.path(next(p for p in PROFILES if p != profile) + ".toml")
    mismatch = pool.submit(cli, "sessions", *wrong, success=False, timeout=90)
    print("HELLO, three user keys and G1 passed")

    line = ("[Console]::Write('rl-stdout'); [Console]::Error.Write('rl-stderr'); exit 3"
            if server.os == WINDOWS else "printf rl-stdout; printf rl-stderr >&2; exit 3")
    result = cli("exec", *peer, line, success=False)
    assert (result.returncode, result.stdout, result.stderr) == (3, b"rl-stdout", b"rl-stderr")
    token = secrets.token_hex(8)
    source, dest = client.path(token + "-src"), server.path(token + "-dst")
    back = client.path(token + "-back")
    data = secrets.token_bytes(1048576)
    digest = hashlib.sha256(data).hexdigest()
    client.put(source, data)
    cli("fs", "push", *peer, source, dest)
    assert server.digest(dest) == digest
    cli("fs", "pull", *peer, dest, back)
    assert client.digest(back) == digest
    assert b"1048576" in cli("fs", "stat", *peer, dest).stdout
    limited = peer.copy()
    limited[4] = client.path("limited")
    assert cli("exec", *limited, "echo granted").stdout.strip() == b"granted"
    refused = cli("fs", "stat", *limited, dest, success=False)
    # file_client::Error hides reset codes. Check the effect and use the
    # controlled peer in server::tests for the exact Channel error.
    assert refused.returncode and not refused.stdout
    assert b"file Channel interrupted" in refused.stderr
    assert b"1048576" in cli("fs", "stat", *peer, dest).stdout
    cli("fs", "remove", *peer, dest)
    result = cli("history", *peer, "01" * 16, success=False)
    assert result.returncode == 255 and b"SESSION_NOT_FOUND" in result.stderr
    print("streams, files, restricted key and history passed", digest)

    helper = Path(__file__).with_name("rl002_client.py").read_text(encoding="utf-8")
    with process([*server.python, RESPONDER], server.env) as echo:
        tcp = int(echo.stdout.readline())
        result = run([*client.python, helper, client.binary, server.binary, client.directory,
                      f"127.0.0.1:{tcp}", *peer], timeout=140, env=client.env, success=False)
        print(result.stdout.decode().strip())
        if result.returncode:
            # Print the failed assertion, excluding frame locals and CLI output.
            raise RuntimeError(result.stderr.decode(errors="replace").splitlines()[-4:])
        assert echo.wait(timeout=5) == 0
    return client, peer, mismatch


def matrix(payload, server_os, profile, tmp):
    with endpoints(payload, tmp) as (hosts, published):
        server = next(h for h in hosts if h.os == server_os)
        keys = [key for h in hosts for key in h.prepare()]
        server.put(server.path("keys/" + server.account), b"\n".join(keys) + b"\n")
        config = server.path("server.toml")
        settings = f"""transport_profile="{profile}"
identity_key={json.dumps(server.path("host"))}
authorized_keys={json.dumps(server.path("keys"))}
[forwarding.accounts.{json.dumps(server.account)}]
local=true
remote=true
dynamic=true
targets=[{{network="127.0.0.1/32"}}]
binds=[{{network="127.0.0.1/32"}}]
"""
        server.put(config, settings.encode())
        bad = server.cli("server", "--config", server.path("ech.toml"), "--fingerprint",
                         success=False)
        assert bad.returncode and b"unknown field" in bad.stderr
        args = ["server", "--config", config]
        fp = server.cli(*args, "--fingerprint").stdout.decode().strip()
        if server.os == WINDOWS:
            udp = port()
            listen = f"127.0.0.1:{udp}"
            destinations = [listen, f"host.docker.internal:{udp}"]
        else:
            listen = "0.0.0.0:41109"
            destinations = [f"127.0.0.1:{published}", "127.0.0.1:41109"]
        command = [*server.prefix, server.binary, *args, "--listen", listen]
        with process(command, server.env) as proc, ThreadPoolExecutor(2) as pool:
            time.sleep(1)
            assert proc.poll() is None
            checks = [exercise(h, server, addr, profile, fp, pool)
                      for h, addr in zip(hosts, destinations)]
            for client, peer, future in checks:
                result = future.result()
                assert result.returncode == 255 and b"timed out" in result.stderr
                client.cli("sessions", *peer)
                print("PASS", profile, client.os, "->", server.os)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("server", choices=(WINDOWS, DEBIAN))
    parser.add_argument("profile", choices=PROFILES)
    options = parser.parse_args()
    if os.name != "nt" or not __debug__:
        parser.error("Use Windows Python 3.11+ with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="rl002-") as work:
        matrix(options.payload.resolve(), options.server, options.profile, Path(work))
