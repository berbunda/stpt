"""Native Windows RJ001 experiment. Run: py -3 tests/listener_transfer_windows.py"""

import os
import socket
import subprocess
import sys



def udp():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def bind_exclusive(sock, addr):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    sock.bind(addr)


def broker(pid):
    with udp() as reservation, udp() as sock:
        bind_exclusive(reservation, ("127.0.0.1", 0))
        print(reservation.getsockname()[1], flush=True)
        # socket.share uses WSADuplicateSocket for the indicated recipient.
        print(sock.share(pid).hex(), flush=True)
        if sys.stdin.buffer.readline() != b"imported\n":
            return 2
        return 0


def scenario(interrupt):
    with subprocess.Popen(
        [sys.executable, "-S", __file__, "broker", str(os.getpid())],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as child:
        addr = ("127.0.0.1", int(child.stdout.readline()))
        record = bytes.fromhex(child.stdout.readline().decode("ascii"))
        if not record:
            raise RuntimeError("broker exited before handing off Winsock record")
        with udp() as contender:
            try:
                bind_exclusive(contender, addr)
            except OSError as err:
                if err.winerror not in (10013, 10048):
                    raise
            else:
                raise RuntimeError("port was free before the handoff ended")
        if interrupt:
            # Keep the entire outstanding record in the living recipient.
            child.stdin.close()
            if child.wait(timeout=5) != 2:
                raise RuntimeError("broker did not observe the interrupted handoff")
            with udp() as replacement:
                bind_exclusive(replacement, addr)
                round_trip(replacement, addr)
            print(f"interrupted: recipient PID {os.getpid()} rebound {addr} with record outstanding")
        else:
            with socket.fromshare(record) as listener:
                child.stdin.write(b"imported\n")
                child.stdin.close()
                if child.wait(timeout=5) != 0:
                    raise RuntimeError("broker failed to commit the handoff")
                bind_exclusive(listener, addr)
                round_trip(listener, addr)
                print(f"committed: imported socket served {addr} after broker exit")


def round_trip(listener, addr):
    listener.settimeout(3)
    with udp() as peer:
        peer.settimeout(3)
        peer.sendto(b"request", addr)
        request, source = listener.recvfrom(64)
        if request != b"request" or source != ("127.0.0.1", peer.getsockname()[1]):
            raise RuntimeError("unexpected UDP request")
        listener.sendto(b"reply", source)
        if peer.recvfrom(64) != (b"reply", addr):
            raise RuntimeError("unexpected UDP reply")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "broker":
        sys.exit(broker(int(sys.argv[2])))
    if sys.platform != "win32":
        sys.exit("requires Windows Winsock")
    scenario(False)
    scenario(True)
