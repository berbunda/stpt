#!/bin/bash
# Run as root on Debian with a regular local user and an absolute binary path.
# Mount operations only affect a private namespace. The Server runs as the user.
set -euo pipefail
if [[ $# != 2 || $EUID != 0 || $2 != /* || $(id -u -- "$1") == 0 ]]; then
    echo "usage: bash tools/rl003-passwd.sh USER /absolute/path/to/stpt" >&2
    exit 2
fi
cd "$(dirname "$0")"
exec unshare --mount --propagation private bash -es -- "$1" "$2" <<'NS'
set -euo pipefail
dir=$(mktemp -d /run/stpt-passwd.XXXXXXXX)
trap 'rm -f -- "$dir"/{same,removed,unsafe,restored}; rmdir "$dir"' EXIT
cp /etc/passwd "$dir/same"
awk -F: -v u="$1" '$1 != u' /etc/passwd >"$dir/removed"
! cmp -s "$dir/same" "$dir/removed" || exit 1
cp /etc/passwd "$dir/unsafe"
cp /etc/passwd "$dir/restored"
chmod 644 "$dir"/{same,removed,restored}
chmod 664 "$dir/unsafe"
for profile in baseline enhanced; do
    for mode in direct restartable; do
        coproc CLIENT { runuser -u "$1" -- python3 -Bu -c '
from pathlib import Path
import sys, tempfile
from rl003_loss import exercise

def probe(run, destination, client, fingerprint):
    for stage in ("original", "same", "removed", "unsafe", "restored"):
        if stage != "original":
            print(stage, flush=True)
            assert input() == "ready"
        r = run("exec", destination, "--config", client, "--fingerprint",
                fingerprint, "echo OK")
        ok = stage not in ("removed", "unsafe")
        print(sys.argv[2], sys.argv[3], stage, r.returncode, file=sys.stderr)
        if ok:
            assert r.returncode == 0 and r.stdout.strip() == b"OK"
        else:
            assert r.returncode == 255 and b"authorized keys" in r.stderr

with tempfile.TemporaryDirectory() as tmp:
    exercise(Path(sys.argv[1]), Path(tmp), sys.argv[2],
             sys.argv[3] == "restartable", probe)
' "$2" "$profile" "$mode"; }
        pid=$CLIENT_PID
        for stage in same removed unsafe restored; do
            read -rt 45 request <&"${CLIENT[0]}"
            [[ $request == "$stage" ]]
            mount --bind "$dir/$stage" /etc/passwd
            echo ready >&"${CLIENT[1]}"
        done
        wait "$pid"
        for i in 1 2 3 4; do umount /etc/passwd; done
    done
done
NS
