#!/bin/sh
# Run as root in a disposable Linux installation with a provisioned service account.
set -eu
bin=$(realpath "$1")
account=${2:-stpt-auth}
uid=$(id -u "$account")
gid=$(id -g "$account")
test "$uid" != 0
root=$(mktemp -d)
pid=
cleanup() {
    if test -n "$pid"; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -r -- "$root"
}
trap cleanup EXIT
chmod 755 "$root"
mkdir -m 755 "$root/keys"
mkdir -m 700 "$root/client"
export XDG_CONFIG_HOME="$root/client"
"$bin" keygen > "$root/keys/root"
chmod 644 "$root/keys/root"
cat > "$root/server.toml" <<EOF
authorization_account='$account'
identity_key='$root/server_key'
authorized_keys='$root/keys'
log_level='debug'
EOF
chmod 644 "$root/server.toml"
fp=$("$bin" server --config "$root/server.toml" --fingerprint)
"$bin" server --config "$root/server.toml" --listen 127.0.0.1:0 2>"$root/log" &
pid=$!
for _ in $(seq 1 100); do
    if grep -q 'listening' "$root/log"; then break; fi
    kill -0 "$pid" || { cat "$root/log"; exit 1; }
    sleep .1
done
worker=$(sed -n 's/.*Authorization service ready pid=\([0-9]*\).*/\1/p' "$root/log")
port=$(sed -n 's/.*listening.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$root/log")
test -n "$worker" && test -n "$port"
awk -v u="$uid" -v g="$gid" '/^Uid:/{uok=($2==u && $3==u && $4==u && $5==u)} /^Gid:/{gok=($2==g && $3==g && $4==g && $5==g)} /^Groups:/{groups=(NF==1)} END{exit !(uok && gok && groups)}' "/proc/$worker/status"
"$bin" sessions "root@127.0.0.1:$port" --fingerprint "$fp"
# Independently exercise open(2) with the same UID, GID and empty supplementary groups.
setpriv --reuid "$uid" --regid "$gid" --clear-groups python3 - "$root" <<'PY'
import errno, os, sys
base = sys.argv[1]
for name in ('server.toml','keys/root'):
    with open(os.path.join(base,name),'rb') as policy:
        assert policy.read(1)
for name, mode in [('server.toml',os.O_WRONLY),('keys/root',os.O_WRONLY),('server_key',os.O_RDONLY),('keys/new',os.O_WRONLY|os.O_CREAT|os.O_EXCL)]:
    try:
        fd=os.open(os.path.join(base,name),mode,0o600)
    except PermissionError as exc:
        assert exc.errno == errno.EACCES
    else:
        os.close(fd)
        raise AssertionError(f'unexpected access to {name}')
PY
echo "PASS transport UID 0, authorization PID $worker UID $uid GID $gid; authenticated login, read-only policy, private key denied"
