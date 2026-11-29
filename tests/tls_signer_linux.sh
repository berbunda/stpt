#!/bin/sh
# Disposable Linux host, root for provisioning. Both STPT processes run unprivileged.
set -eu
bin=$(realpath "$1")
net=${2:-tlsnet}
sign=${3:-tlskey}
root=$(mktemp -d)
transport=
signer=
cleanup() {
    for pid in "$transport" "$signer"; do
        if test -n "$pid"; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    done
    rm -r -- "$root"
}
trap cleanup EXIT
chmod 755 "$root"
mkdir -m 755 "$root/authorized_keys"
mkdir -m 700 "$root/private" "$root/client"
chown "$sign" "$root/private"
export XDG_CONFIG_HOME="$root/client"
"$bin" keygen > "$root/authorized_keys/$net"
chmod 644 "$root/authorized_keys/$net"
alg=${4:-ed25519}
cat > "$root/server.toml" <<EOF
identity_key='$root/private/key'
identity_algorithm='$alg'
authorized_keys='$root/authorized_keys'
log_level='debug'
[tls_signer]
endpoint='regression-$$'
signer_account='$sign'
transport_account='$net'
EOF
chmod 644 "$root/server.toml"
# Explicit exec makes $! the actual process under test.
launch() { user=$1; shift; exec setpriv --reuid "$(id -u "$user")" --regid "$(id -g "$user")" --clear-groups "$bin" "$@" --config "$root/server.toml"; }
fp=$(launch "$sign" tls-signer --fingerprint)
launch "$sign" tls-signer 2>"$root/signer.log" &
signer=$!
for i in $(seq 1 100); do grep -q "stpt.tls.regression-$$" /proc/net/unix && break; sleep .05; done
launch "$net" server --listen 127.0.0.1:0 2>"$root/server.log" &
transport=$!
for i in $(seq 1 100); do
    grep -q 'listening' "$root/server.log" && break
    kill -0 "$transport" || { cat "$root/server.log"; exit 1; }
    sleep .1
done
port=$(sed -n 's/.*listening.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$root/server.log")
test -n "$port"
for pair in "$transport:$net" "$signer:$sign"; do
    awk -v uid="$(id -u "${pair#*:}")" '/^Uid:/{ok=($2==uid && $3==uid && $4==uid && $5==uid)} END{exit !ok}' "/proc/${pair%:*}/status"
done
# Open the actual key without reading any bytes, using the transport credentials.
setpriv --reuid "$(id -u "$net")" --regid "$(id -g "$net")" --clear-groups python3 - "$root/private/key" <<'PY'
import os, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY)
except PermissionError:
    pass
else:
    os.close(fd)
    raise AssertionError("transport opened TLS private key")
PY
"$bin" sessions "$net@127.0.0.1:$port" --fingerprint "$fp"
kill "$signer"; wait "$signer" || true; signer=
if "$bin" sessions "$net@127.0.0.1:$port" --fingerprint "$fp"; then exit 1; fi
kill -0 "$transport"
echo "PASS $alg: authenticated QUIC, key open denied, fresh handshake refused after signer exit"
