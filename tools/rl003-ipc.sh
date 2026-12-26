#!/bin/sh
# Run only in a fresh, network-disabled Debian container as root.
# Pass the absolute paths of the debug stpt and its Rust unit test binary.
set -eu
test -f /.dockerenv
test "$(id -u)" = 0
bin=$1
unit=$2
mkdir /tmp/rl003
cd /tmp/rl003
useradd -m rl003sign
useradd -m rl003net
install -d -m 700 -o rl003sign private
export STPT_RL008_BIN="$bin"
for profile in baseline enhanced; do
    cat > server.toml <<EOF
identity_key="/tmp/rl003/private/$profile"
transport_profile="$profile"
[tls_signer]
endpoint="rl003-$profile"
signer_account="rl003sign"
transport_account="rl003net"
EOF
    runuser -u rl003sign -- "$bin" tls-signer --config "$PWD/server.toml" 2>signer.log &
    service=$!
    trap 'kill "$service" 2>/dev/null || true' EXIT
    for i in $(seq 1 100); do
        grep -q 'TLS signer ready' signer.log && break
        sleep 0.1
    done
    grep -q 'TLS signer ready' signer.log || { cat signer.log; exit 1; }
    echo "$profile"
    runuser -u rl003net -- "$unit" rl003_ipc --ignored --nocapture --test-threads=1
    kill "$service"
    wait "$service" || true
    trap - EXIT
done
