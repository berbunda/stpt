#!/bin/sh
# Run in a disposable Debian container. Both input mounts are read-only.
set -eu
cd /tmp
mkdir stpt cargo target
cd stpt
tar xf /source.tar
export CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target CARGO_PROFILE_DEV_DEBUG=0
cp -a /registry /tmp/cargo/registry
useradd -m -s /bin/bash tester
install -d -o tester -g tester -m 700 /tmp/target/tmp
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="runuser -u tester --"
cargo test --offline --locked --no-fail-fast \
    --test auth --test config --test cli_reference --test logging --test roles \
    --test trust --test terminal --test forwarding --test fs --test fido_cli \
    --test binding_prototype --test certificates -- --test-threads=2
echo RL002_INTEGRATION_OK
