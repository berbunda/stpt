#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
test "$(dpkg --print-architecture)" = amd64
umask 022
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=$PWD=/stpt --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CFLAGS="-ffile-prefix-map=$PWD=/stpt -ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=/cargo"
out="$PWD/target/debian"
mkdir -p "$out"
cargo build --locked --release --target-dir target
version=$(sed -nE 's/^version = "([0-9.]+)-([0-9]+)"[[:space:]]*$/\1+build\2/p' Cargo.toml)
test -n "$version"
work=$(mktemp -d "$out/build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp -R packaging/debian "$work/src/debian"
cp target/release/stpt "$work/src/"
cd "$work/src"
chmod 755 debian/rules
cat >debian/changelog <<EOF
stpt ($version-1) unstable; urgency=medium

  * Local binary package.

 -- STPT contributors <stpt@localhost.invalid>  $(date -R -d "@$SOURCE_DATE_EPOCH")
EOF
dpkg-buildpackage -b -us -uc -tc
cp "../stpt_${version}-1_amd64.deb" "$out/"
echo "$out/stpt_${version}-1_amd64.deb"
