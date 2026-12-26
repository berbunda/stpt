#!/bin/sh
# Run as root on a disposable Debian system with no prior STPT installation.
set -eu
test "$#" = 1
test "$(id -u)" = 0
test "$(dpkg-deb -f "$1" Package)" = stpt
test ! -e /etc/stpt
test ! -e /usr/bin/stpt
test "$(systemctl show -p LoadState --value stpt.service)" = not-found
dpkg -i "$1"
for page in stpt stpt-connect stpt-trust-list; do
    gzip -t "/usr/share/man/man1/$page.1.gz"
done
bash -n /usr/share/bash-completion/completions/stpt
test -s /usr/share/zsh/vendor-completions/_stpt
test -s /usr/share/fish/vendor_completions.d/stpt.fish
test "$(systemctl is-enabled stpt.service)" = disabled
test "$(systemctl is-active stpt.service)" = inactive
systemd-analyze verify stpt.service
test "$(stat -c %u:%a /etc/stpt/authorized_keys)" = 0:755
test ! -e /etc/stpt/server_key
printf '%s\n' 'listen = "127.0.0.1:50843"' >> /etc/stpt/server.toml
trap 'systemctl stop stpt.service' EXIT
check_server() {
    for attempt in $(seq 1 50); do
        if systemctl is-active --quiet stpt.service &&
            ss -Hulnp 'sport = :50843' | grep -F '127.0.0.1:50843' | grep -q stpt; then
            return 0
        fi
        sleep 0.1
    done
    journalctl -u stpt.service -n 15
    exit 1
}
systemctl start stpt.service
check_server
test "$(stat -c %u:%a /etc/stpt/server_key)" = 0:600
pin=$(stpt server --fingerprint)
test -n "$pin"
systemctl restart stpt.service
check_server
test "$(stpt server --fingerprint)" = "$pin"
systemctl stop stpt.service
trap - EXIT
test "$(systemctl is-active stpt.service)" = inactive
echo 'STPT package smoke test passed'
