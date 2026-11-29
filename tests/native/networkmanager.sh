#!/bin/sh
# Run as root in an Ubuntu guest with NetworkManager and systemd-resolved.
set -eu
bin=${1:?Supply an absolute path to nesh}
dev=ndns$$
profile=nesh-fixture-$$
if ip link show "$dev" >/dev/null 2>&1; then exit 1; fi
nmcli connection add save no type dummy ifname "$dev" con-name "$profile" \
    ipv4.method manual ipv4.addresses 192.0.2.209/32 ipv4.never-default yes \
    ipv4.dns-priority 30000 ipv6.method manual ipv6.addresses 2001:db8:105::1/128 \
    ipv6.never-default yes ipv6.dns-priority 30000 >/dev/null
cleanup() {
    nmcli connection delete "$profile" >/dev/null
    if ip link show "$dev" >/dev/null 2>&1; then ip link del "$dev" 2>/dev/null || ! ip link show "$dev" >/dev/null 2>&1; fi
}
trap cleanup EXIT
nmcli connection up "$profile" >/dev/null
"$bin" --json dns set --dev "$dev" --server 192.0.2.53 --server 2001:db8::53 --search lab.example --dry-run | grep -q '"status":"planned"'
"$bin" --json dns set --dev "$dev" --server 192.0.2.53 --server 2001:db8::53 --search lab.example | grep -q '"status":"applied"'
nmcli -g IP4.DNS device show "$dev" | grep -Fxq 192.0.2.53
resolvectl domain "$dev" | grep -Fq lab.example
"$bin" --json dns set --dev "$dev" --server 192.0.2.53 --server 2001:db8::53 --search lab.example | grep -q '"status":"unchanged"'
"$bin" --json dns clear --dev "$dev" --field both | grep -q '"status":"applied"'
if nmcli -g IP4.DNS device show "$dev" | grep -Fxq 192.0.2.53; then exit 1; fi
echo "Verified active NetworkManager DNS set, convergence and restoration"
