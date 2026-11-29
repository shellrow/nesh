#!/bin/sh
# Run in a disposable OpenBSD guest. Select an unused routing domain.
set -eu
bin=${1:?Supply an absolute path to nesh}
[ "$(uname -s)" = OpenBSD ]
domain=0
for n in 70 71 72 73 74 75 76; do
    if ! route -T "$n" -n show >/dev/null 2>&1 && ! ifconfig "lo$n" >/dev/null 2>&1; then domain=$n; break; fi
done
[ "$domain" -ne 0 ]
dev=vether$((300 + $$ % 500))
if ifconfig "$dev" >/dev/null 2>&1; then exit 1; fi
ifconfig "$dev" create
cleanup() {
    ifconfig "$dev" destroy
    if ifconfig "lo$domain" >/dev/null 2>&1; then ifconfig "lo$domain" destroy; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
ifconfig "$dev" rdomain "$domain"
ifconfig "$dev" inet 192.0.2.10/24 up
res=$("$bin" --json rt add 198.51.100.0/24 --dev "$dev" --via 192.0.2.20 --table "$domain")
echo "$res" | grep -q '"verified":true'
route -T "$domain" -n get 198.51.100.1 | grep -q 'gateway: 192.0.2.20'
if route -T 0 -n get 198.51.100.1 2>/dev/null | grep -q 'gateway: 192.0.2.20'; then exit 1; fi
"$bin" rt delete 198.51.100.0/24 --via 192.0.2.20 --dev "$dev" --table "$domain" >/dev/null
if route -T "$domain" -n get 198.51.100.1 2>/dev/null | grep -q 'gateway: 192.0.2.20'; then exit 1; fi
echo "Verified explicit rtable route, default-table isolation and deletion"

 "$bin" rt add 0.0.0.0/0 --dev "$dev" --via 192.0.2.20 --table "$domain" >/dev/null
route -T "$domain" -n get 203.0.113.95 | grep -q "gateway: 192.0.2.20"
 "$bin" rt delete 0.0.0.0/0 --dev "$dev" --via 192.0.2.20 --table "$domain" >/dev/null
if route -T "$domain" -n get 198.51.100.95 >/dev/null 2>&1; then exit 1; fi
echo "Verified isolated default route and restoration"
