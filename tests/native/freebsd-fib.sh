#!/bin/sh
# Exercise a non-default FIB inside an ephemeral VNET jail.
set -eu
bin=${1:?Supply the absolute path to nesh}
[ "$(uname -s)" = FreeBSD ]
name=neshfib$$
jail -c name="$name" path=/ persist vnet allow.raw_sockets
trap 'jail -r "$name"' EXIT
trap 'exit 130' INT TERM
run() { jexec "$name" "$@"; }
run sysctl net.fibs=2 >/dev/null
run ifconfig lo0 inet 127.0.0.1/8 up
dev=$(run ifconfig epair create)
run ifconfig "$dev" inet 192.0.2.10/24 up
run ifconfig "${dev%a}b" up
# Supply an explicit next-hop reachability route in FIB 1.
if ! run setfib 1 route -n get 192.0.2.20 >/dev/null 2>&1; then
    run setfib 1 route -n add -net 192.0.2.0/24 -interface "$dev" >/dev/null
fi
res=$(run "$bin" --json route add 198.51.100.0/24 --dev "$dev" --via 192.0.2.20 --table 1)
echo "$res" | grep -q '"verified":true'
run setfib 1 route -n get 198.51.100.1 | grep -q 'gateway: 192.0.2.20'
if run setfib 0 route -n get 198.51.100.1 >/dev/null 2>&1; then exit 1; fi
run "$bin" --json route list --dev "$dev" --table 1 | grep -q '198.51.100.0'
run "$bin" route delete 198.51.100.0/24 --dev "$dev" --table 1 >/dev/null
if run setfib 1 route -n get 198.51.100.1 >/dev/null 2>&1; then exit 1; fi
echo "Verified explicit FIB creation, lookup oracle, scope isolation and deletion"

run setfib 1 route -n add -net 203.0.113.0/24 -iface lo0 -blackhole >/dev/null
run setfib 1 route -n get 203.0.113.4 | grep -q BLACKHOLE
found=$(run setfib 1 "$bin" --json route get 203.0.113.4)
echo "$found" | grep -q '"context":"fib:1"'
echo "$found" | grep -q '"type":"blackhole"'
run setfib 1 "$bin" --json route list | grep -q '"type":"blackhole"'
echo "Verified the native discard route type in lookup and default context enumeration"

run "$bin" rt add 0.0.0.0/0 --dev "$dev" --via 192.0.2.20 --table 1 >/dev/null
run setfib 1 route -n get 198.51.100.95 | grep -q "gateway: 192.0.2.20"
run "$bin" rt delete 0.0.0.0/0 --dev "$dev" --via 192.0.2.20 --table 1 >/dev/null
if run setfib 1 route -n get 198.51.100.95 >/dev/null 2>&1; then exit 1; fi
echo "Verified isolated default route and restoration"
