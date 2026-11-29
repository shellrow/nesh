#!/bin/sh
# Run in an OpenBSD guest with resolvd active. Pass unwind to exercise the local stub.
set -eu
bin=${1:?Supply an absolute path to the nesh binary}
[ "$(uname -s)" = OpenBSD ]
rcctl check resolvd >/dev/null
mode=${2:-direct}
case "$mode" in direct|unwind) ;; *) exit 2 ;; esac
start_unwind=no
if rcctl check unwind >/dev/null 2>&1; then
    [ "$mode" = unwind ] || { echo "The direct fixture requires unwind stopped" >&2; exit 2; }
elif [ "$mode" = unwind ]; then
    start_unwind=yes
fi
dev=vether$((100 + $$ % 900))
if ifconfig "$dev" >/dev/null 2>&1; then exit 1; fi
if grep -qE '192\.0\.2\.53|2001:db8::53' /etc/resolv.conf; then exit 1; fi
ifconfig "$dev" create
cleanup() {
    "$bin" dns propose --dev "$dev" -4 --withdraw >/dev/null
    "$bin" dns propose --dev "$dev" -6 --withdraw >/dev/null
    ifconfig "$dev" destroy
    if [ "$start_unwind" = yes ]; then rcctl stop unwind >/dev/null; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
if [ "$start_unwind" = yes ]; then rcctl -f start unwind >/dev/null; fi
ifconfig "$dev" up
observe() {
    n=0
    while [ "$n" -lt 50 ]; do
        prefix=nameserver
        if [ "$mode" = unwind ]; then prefix='#nameserver'; fi
        if grep -Fx "$prefix $1 # resolvd: $dev" /etc/resolv.conf >/dev/null; then present=yes; else present=no; fi
        if [ "$present" = "$2" ]; then return; fi
        sleep 0.1
        n=$((n + 1))
    done
    echo "Resolver observation timed out for the test proposal" >&2
    return 1
}
for version in 4 6; do
    if [ "$version" = 4 ]; then addr=192.0.2.53; else addr=2001:db8::53; fi
    plan=$("$bin" --json dns propose --dev "$dev" "-$version" --server "$addr" --dry-run)
    echo "$plan" | grep -q '"status":"planned"'
    observe "$addr" no
    for i in 1 2; do
        result=$("$bin" --json dns propose --dev "$dev" "-$version" --server "$addr")
        echo "$result" | grep -q '"status":"submitted"'
        echo "$result" | grep -q '"verified":false'
    done
    observe "$addr" yes
    "$bin" --json dns show --dev "$dev" | grep -q '"view":"proposal"'
    "$bin" --json dns show --dev "$dev" | grep -Fq "$addr"
    if [ "$mode" = unwind ]; then
        grep -qx 'nameserver 127.0.0.1 # resolvd: unwind' /etc/resolv.conf
        if grep -q "^nameserver $addr " /etc/resolv.conf; then exit 1; fi
    fi
    "$bin" dns propose --dev "$dev" "-$version" --withdraw >/dev/null
    observe "$addr" no
done
echo "Verified IPv4 and IPv6 proposal, repeated submission and withdrawal with resolvd ($mode)"
