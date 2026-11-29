#!/bin/sh
# Run as root in a disposable BSD guest. The caller supplies the binary.
set -eu
bin=${1:?Usage: bsd-roundtrip.sh /absolute/path/to/nesh}
export PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
os=$(uname -s)
case "$os" in
    Darwin)
        case $(sysctl -n hw.model) in
            VirtualMac*) driver=feth ;;
            *) echo "Run this fixture inside an Apple Virtualization macOS guest" >&2; exit 2 ;;
        esac ;;
    FreeBSD) driver=epair ;;
    NetBSD|OpenBSD) driver=vether ;;
    *) exit 2 ;;
esac
dev=$driver$((100 + $$ % 800))
if ifconfig "$dev" >/dev/null 2>&1; then exit 1; fi
result=$(mktemp)
created=
other=
monitor=
cleanup() {
    if [ -n "$monitor" ]; then kill "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true; fi
    rm -f "$result" "$result.events" "$result.err" "$result.monitor-err"
    if [ -n "$created" ]; then ifconfig "$created" destroy; fi
    if [ -n "$other" ]; then ifconfig "$other" destroy; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
case "$os" in
    Darwin)
        created=$(ifconfig feth create)
        other=$(ifconfig feth create)
        ifconfig "$created" peer "$other"
        ifconfig "$other" up ;;
    FreeBSD) created=$(ifconfig epair create) ;;
    *) ifconfig "$dev" create; created=$dev ;;
esac
dev=$created
sh "$(dirname "$0")/denied-unix.sh" "$bin" "$dev"
sub=$((4 * (1 + $$ % 58)))
local4="203.0.113.$((sub + 1))"
peer4="203.0.113.$((sub + 2))"
local6="2001:db8:$(printf %x "$(($$ % 65536))")::1"
peer6="2001:db8:$(printf %x "$(($$ % 65536))")::2"
route4="198.51.100.$sub/30"
route6="2001:db8:1:$(printf %x "$(($$ % 65536))")::/64"
check() {
    "$bin" --json "$@" > "$result"
    if ! grep -q '"schema_version":1' "$result"; then exit 1; fi
}
if [ "$os" = FreeBSD ]; then ifconfig "${dev%a}b" up; fi
ifconfig "$dev" inet6 -ifdisabled 2>/dev/null || true
check interface set "$dev" --mtu 1400 --dry-run
ifconfig "$dev" | grep 'mtu 1500' >/dev/null
check interface set "$dev" --mtu 1400 --state up
ifconfig "$dev" | grep 'mtu 1400' >/dev/null
check interface set "$dev" --mtu 1400 --state up
grep -q '"status":"unchanged"' "$result"
canonical=$("$bin" --json if show "$dev" | sed -n 's/.*"dev":"\(index:[0-9][0-9]*\)".*/\1/p')
[ -n "$canonical" ]
interval=60000
if [ "$os" = NetBSD ]; then interval=200; fi
"$bin" --json monitor --topic interface --interval "$interval" > "$result.events" 2>"$result.err" &
monitor=$!
i=0
until grep -q '"action":"ready"' "$result.events"; do
    if [ "$i" -ge 50 ]; then cat "$result.err" >&2; exit 1; fi
    sleep 0.1
    i=$((i+1))
done
ifconfig "$dev" mtu 1421
if [ "$os" = NetBSD ]; then
    i=0
    until grep -F "$canonical" "$result.events" | grep -q '"mtu":1421'; do
        if [ "$i" -ge 50 ]; then echo "Timed out reconciling an MTU-only update" >&2; exit 1; fi
        sleep 0.1
        i=$((i+1))
    done
    # NetBSD sends IFINFO for admin changes and omits it for MTU-only changes.
    ifconfig "$dev" down
fi
i=0
until grep -F '"action":"change"' "$result.events" | grep -F '"delivery":"native"' | grep -F "$canonical" | grep -q '"mtu":1421'; do
    if [ "$i" -ge 50 ]; then cat "$result.err" >&2; exit 1; fi
    sleep 0.1
    i=$((i+1))
done
if [ "$os" = NetBSD ]; then ifconfig "$dev" up; fi
kill -INT "$monitor"
rc=0
wait "$monitor" || rc=$?
monitor=
[ "$rc" -eq 130 ]
grep -q '"code":"interrupted"' "$result.err"
echo "Verified native external interface notification and interrupt"
echo "Verified interface field write, dry-run and no-op"
oracle=$(dirname "$bin")/event-oracle
: >"$result.events"
"$bin" --json monitor --topic address --topic route --topic neighbor --initial --interval 100 >"$result.events" 2>"$result.monitor-err" &
monitor=$!
"$oracle" "$result.events" control ready - -
observe() { "$oracle" "$result.events" "$1" "$2" "$canonical" "$3"; }

check addr add "$local4/30" --dev "$dev"
observe address add "$local4"
ifconfig "$dev" | grep -F "$local4" >/dev/null
check addr add "$local4/30" --dev "$dev"
grep -q '"status":"unchanged"' "$result"
check addr add "$local6/64" --dev "$dev"
observe address add "$local6"
ifconfig "$dev" | grep -F "$local6" >/dev/null
# Host-width aliases and a wrong-prefix removal must preserve both primaries.
alias4="198.51.100.$((sub + 3))"
alias6="2001:db8:$(printf %x "$(($$ % 65536))")::4"
race=$(dirname "$bin")/address-race
count_ipv4() {
    ifconfig "$dev" | awk -v ip="$1" '$1 == "inet" {split($2, a, "/"); if (a[1] == ip) n++} END {print n+0}'
}
[ "$(count_ipv4 "$alias4")" -eq 0 ]
"$race" "$bin" add "$alias4/32" "$dev"
[ "$(count_ipv4 "$alias4")" -eq 1 ]
"$race" "$bin" delete "$alias4/32" "$dev"
[ "$(count_ipv4 "$alias4")" -eq 0 ]
[ "$(count_ipv4 "$local4")" -eq 1 ]
check addr add "$alias4/32" --dev "$dev"
check addr add "$alias6/128" --dev "$dev"
rc=0
"$bin" --json addr delete "$alias4/31" --dev "$dev" >"$result" 2>"$result.err" || rc=$?
[ "$rc" -eq 3 ]
[ ! -s "$result" ]
grep -q '"code":"not_found"' "$result.err"
ifconfig "$dev" | grep -F "$alias4" >/dev/null
check addr delete "$alias4/32" --dev "$dev"
check addr delete "$alias6/128" --dev "$dev"
scoped="fe80::a53:$(printf %x "$(($$ % 65536))")"
check addr add "$scoped%$dev/64" --dev "$dev"
grep -q "\"address\":\"$scoped\",\"family\":\"ipv6\",\"zone\":\"$canonical\"" "$result"
check addr delete "$scoped%$dev/64" --dev "$dev"
ifconfig "$dev" | grep -F "$local4" >/dev/null
ifconfig "$dev" | grep -F "$local6" >/dev/null
echo "Verified IPv4 and IPv6 address creation"
for family in 4 6; do
    if [ "$family" = 4 ]; then peer=$peer4; prefix=$route4; else peer=$peer6; prefix=$route6; fi
    check neigh add "$peer" --lladdr 02:00:00:00:00:22 --dev "$dev"
    observe neighbor add "$peer"
    if [ "$family" = 4 ]; then arp -an; else ndp -an; fi | grep -F "$peer" | grep -Ei '(^|[[:space:]])0?2(:0{1,2}){4}:22([[:space:]]|$)' >/dev/null
    check rt list --dev "$dev"
    if grep -Fq "\"destination\":{\"address\":\"$peer\"" "$result"; then
        echo "Neighbor cache entry appeared in the forwarding table" >&2; exit 1
    fi
    check neigh replace "$peer" --lladdr 02:00:00:00:00:23 --dev "$dev"
    if [ "$family" = 4 ]; then arp -an; else ndp -an; fi | grep -F "$peer" | grep -Ei '(^|[[:space:]])0?2(:0{1,2}){4}:23([[:space:]]|$)' >/dev/null
    check neigh del "$peer" --dev "$dev"
    observe neighbor remove "$peer"
    check rt add "$prefix" --dev "$dev" --via "$peer"
    observe route add "${prefix%/*}"
    netstat -rn | grep -F "$peer" >/dev/null
    check rt get "${prefix%/*}"
    grep -q "\"address\":\"$peer\"" "$result"
    check rt replace "$prefix" --dev "$dev" --via "$peer"
    grep -q '"status":"unchanged"' "$result"
    if [ "$family" = 4 ]; then
        # The second IPv4 gateway is reachable over a separate test prefix.
        ifconfig "$dev" inet "198.18.120.1/30" alias
        next=198.18.120.2
    else
        next="2001:db8:$(printf %x "$(($$ % 65536))")::3"
    fi
    check rt replace "$prefix" --dev "$dev" --via "$next"
    check rt get "${prefix%/*}"
    grep -q "\"address\":\"$next\"" "$result"
    check rt replace "$prefix" --dev "$dev" --via "$next"
    grep -q '"status":"unchanged"' "$result"
    check rt del "$prefix" --dev "$dev" --via "$next"
    observe route remove "${prefix%/*}"
    echo "Verified IPv$family neighbor and route changes"
done
check addr del "$local4/30" --dev "$dev"
check addr del "$local6/64" --dev "$dev"
observe address remove "$local6"
if ifconfig "$dev" | grep -F "$local4" >/dev/null; then exit 1; fi
check interface set "$dev" --state down --mtu 1500
ifconfig "$dev" | grep 'mtu 1500' >/dev/null
echo "Verified address removal and original MTU"
kill -INT "$monitor"
rc=0
wait "$monitor" || rc=$?
monitor=
[ "$rc" -eq 130 ]
echo "Verified IPv4/IPv6 durable address, route and neighbor events with exact consumer before-images"
