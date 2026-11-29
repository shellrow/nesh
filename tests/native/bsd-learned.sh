#!/bin/sh
# Form a private Ethernet segment between the guest and a separate network stack.
set -eu
export PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
bin=${1:?Supply the absolute path to nesh}
os=$(uname -s)
dir=$(mktemp -d)
a=
b=
domain=
jailname=
rump=no
cleanup() {
    if [ "$rump" = yes ]; then rump.halt || true; fi
    if [ -n "$jailname" ]; then jail -r "$jailname"; fi
    if [ -n "$a" ] && ifconfig "$a" >/dev/null 2>&1; then ifconfig "$a" destroy; fi
    if [ "$os" = OpenBSD ] && [ -n "$b" ]; then ifconfig "$b" destroy; fi
    if [ "$os" = Darwin ] && [ -n "$b" ]; then ifconfig "$b" destroy; fi
    if [ -n "$domain" ] && ifconfig "lo$domain" >/dev/null 2>&1; then ifconfig "lo$domain" destroy; fi
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
case "$os" in
Darwin)
    case $(sysctl -n hw.model) in VirtualMac*) ;; *) exit 2 ;; esac
    a=$(ifconfig feth create)
    b=$(ifconfig feth create)
    ifconfig "$a" peer "$b"
    peer() { ifconfig "$b" "$@"; }
    ;;
FreeBSD)
    name=neshpeer$$
    jail -c name="$name" path=/ persist vnet allow.raw_sockets
    jailname=$name
    a=$(ifconfig epair create)
    b=${a%a}b
    ifconfig "$b" vnet "$name"
    peer() { jexec "$name" ifconfig "$b" "$@"; }
    ;;
OpenBSD)
    for n in 90 91 92 93 94 95; do
        if ! route -T "$n" -n show >/dev/null 2>&1 && ! ifconfig "lo$n" >/dev/null 2>&1; then domain=$n; break; fi
    done
    [ -n "$domain" ]
    unit=$((2 * (50 + $$ % 400)))
    for n in "$unit" "$((unit+1))"; do if ifconfig "pair$n" >/dev/null 2>&1; then exit 1; fi; done
    ifconfig "pair$unit" create
    a=pair$unit
    ifconfig "pair$((unit+1))" create
    b=pair$((unit+1))
    ifconfig "$b" rdomain "$domain" patch "$a"
    peer() { ifconfig "$b" "$@"; }
    ;;
NetBSD)
    for n in 0 1 2 3; do
        if [ -c "/dev/tap$n" ] && ! ifconfig "tap$n" >/dev/null 2>&1; then
            ifconfig "tap$n" create
            a=tap$n
            b=virt$n
            break
        fi
    done
    [ -n "$a" ]
    export RUMP_SERVER="unix://$dir/server"
    rump_server -lrumpnet -lrumpnet_net -lrumpnet_netinet -lrumpnet_netinet6 -lrumpnet_virtif "$RUMP_SERVER"
    rump=yes
    rump.ifconfig "$b" create
    peer() { rump.ifconfig "$b" "$@"; }
    ;;
*) exit 2 ;;
esac
sub=$((4 * (1 + $$ % 58)))
v4="203.0.113.$((sub+2))"
prefix="2001:db8:$(printf %x "$(($$ % 65536))"):ac"
v6="$prefix::2"
ifconfig "$a" up
peer up
ifconfig "$a" inet6 -ifdisabled 2>/dev/null || true
peer inet6 -ifdisabled 2>/dev/null || true
ifconfig "$a" inet "203.0.113.$((sub+1))/30" alias
peer inet "$v4/30" alias
ifconfig "$a" inet6 "$prefix::1/64" alias
peer inet6 "$v6/64" alias
if [ "$os" = Darwin ]; then
    # Link-local scope distinguishes the two ends of a pair in one stack.
    ifconfig "$a" inet6 "fe80::add:1%$a/64" alias
    peer inet6 "fe80::add:2%$b/64" alias
fi
i=0
while ifconfig "$a" | grep -iq tentative || peer | grep -iq tentative; do
    [ "$i" -lt 100 ]; i=$((i+1)); sleep 0.2
done

# The peer already owns v6. Duplicate detection runs asynchronously after
# installation. Wait for the kernel flag before testing a duplicate add.
rc=0
"$bin" --json addr add "$v6/64" --dev "$a" >"$dir/add" 2>"$dir/error" || rc=$?
case "$rc" in
    0) grep -q '"verified":true' "$dir/add" ;;
    6) grep -q '"code":"duplicate_address"' "$dir/error" ;;
    *) cat "$dir/error" >&2; exit 1 ;;
esac
i=0
until ifconfig "$a" | grep -F "$v6" | grep -iq duplicated; do
    [ "$i" -lt 80 ]; i=$((i+1)); sleep 0.2
done
"$bin" --json addr list --dev "$a" | grep -q "\"address\":\"$v6\"[^}]*}[^}]*\"state\":\"duplicate\""
rc=0
"$bin" --json addr add "$v6/64" --dev "$a" >"$dir/add" 2>"$dir/error" || rc=$?
[ "$rc" -eq 6 ]
grep -q '"code":"duplicate_address"' "$dir/error"
"$bin" --json addr delete "$v6/64" --dev "$a" | grep -q '"verified":true'
peer | grep -F "$v6" >/dev/null
echo "Verified native IPv6 duplicate detection, diagnosis and exact cleanup"
for family in 4 6; do
    if [ "$family" = 4 ]; then addr=$v4; probe=ping; else addr=$v6; probe=ping6; fi
    if [ "$os" = Darwin ] && [ "$family" = 6 ]; then addr="fe80::add:2%$a"; fi
    for pass in 1 2; do
        if [ "$os" = Darwin ] && [ "$family" = 4 ]; then
            # Darwin can deliver the echo to the host route. Confirm resolution
            # on the selected Ethernet interface independently below.
            ping -n -b "$a" -S "203.0.113.$((sub+1))" -W 500 -c 1 "$addr" >/dev/null || true
        elif [ "$os" = Darwin ]; then
            ping6 -n -I "$a" -c 1 "$addr" >/dev/null
        else
            "$probe" -n -c 1 "$addr" >/dev/null
        fi
        if [ "$family" = 4 ]; then arp -an; else ndp -an; fi | grep -F "$addr" | grep -F "$a" >/dev/null
        "$bin" --json neigh list --dev "$a" | grep -q "\"address\":\"${addr%%%*}\""
        "$bin" --json neigh delete "$addr" --dev "$a" >"$dir/deleted"
        grep -q '"verified":true' "$dir/deleted"
        grep -q '"permanent":false' "$dir/deleted"
        if "$bin" --json neigh list --dev "$a" | grep -q "\"address\":\"${addr%%%*}\""; then exit 1; fi
    done
    echo "Verified learned IPv$family neighbor, deletion and relearning on private Ethernet"
done
