#!/bin/sh
# Modify only interface-scoped default routes on a disposable feth pair.
set -eu
export PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
bin=${1:?Supply an absolute path to nesh}
[ "$(uname -s)" = Darwin ]
case $(sysctl -n hw.model) in VirtualMac*) ;; *) exit 2 ;; esac
a=$(ifconfig feth create)
b=
cleanup() {
    ifconfig "$a" destroy
    if [ -n "$b" ]; then ifconfig "$b" destroy; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
b=$(ifconfig feth create)
ifconfig "$a" peer "$b"
ifconfig "$a" inet 198.18.247.1/29 up
ifconfig "$b" inet 198.18.247.2/29 up
ifconfig "$a" inet6 "fe80::247:1%$a/64" alias
ifconfig "$b" inet6 "fe80::247:2%$b/64" alias
ifconfig "$b" inet6 "fe80::247:3%$b/64" alias
i=0
while ifconfig "$a" | grep -qi tentative || ifconfig "$b" | grep -qi tentative; do
    [ "$i" -lt 80 ]; i=$((i+1)); sleep 0.1
done
for af in inet inet6; do
    if [ "$af" = inet ]; then
        prefix=0.0.0.0/0; gw=198.18.247.2; next=198.18.247.3; dest=203.0.113.99
    else
        prefix=::/0; gw="fe80::247:2%$a"; next="fe80::247:3%$a"; dest=2001:db8:ffff::99
    fi
    # An absent unscoped IPv6 default is a valid baseline.
    baseline() { route -n get "-$af" default 2>/dev/null | awk '/gateway:|interface:/{print}'; }
    before=$(baseline)
    route -n add "-$af" -ifscope "$a" default "$gw" >/dev/null
    route -n get "-$af" -ifscope "$a" "$dest" | grep -F "gateway: $gw" >/dev/null
    "$bin" --json route add "$prefix" --dev "$a" --via "$gw" | grep -q '"status":"unchanged"'
    "$bin" --json route replace "$prefix" --dev "$a" --via "$next" | grep -q '"verified":true'
    route -n get "-$af" -ifscope "$a" "$dest" | grep -F "gateway: $next" >/dev/null
    "$bin" --json route get "$dest" --dev "$a" | grep -F "\"address\":\"${next%%%*}\"" >/dev/null
    "$bin" --json route delete "$prefix" --dev "$a" --via "$next" | grep -q '"verified":true'
    if route -n get "-$af" -ifscope "$a" "$dest" 2>/dev/null | grep -F "gateway: $next" >/dev/null; then exit 1; fi
    [ "$before" = "$(baseline)" ]
    echo "Verified $af scoped default replacement, lookup, deletion and unscoped route baseline"
done
