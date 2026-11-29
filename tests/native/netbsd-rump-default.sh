#!/bin/sh
# The route socket, interface ioctls and route sysctls all target a fresh rump kernel.
set -eu
export PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
bin=${1:?Supply an absolute path to nesh}
[ "$(uname -s)" = NetBSD ]
dev=shmif77
if ifconfig "$dev" >/dev/null 2>&1; then exit 2; fi
dir=$(mktemp -d)
export RUMP_SERVER="unix://$dir/server"
started=
cleanup() {
    if [ -n "$started" ]; then rump.halt; fi
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
rump_server -lrumpnet -lrumpnet_net -lrumpnet_netinet -lrumpnet_netinet6 -lrumpnet_shmif "$RUMP_SERVER"
started=yes
rump.ifconfig "$dev" create
rump.ifconfig "$dev" linkstr "$dir/bus"
rump.ifconfig "$dev" inet 192.0.2.1/24 up
rump.ifconfig "$dev" inet6 2001:db8:248::1/64 alias
run() { env LD_PRELOAD=/usr/lib/librumphijack.so RUMPHIJACK=socket=all:nolocal,sysctl=yes "$bin" --json "$@"; }
run interface show "$dev" | grep -F "\"name\":\"$dev\"" >/dev/null
if run route list | grep -q '"prefix_len":0,'; then exit 2; fi
for family in inet inet6; do
    if [ "$family" = inet ]; then
        prefix=0.0.0.0/0; dest=198.51.100.8; gw=192.0.2.2; next=192.0.2.3
    else
        prefix=::/0; dest=2001:db8:999::8; gw=2001:db8:248::2; next=2001:db8:248::3
    fi
    run route add "$prefix" --dev "$dev" --via "$gw" | grep -q '"verified":true'
    rump.route -n get "-$family" "$dest" | grep -F "gateway: $gw" >/dev/null
    run route replace "$prefix" --dev "$dev" --via "$next" | grep -q '"verified":true'
    rump.route -n get "-$family" "$dest" | grep -F "gateway: $next" >/dev/null
    run route delete "$prefix" --dev "$dev" --via "$next" | grep -q '"verified":true'
    if rump.route -n get "-$family" "$dest" >/dev/null 2>&1; then exit 1; fi
    echo "Verified $family default add, replace, lookup and exact removal in an independent NetBSD network stack"
done
