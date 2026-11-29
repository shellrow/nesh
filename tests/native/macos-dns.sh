#!/bin/sh
# Run inside an Apple Virtualization guest. Create a service on an unused guest adapter.
set -eu
export LC_ALL=C
bin=${1:?Supply the absolute path to nesh}
case $(sysctl -n hw.model) in VirtualMac*) ;; *) exit 2 ;; esac
[ "$(id -u)" = 0 ]
name="nesh-dns-$$"
dev=${2:?Supply an unused guest network device}
fixture=${3:?Supply the compiled macos-service fixture}
oracle=${4:?Supply the compiled resolver-lookup helper}
fault_oracle=${5:?Supply the nesh library test executable}
if route -n get default | grep -Eq "interface: $dev$"; then exit 1; fi
if ifconfig "$dev" | grep -Eq '^[[:space:]]+inet6? '; then exit 1; fi
id=$("$fixture" create "$dev" "$name")
[ -n "$id" ]
key="State:/Network/Service/$id/DNS"
published=no
events=$(mktemp)
monitor=
cleanup() {
    if [ -n "$monitor" ]; then kill -INT "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true; fi
    rm -f "$events" "$events.err"
    if [ "$published" = yes ]; then echo "remove $key" | scutil; fi
    "$fixture" remove "$id" "$name"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
"$bin" --json dns set --service "$id" --server fe80::53 --dry-run | grep -q '"status":"planned"'
if "$bin" --json dns set --service "$id" --server fe80::53 --server "fe80::53%$dev" --dry-run >"$events" 2>"$events.err"; then
    exit 1
else
    [ "$?" -eq 2 ]
fi
networksetup -setsearchdomains "$name" baseline.nesh.test
fault_test=dns::apple::configuration::tests::service_apply_compensation
"$fault_oracle" --list --ignored | grep -Fx "$fault_test: test" >/dev/null
NESH_TEST_SERVICE_ID="$id" NESH_TEST_SERVICE_NAME="$name" NESH_TEST_SERVICE_DEVICE="$dev" \
    "$fault_oracle" --ignored --exact "$fault_test"
[ "$(networksetup -getsearchdomains "$name" | tail -1)" = baseline.nesh.test ]
event_oracle=$(dirname "$bin")/event-oracle
"$bin" --json monitor --topic dns --initial --interval 100 >"$events" 2>"$events.err" &
monitor=$!
"$event_oracle" "$events" control ready - -
dns() { "$bin" --json dns "$@" --service "$id"; }
dns set --server 192.0.2.53 --dry-run | grep -q '"status":"planned"'
if networksetup -getdnsservers "$name" | grep -Fq '192.0.2.53'; then exit 1; fi
dns set --server 192.0.2.53 --server 2001:db8::53 | grep -q '"verified":true'
"$event_oracle" "$events" dns change "$id" 192.0.2.53
[ "$(networksetup -getdnsservers "$name")" = "$(printf '192.0.2.53\n2001:db8::53')" ]
[ "$(networksetup -getsearchdomains "$name" | tail -1)" = baseline.nesh.test ]
dns set --server 192.0.2.53 --server 2001:db8::53 | grep -q '"status":"unchanged"'
networksetup -setnetworkserviceenabled "$name" off
dns set --search offline.nesh.test | grep -q '"verified":true'
[ "$(networksetup -getsearchdomains "$name" | tail -1)" = offline.nesh.test ]
dns clear --field servers | grep -q '"verified":true'
if networksetup -getdnsservers "$name" | grep -Fq '192.0.2.53'; then exit 1; fi
[ "$(networksetup -getsearchdomains "$name" | tail -1)" = offline.nesh.test ]
networksetup -setnetworkserviceenabled "$name" on
dns clear --field search | grep -q '"verified":true'
if networksetup -getsearchdomains "$name" | grep -Fq 'offline.nesh.test'; then exit 1; fi
echo "Verified service-scoped DNS preferences, both families and field isolation across disable/enable"

# A supplemental provider can publish DNS for a service without carrier.
# Copy the preferences actually committed by nesh into the test-owned state
# entity as a VPN provider would. The system resolver chooses the authority.
"$fixture" seed "$id" "$name"
dns set --server 127.0.0.1 | grep -q '"verified":true'
published=yes
scutil <<SCUTIL
get Setup:/Network/Service/$id/DNS
set $key
SCUTIL
for i in 1 2 3 4 5; do
    if scutil --dns | grep -q 'domain   : nesh.example.net'; then break; fi
    sleep 1
done
scutil --dns | grep -q 'domain   : nesh.example.net'
dns show | grep -q '"view":"active"'
"$oracle" 127.0.0.1:19553 0
