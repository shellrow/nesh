#!/bin/sh
# Sample disappearance and re-creation of the same test-owned interface name.
set -eu
export PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
bin=${1:?Supply the absolute path to nesh}
os=$(uname -s)
case "$os" in
    Linux) driver=nst; [ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] ;;
    Darwin) case $(sysctl -n hw.model) in VirtualMac*) driver=feth ;; *) exit 2 ;; esac ;;
    FreeBSD) driver=epair ;;
    NetBSD|OpenBSD) driver=vether ;;
    *) exit 2 ;;
esac
unit=$((3800 + $$ % 600))
base=$driver$unit
dev=$base
if [ "$os" = FreeBSD ]; then dev=${base}a; fi
dir=$(mktemp -d)
created=
watch=
focused=
exists() {
    if [ "$os" = Linux ]; then ip link show "$dev" >/dev/null 2>&1; else ifconfig "$dev" >/dev/null 2>&1; fi
}
create() {
    if exists; then exit 2; fi
    if [ "$os" = Linux ]; then ip link add "$dev" type dummy; else ifconfig "$base" create >/dev/null; fi
    created=yes
}
destroy() {
    if [ "$os" = Linux ]; then ip link del "$dev"; else ifconfig "$dev" destroy; fi
    created=
}
cleanup() {
    for p in "$watch" "$focused"; do
        if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
    done
    if [ -n "$created" ]; then destroy; fi
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
wait_for() {
    tries=0
    until "$@"; do [ "$tries" -lt 80 ]; tries=$((tries+1)); sleep 0.1; done
}
has_new() {
    # In compact JSON each stats item contains the discontinuity and then its stats row.
    grep -Eq "\"discontinuity\":\"new_interface\",\"rx_bytes_per_s\":null,\"stats\":\{[^}]*\},\"dev\":\"$key\"" "$dir/all"
}
"$bin" --json stats watch --interval 100 >"$dir/all" 2>"$dir/err" &
watch=$!
wait_for grep -q '"tick":"1"' "$dir/all"
create
identify() { "$bin" --json if show "$dev" | sed -n 's/.*"dev":"\(index:[0-9][0-9]*\)".*/\1/p'; }
key=$(identify)
[ -n "$key" ]
wait_for has_new
"$bin" --json stats watch --dev "$dev" --interval 100 >"$dir/one" 2>"$dir/focused.err" &
focused=$!
wait_for grep -q '"tick":"1"' "$dir/one"
destroy
wait_for grep -q '"code":"stale_target"' "$dir/focused.err"
rc=0; wait "$focused" || rc=$?; focused=
[ "$rc" -eq 6 ]
# Wait for a complete unfiltered observation without the old key.
absent() { tail -n 1 "$dir/all" | grep '"kind":"sample"' | grep -Fvq "\"dev\":\"$key\""; }
wait_for absent
old_count=$(wc -l <"$dir/all")
create
key=$(identify)
[ -n "$key" ]
new_again() {
    tail -n "+$((old_count+1))" "$dir/all" | grep -Eq "\"discontinuity\":\"new_interface\",\"rx_bytes_per_s\":null,\"stats\":\{[^}]*\},\"dev\":\"$key\""
}
wait_for new_again
echo "Verified a re-created interface has a fresh statistics baseline, null rate and a stale-target diagnostic for the previous watch"
