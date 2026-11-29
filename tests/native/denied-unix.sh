#!/bin/sh
# Run as root with a disposable device. The identity has no network privilege.
set -eu
bin=${1:?Supply an absolute path to nesh}
dev=${2:?Supply a test-owned network interface}
[ "$(id -u)" -eq 0 ]
case "$dev" in lab0|epair[0-9]*a|vether[0-9]*|feth[0-9]*) ;; *) exit 2 ;; esac
dir=$(mktemp -d /tmp/nesh-denied.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
cp "$bin" "$dir/nesh"
chmod 755 "$dir" "$dir/nesh"
cd "$dir"
restricted() {
    case $(uname -s) in
        Linux) setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups "$dir/nesh" --json "$@" ;;
        Darwin) sudo -n -u nobody "$dir/nesh" --json "$@" ;;
        *)
            # BSD su takes a shell command. Only fixed test arguments or
            # native test interface names are accepted here.
            args=
            for arg do
                case "$arg" in *[!a-zA-Z0-9_:./%-]*) return 2 ;; esac
                args="$args '$arg'"
            done
            su -m nobody -c "exec '$dir/nesh' --json $args" ;;
    esac
}
read_view() {
    rc=0
    restricted "$@" >"$dir/out" 2>"$dir/error" || rc=$?
    case "$rc" in
        0) [ ! -s "$dir/error" ]; grep -q '"schema_version":1' "$dir/out" ;;
        4) [ ! -s "$dir/out" ]; grep -q '"code":"permission_denied"' "$dir/error" ;;
        *) cat "$dir/error" >&2; exit 1 ;;
    esac
}
read_view interface show "$dev"
for group in address route neighbor stats capabilities; do read_view "$group" --dev "$dev"; done
read_view dns
read_view socket --owners
if [ -s "$dir/out" ]; then grep -q '"code":"visibility_limited"' "$dir/out"; fi
read_view monitor --topic stats --initial --count 1
original=$("$dir/nesh" --json interface show "$dev")
case "$original" in *'"mtu":1371,'*) exit 2 ;; esac
denied() {
    rc=0
    restricted "$@" >"$dir/out" 2>"$dir/error" || rc=$?
    [ "$rc" -eq 4 ] || { cat "$dir/error" >&2; exit 1; }
    [ ! -s "$dir/out" ]
    grep -q '"code":"permission_denied"' "$dir/error"
}
denied interface set "$dev" --mtu 1371
"$dir/nesh" --json interface show "$dev" | grep -vq '"mtu":1371,'
for group in address route neighbor; do
    "$dir/nesh" --json "$group" --dev "$dev" >"$dir/before"
    if grep -q '"198.18.248.9"' "$dir/before"; then exit 2; fi
    case "$group" in
        address) denied address add 198.18.248.9/32 --dev "$dev" ;;
        route) denied route add 198.18.248.9/32 --dev "$dev" ;;
        neighbor) denied neighbor add 198.18.248.9 --dev "$dev" --lladdr 02:00:00:00:00:24 ;;
    esac
    "$dir/nesh" --json "$group" --dev "$dev" >"$dir/after"
    if grep -q '"198.18.248.9"' "$dir/after"; then exit 1; fi
done
echo "Verified restricted resource views, ownership scope, unprivileged write refusal, exit code, stderr framing and unchanged target"
