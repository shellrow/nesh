#!/bin/sh
# Run the real binary with an empty PATH and trace each descendant exec.
set -eu
bin=${1:?Supply the absolute executable path}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
os=$(uname -s)
case "$os" in
    Linux) tracer=$(command -v strace) ;;
    FreeBSD|NetBSD|OpenBSD) tracer=$(command -v ktrace) ;;
    *) exit 2 ;;
esac
for group in interface address route neighbor socket dns stats capabilities; do
    set -- --json "$group"
    if [ "$group" = socket ]; then set -- "$@" --owners; fi
    if [ "$os" = Linux ]; then
        PATH= "$tracer" -f -qq -e trace=execve,execveat -o "$dir/exec" "$bin" "$@" >/dev/null
        count=$(grep -Ec 'execve(at)?\(' "$dir/exec")
    else
        PATH= "$tracer" -i -t c -f "$dir/trace" "$bin" "$@" >/dev/null
        kdump -f "$dir/trace" > "$dir/exec"
        count=$(grep -Ec 'CALL[[:space:]]+(f?execve|execveat)\(' "$dir/exec")
    fi
    [ "$count" = 1 ] || { echo "$group produced $count exec calls" >&2; exit 1; }
done
echo 'Verified one executable image per resource group including socket ownership'
