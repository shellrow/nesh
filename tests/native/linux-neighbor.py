"""Verify learned neighbors and IPv6 duplicate detection between two private network stacks."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

binary = str(Path(sys.argv[1]).resolve())
assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino


def call(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def nesh(*args, code=0):
    p = subprocess.run([binary, "--json", *args], text=True, capture_output=True, timeout=10)
    assert p.returncode == code, (args, p.returncode, p.stderr)
    return json.loads(p.stderr if code else p.stdout)["error" if code else "data"]


child = subprocess.Popen(["unshare", "-n", "sleep", "90"])
try:
    for _ in range(50):
        if os.stat(f"/proc/{child.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
            break
        time.sleep(.05)
    else:
        raise AssertionError("Peer network namespace did not start")
    peer = ["nsenter", "-t", str(child.pid), "-n"]
    call("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "peer0", "netns", str(child.pid))
    call("ip", "link", "set", "lab0", "up")
    call(*peer, "ip", "link", "set", "peer0", "up")
    mac = json.loads(call(*peer, "ip", "-j", "link", "show", "peer0"))[0]["address"]
    for fam, local, remote, prefix in [("-4","192.0.2.10","192.0.2.20","24"),
                                       ("-6","2001:db8::10","2001:db8::20","64")]:
        opts = ["nodad"] if fam == "-6" else []
        call("ip", "addr", "add", f"{local}/{prefix}", "dev", "lab0", *opts)
        call(*peer, "ip", "addr", "add", f"{remote}/{prefix}", "dev", "peer0", *opts)
        for cycle in range(2):
            call("ping", fam, "-n", "-I", "lab0", "-c", "1", "-W", "2", remote)
            native = json.loads(call("ip", "-j", "neigh", "show", "to", remote, "dev", "lab0"))[0]
            row = next(r for r in nesh("neigh", "--dev", "lab0", fam)["items"] if r["ip"]["address"] == remote)
            assert native["lladdr"] == row["link_address"] == mac
            assert row["permanent"] is False and row["state"].upper() in native["state"]
            assert nesh("neigh", "del", remote, "--dev", "lab0")["verified"]
            assert not json.loads(call("ip", "-j", "neigh", "show", "to", remote, "dev", "lab0"))
    added = nesh("addr", "add", "2001:db8::20/64", "--dev", "lab0")
    assert added["after"][0]["state"] == "tentative"
    for _ in range(80):
        row = next(r for r in nesh("addr", "--dev", "lab0", "-6")["items"] if r["local"]["address"] == "2001:db8::20")
        if row["state"] == "duplicate":
            break
        time.sleep(.1)
    else:
        raise AssertionError("DAD did not detect the existing address on the peer")
    all_native = json.loads(call("ip", "-6", "-j", "addr", "show", "dev", "lab0"))[0]["addr_info"]
    assert any(a.get("dadfailed") and a["local"] == "2001:db8::20" for a in all_native)
    assert nesh("addr", "add", "2001:db8::20/64", "--dev", "lab0", code=6)["code"] == "duplicate_address"
    assert nesh("addr", "del", "2001:db8::20/64", "--dev", "lab0")["verified"]
finally:
    child.terminate()
    child.wait(timeout=5)
print("Verified learned ARP and NDP removal and relearning, DAD transitions and duplicate conflict")
