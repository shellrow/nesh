"""Run inside a fresh Ubuntu network namespace with CAP_NET_ADMIN."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time

binary = str(Path(sys.argv[1]).resolve())


def native(*args):
    return subprocess.check_output(args, text=True)


def nesh(*args, exit_code=0):
    run = subprocess.run([binary, "--json", *args], capture_output=True, text=True, timeout=15)
    assert run.returncode == exit_code, (args, run.returncode, run.stderr)
    if exit_code:
        assert not run.stdout
        return json.loads(run.stderr)["error"]
    assert not run.stderr, run.stderr
    return json.loads(run.stdout)["data"]


def iprows(*args):
    return json.loads(native("ip", "-j", *args))


assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
assert [r["ifname"] for r in iprows("link")] == ["lo"], "requires a fresh namespace"
native("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "peer0")
try:
    native("sh", str(Path(__file__).with_name("denied-unix.sh")), binary, "lab0")
    native("ip", "link", "set", "peer0", "up")
    assert nesh("if", "set", "lab0", "--state", "up", "--mtu", "1400", "--dry-run")["status"] == "planned"
    assert "UP" not in iprows("link", "show", "lab0")[0]["flags"]
    assert nesh("if", "set", "lab0", "--state", "up", "--mtu", "1400")["verified"]
    assert iprows("link", "show", "lab0")[0]["mtu"] == 1400
    assert nesh("if", "set", "lab0", "--mtu", "1400")["status"] == "unchanged"
    print("Verified interface changes and dry-run", flush=True)
    race = Path(binary).parent / "address-race"
    alias = "198.18.253.201"
    def count_alias():
        return sum(a["local"] == alias for r in iprows("addr", "show", "dev", "lab0") for a in r["addr_info"])
    assert count_alias() == 0
    for verb, expected in [("add", 1), ("delete", 0)]:
        subprocess.run([race, binary, verb, alias + "/32", "lab0"], check=True, timeout=20)
        assert count_alias() == expected

    native("ip", "tuntap", "add", "dev", "tun0", "mode", "tun")
    native("ip", "link", "set", "tun0", "up")
    native("sysctl", "-qw", "net.ipv4.conf.all.promote_secondaries=0",
           "net.ipv4.conf.tun0.promote_secondaries=0")
    primary, secondary = "192.0.2.10", "203.0.113.10"
    primary_peer, secondary_peer = "198.51.100.1", "198.51.100.2"
    def tun_addresses():
        return {a["local"] for r in iprows("-4", "addr", "show", "dev", "tun0") for a in r["addr_info"]}
    native("ip", "addr", "add", primary, "peer", primary_peer + "/24", "dev", "tun0")
    native("ip", "addr", "add", secondary, "peer", secondary_peer + "/24", "dev", "tun0")
    delete_primary = ["addr", "del", primary + "/24", "--dev", "tun0"]
    for options in (["--dry-run"], ["--peer", primary_peer], []):
        assert nesh(*delete_primary, *options, exit_code=6)["code"] == "unsafe_side_effect"
        assert tun_addresses() == {primary, secondary}
    assert nesh("addr", "del", secondary + "/24", "--dev", "tun0")["verified"]
    assert tun_addresses() == {primary}
    native("ip", "addr", "add", secondary, "peer", secondary_peer + "/24", "dev", "tun0")
    native("sysctl", "-qw", "net.ipv4.conf.tun0.promote_secondaries=1")
    assert nesh(*delete_primary)["verified"]
    assert tun_addresses() == {secondary}
    native("ip", "addr", "add", primary, "peer", primary_peer + "/32", "dev", "tun0")
    assert nesh("addr", "del", primary + "/32", "--dev", "tun0")["verified"]
    assert tun_addresses() == {secondary}
    native("ip", "link", "del", "tun0")
    print("Verified point-to-point address deletion and secondary promotion", flush=True)

    for local, peer, prefix in [
        ("192.0.2.10/24", "192.0.2.20", "198.51.100.0/24"),
        ("2001:db8:1::10/64", "2001:db8:1::20", "2001:db8:2::/64"),
    ]:
        family = "-4" if ":" not in peer else "-6"
        assert nesh("addr", "add", local, "--dev", "lab0")["verified"]
        assert nesh("addr", "add", local, "--dev", "lab0")["status"] == "unchanged"
        records = iprows(family, "address", "show", "dev", "lab0")[0]["addr_info"]
        assert any(r["local"] == local.split("/")[0] for r in records)
        for verb in ("add", "replace", "delete"):
            nesh("rt", verb, prefix, "--dev", "lab0", "--table", "0", exit_code=2)
        if family == "-6":
            for verb in ("add", "replace"):
                nesh("rt", verb, prefix, "--dev", "lab0", "--metric", "0", exit_code=2)
            assert not iprows("-6", "route", "show", "exact", prefix)
            plan = nesh("rt", "add", prefix, "--dev", "lab0", "--dry-run")
            assert plan["intended"][0]["metric"] == 1024
            assert nesh("rt", "add", prefix, "--dev", "lab0")["after"][0]["metric"] == 1024
            assert iprows("-6", "route", "show", "exact", prefix)[0]["metric"] == 1024
            assert nesh("rt", "delete", prefix, "--dev", "lab0")["verified"]
        else:
            assert nesh("rt", "add", prefix, "--dev", "lab0", "--metric", "0")["verified"]
            native("ip", "route", "add", prefix, "dev", "lab0", "metric", "17", "proto", "static")
            assert nesh("rt", "delete", prefix, "--dev", "lab0", "--metric", "0")["verified"]
            remaining = iprows("-4", "route", "show", "exact", prefix)
            assert [row.get("metric", 0) for row in remaining] == [17]
            assert nesh("rt", "delete", prefix, "--dev", "lab0", "--metric", "17")["verified"]
        assert not iprows(family, "route", "show", "exact", prefix)
        default = "0.0.0.0/0" if family == "-4" else "::/0"
        destination = "203.0.113.91" if family == "-4" else "2001:db8:99::91"
        assert not iprows(family, "route", "show", "default")
        assert nesh("rt", "add", default, "--dev", "lab0", "--via", peer, "--metric", "109")["verified"]
        assert iprows(family, "route", "get", destination)[0]["gateway"] == peer
        assert nesh("rt", "del", default, "--dev", "lab0", "--via", peer, "--metric", "109")["verified"]
        assert not iprows(family, "route", "show", "default")
        bad = local.split("/")[0] + ("/32" if family == "-4" else "/128")
        assert nesh("addr", "del", bad, "--dev", "lab0", exit_code=3)["code"] == "not_found"
        for verb, mac in [("add", "02:00:00:00:00:22"), ("replace", "02:00:00:00:00:23")]:
            assert nesh("neigh", verb, peer, "--dev", "lab0", "--lladdr", mac)["verified"]
            entry = iprows(family, "neigh", "show", "to", peer, "dev", "lab0")[0]
            assert entry["lladdr"] == mac and "PERMANENT" in entry["state"]
        route = ipaddress.ip_network(prefix)
        dest = str(route.network_address + 1)
        assert nesh("rt", "add", prefix, "--dev", "lab0", "--via", peer, "--metric", "17")["verified"]
        got = nesh("rt", "get", dest)
        assert got["selected_hop"]["via"]["address"] == peer
        assert iprows(family, "route", "get", dest)[0]["gateway"] == peer
        source = local.split("/")[0]
        if family == "-6":
            deadline = time.monotonic() + 5
            while "tentative" in native("ip", "-6", "addr", "show", "dev", "lab0", "to", local):
                assert time.monotonic() < deadline, "IPv6 preferred source remained tentative"
                time.sleep(0.05)
        native("ip", family, "route", "replace", prefix, "via", peer, "dev", "lab0",
               "metric", "17", "src", source, "proto", "static")
        assert nesh("rt", "replace", prefix, "--dev", "lab0", "--via", peer)["status"] == "unchanged"
        assert nesh("rt", "replace", prefix, "--dev", "lab0", "--metric", "31")["verified"]
        rows = iprows(family, "route", "show", "exact", prefix)
        assert len(rows) == 1 and "gateway" not in rows[0] and rows[0]["metric"] == 31
        assert rows[0]["prefsrc"] == source
        assert nesh("rt", "del", prefix, "--dev", "lab0", "--metric", "31")["verified"]
        assert not iprows(family, "route", "show", "exact", prefix)
        assert nesh("neigh", "del", peer, "--dev", "lab0")["verified"]
        assert not iprows(family, "neigh", "show", "to", peer, "dev", "lab0")
        assert nesh("addr", "del", local, "--dev", "lab0")["verified"]
        print("Verified", family, "address, neighbor, lookup and route mutations", flush=True)
    native("ip", "nexthop", "add", "id", "41", "dev", "lab0")
    native("ip", "nexthop", "add", "id", "42", "dev", "peer0")
    native("ip", "nexthop", "add", "id", "43", "group", "41,2/42,3")
    prefix = "198.51.100.0/24"
    native("ip", "route", "add", prefix, "nhid", "43", "proto", "static")
    for dev in ("lab0", "peer0"):
        routes = nesh("rt", "ls", "--dev", dev)["items"]
        route = next(r for r in routes if r["destination"]["address"] == "198.51.100.0")
        assert [h["weight"] for h in route["hops"]] == [2, 3]
    watcher = subprocess.Popen([binary, "--json", "mon", "--topic", "route", "--count", "1"],
                               stdout=subprocess.PIPE, text=True)
    try:
        assert json.loads(watcher.stdout.readline())["data"]["action"] == "ready"
        native("ip", "nexthop", "replace", "id", "43", "group", "41,4/42,1")
        output, _ = watcher.communicate(timeout=5)
        event = json.loads(output)["data"]
        assert event["delivery"] == "native" and event["action"] in ("change", "remove")
        changed = next(r for r in nesh("rt")["items"] if r["destination"]["address"] == "198.51.100.0")
        assert [h["weight"] for h in changed["hops"]] == [4, 1]
    finally:
        watcher.kill()
        watcher.wait()
    assert nesh("rt", "replace", prefix, "--dev", "lab0", exit_code=6)["code"] == "unsafe_side_effect"
    native("ip", "route", "del", prefix)
    for obj in ("43", "42", "41"): native("ip", "nexthop", "del", "id", obj)
    print("Verified referenced nexthop group weights, device filters and mutation protection")
    with subprocess.Popen([binary, "--json", "monitor", "--topic", "interface", "--count", "1"],
                          stdout=subprocess.PIPE, text=True) as proc:
        assert json.loads(proc.stdout.readline())["data"]["action"] == "ready"
        native("ip", "link", "set", "lab0", "mtu", "1420")
        output, _ = proc.communicate(timeout=5)
        change = json.loads(output)["data"]
        assert change["action"] == "change" and change["after"]["mtu"] == 1420
        assert change["delivery"] == "native"
    print("Verified external MTU change in the native monitor")
finally:
    native("ip", "link", "del", "lab0")
