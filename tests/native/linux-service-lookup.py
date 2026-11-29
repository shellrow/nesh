"""Check a private authoritative lookup through each Linux service DNS provider."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time


def call(*args):
    return subprocess.check_output(args, text=True, timeout=20)


def serve(address, name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    question = labels + b"\0" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, 53))
        sock.settimeout(15)
        print("ready", flush=True)
        answered = False
        while True:
            try:
                request, peer = sock.recvfrom(2048)
            except TimeoutError:
                if answered:
                    return
                raise
            original = request[12:12 + len(question)]
            if original.lower() != question:
                continue
            header = request[:2] + struct.pack("!HHHHH", 0x8580, 1, 1, 0, 0)
            answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + socket.inet_aton("198.51.100.71")
            sock.sendto(header + original + answer, peer)
            answered = True
            sock.settimeout(2)


if sys.argv[1] == "serve":
    serve(*sys.argv[2:])
    sys.exit()

binary = str(Path(sys.argv[1]).resolve())
provider = sys.argv[2]
assert provider in ("NetworkManager", "systemd-resolved")
run = os.getpid()
dev = f"ndq{run}"
profile = f"nesh-dns-{run}"
suffix = f"n{run}.nesh.example.net"
name = f"fixture.{suffix}"
# Route only the point-to-point subnet and this run's unique test domain.
subnet = f"198.19.{run % 250}"
local, remote = subnet + ".1", subnet + ".2"
assert not json.loads(call("ip", "-j", "route", "show", "exact", subnet + ".0/30"))
peer = subprocess.Popen(["unshare", "-n", "sleep", "90"])
created = False
active_profile = False
authority = None
try:
    for _ in range(100):
        if os.stat(f"/proc/{peer.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
            break
        time.sleep(.02)
    else:
        raise AssertionError("Private peer namespace did not start")
    ns = ["nsenter", "-t", str(peer.pid), "-n"]
    call("ip", "link", "add", dev, "type", "veth", "peer", "name", "peer0", "netns", str(peer.pid))
    created = True
    call(*ns, "ip", "address", "add", remote + "/30", "dev", "peer0")
    call(*ns, "ip", "link", "set", "peer0", "up")
    if provider == "NetworkManager":
        call("nmcli", "device", "set", dev, "managed", "yes")
        call("nmcli", "connection", "add", "save", "no", "type", "ethernet", "ifname", dev,
             "con-name", profile, "ipv4.method", "manual", "ipv4.addresses", local + "/30",
             "ipv4.never-default", "yes", "ipv6.method", "disabled")
        active_profile = True
        call("nmcli", "connection", "up", profile)
    else:
        call("nmcli", "device", "set", dev, "managed", "no")
        call("ip", "address", "add", local + "/30", "dev", dev)
        call("ip", "link", "set", dev, "up")
        call("resolvectl", "default-route", dev, "no")
    result = json.loads(call(binary, "--json", "dns", "set", "--dev", dev, "--server", remote,
                             "--search", suffix))["data"]
    assert result["verified"] and result["provider"].lower() == provider.lower(), result
    authority = subprocess.Popen([*ns, sys.executable, __file__, "serve", remote, name], stdout=subprocess.PIPE, text=True)
    assert authority.stdout.readline().strip() == "ready"
    for _ in range(50):
        if remote in call("resolvectl", "dns", dev) and suffix in call("resolvectl", "domain", dev):
            break
        time.sleep(.1)
    else:
        raise AssertionError("Effective resolver did not pick up the private DNS configuration")
    try:
        rows = call("getent", "ahostsv4", name + ".").splitlines()
    except subprocess.CalledProcessError:
        print(call("resolvectl", "status", dev), file=sys.stderr)
        subprocess.run(["resolvectl", "query", "--type=A", name + "."], timeout=10)
        raise
    assert rows and all(row.split()[0] == "198.51.100.71" for row in rows), rows
    assert authority.wait(timeout=5) == 0
    print(f"Verified native resolver lookup through {provider} against an isolated authority")
finally:
    if authority and authority.poll() is None:
        authority.kill()
        authority.wait()
    try:
        if active_profile:
            call("nmcli", "connection", "delete", profile)
    finally:
        if created:
            call("ip", "link", "del", dev)
        peer.terminate()
        peer.wait(timeout=5)
