"""Exercise systemd-resolved on a temporary unmanaged link in a booted Linux guest."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

binary = str(Path(sys.argv[1]).resolve())
device = f"nsr{os.getpid()}"


def native(*args):
    return subprocess.check_output(args, text=True)


def nesh(*args):
    p = subprocess.run([binary, "--json", "dns", *args, "--dev", device], capture_output=True, text=True, timeout=10)
    assert p.returncode == 0, (p.returncode, p.stderr)
    return json.loads(p.stdout)["data"]


native("ip", "link", "add", device, "type", "dummy")
try:
    native("nmcli", "device", "set", device, "managed", "no")
    native("ip", "link", "set", device, "up")
    for _ in range(50):
        if subprocess.run(["resolvectl", "status", device], capture_output=True).returncode == 0:
            break
        time.sleep(0.1)
    native("resolvectl", "domain", device, "~nesh-route.example")
    assert nesh("set", "--server", "192.0.2.53", "--dry-run")["status"] == "planned"
    result = nesh("set", "--server", "192.0.2.53", "--server", "2001:db8::53")
    assert result["provider"] == "systemd-resolved" and result["verified"]
    assert "192.0.2.53 2001:db8::53" in native("resolvectl", "dns", device)
    assert nesh("set", "--server", "192.0.2.53", "--server", "2001:db8::53")["status"] == "unchanged"
    p = subprocess.Popen([binary, "--json", "mon", "--topic", "dns", "--interval", "60000"], stdout=subprocess.PIPE, bufsize=0)
    try:
        import selectors
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            assert selector.select(5), "missing ready record"
            ready = json.loads(p.stdout.readline())["data"]
            assert ready["action"] == "ready", ready
            native("resolvectl", "dns", device, "192.0.2.54")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                assert selector.select(max(0, deadline - time.monotonic())), "missing native DNS notification"
                event = json.loads(p.stdout.readline())["data"]
                row = event["after"]
                if row and row["provider"] == "systemd-resolved" and row["dev"] == result["after"][0]["dev"] and [s["ip"]["address"] for s in row["servers"]] == ["192.0.2.54"]:
                    assert event["delivery"] == "native", event["delivery"]
                    break
            else:
                raise AssertionError("Missing the selected link's resolved DNS change")
    finally:
        p.terminate()
        p.wait(timeout=5)
    native("resolvectl", "domain", device, "~nesh-route.example", "observe.example")
    assert nesh("clear", "--field", "servers")["verified"]
    assert "observe.example" in native("resolvectl", "domain", device)
    assert nesh("clear", "--field", "search")["verified"]
    assert "~nesh-route.example" in native("resolvectl", "domain", device)
finally:
    native("ip", "link", "del", device)
print("Verified standalone resolved writes, field isolation, routing domains and native DNS events")
