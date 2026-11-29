"""Exercise real kernel notification loss while the consumer is suspended."""
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

binary = str(Path(sys.argv[1]).resolve())
assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
subprocess.run(["ip", "link", "add", "loss0", "type", "dummy"], check=True)
p = subprocess.Popen([binary, "--json", "monitor", "--topic", "interface", "--initial"],
                     stdout=subprocess.PIPE, bufsize=0)
try:
    view = {}
    previous = 0

    def event(deadline):
        global previous
        assert select.select([p.stdout], [], [], max(0, deadline-time.monotonic()))[0], "monitor timeout"
        record = json.loads(p.stdout.readline())["data"]
        assert int(record["seq"]) == previous + 1
        previous += 1
        if record["topic"]:
            key = record["key"]
            if record["before"] is not None:
                assert view[key] == record["before"]
            if record["after"] is None:
                del view[key]
            else:
                view[key] = record["after"]
        return record

    limit = time.monotonic() + 5
    assert event(limit)["action"] == "ready"
    while "loss0" not in [r["name"] for r in view.values()]:
        assert event(limit)["action"] == "initial"
    for generation, marker in [(2, 1432), (3, 1434)]:
        os.kill(p.pid, signal.SIGSTOP)
        commands = [f"link set loss0 mtu {1450 + i % 2}" for i in range(6000)]
        commands.append(f"link set loss0 mtu {marker}")
        subprocess.run(["ip", "-batch", "-"], input="\n".join(commands) + "\n", text=True, check=True)
        os.kill(p.pid, signal.SIGCONT)
        actions = []
        limit = time.monotonic() + 10
        while True:
            current = event(limit)
            actions.append(current["action"])
            if current["action"] == "resync_end":
                break
        controls = [action for action in actions if action in ("gap", "resync_begin", "resync_end")]
        assert controls == ["gap", "resync_begin", "resync_end"]
        assert int(current["generation"]) == generation
        after = json.loads(subprocess.check_output([binary, "--json", "if", "ls"]))["data"]["items"]
        assert sorted(view.values(), key=lambda r:r["dev"]) == sorted(after,key=lambda r:r["dev"])
        expected = json.loads(subprocess.check_output(["ip","-j","link","show","loss0"]))[0]["mtu"]
        assert next(r["mtu"] for r in view.values() if r["name"] == "loss0") == expected == marker
    print("Verified kernel loss, generation boundaries, complete replay and independent MTU")
finally:
    os.kill(p.pid, signal.SIGCONT)
    p.send_signal(signal.SIGINT)
    assert p.wait(timeout=5) == 130
    subprocess.run(["ip","link","del","loss0"],check=True)
