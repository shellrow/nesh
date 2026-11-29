"""Compare native counters around a measured local TCP transfer in an isolated namespace."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

binary = str(Path(sys.argv[1]).resolve())
assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def counters():
    row = json.loads(subprocess.check_output(["ip", "-s", "-j", "link", "show", "lo"]))[0]["stats64"]
    return {f"{direction}_{k}":row[direction][k] for direction in ("rx","tx") for k in ("bytes","packets")}


def send_bytes():
    with socket.socket() as listener, socket.socket() as client:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        with server:
            data = bytes(2 * 1024 * 1024)
            def send():
                client.sendall(data)
                client.shutdown(socket.SHUT_WR)
            sender = threading.Thread(target=send)
            sender.start()
            count = 0
            while chunk := server.recv(65536): count += len(chunk)
            sender.join()
            assert count == len(data)
            return count


before = counters()
p = subprocess.Popen([binary,"--json","stats","watch","--dev","lo","--interval","500","--count","2"],
                     stdout=subprocess.PIPE)
first = json.loads(p.stdout.readline())["data"]["items"][0]
assert first["rx_bytes_per_s"] is None and first["tx_bytes_per_s"] is None
sent = send_bytes()
second = json.loads(p.stdout.readline())["data"]
assert p.wait(timeout=5) == 0
after = counters()
item = second["items"][0]
dt = second["elapsed_ms"]
for key in before:
    a = int(first["stats"]["counters"][key])
    b = int(item["stats"]["counters"][key])
    assert before[key] <= a < b <= after[key]
    assert int(item["delta"][key]) == b-a
    if key.endswith("bytes"):
        assert b-a >= sent
        assert abs(item[f"{key}_per_s"] - (b-a)*1000/dt) <= (b-a)*1000/dt * .01
print("Verified two MiB transfer, packet/byte deltas, native bounds and monotonic rates")

# Unchanged polls advance sampled_at internally. Consumers must still receive
# the exact initial row as the next before-image, including that timestamp.
import time
with subprocess.Popen([binary, "--json", "monitor", "--topic", "stats", "--initial",
                       "--interval", "100", "--count", "2"], stdout=subprocess.PIPE) as monitor:
    try:
        assert json.loads(monitor.stdout.readline())["data"]["action"] == "ready"
        initial = json.loads(monitor.stdout.readline())["data"]
        assert initial["action"] == "initial"
        time.sleep(.35)
        send_bytes()
        remaining, _ = monitor.communicate(timeout=5)
        event = json.loads(remaining)["data"]
        assert event["key"] == initial["key"] and event["before"] == initial["after"]
        assert event["action"] == "change" and event["delivery"] == "sampled"
    finally:
        monitor.kill()
print("Verified exact consumer before-image across unchanged statistics samples")
