"""Restart a real resolver on a private system bus and replay the monitor's DNS view."""
import json
import os
from pathlib import Path
import pwd
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time

binary = str(Path(sys.argv[1]).resolve(strict=True))
assert os.geteuid() == 0
for namespace in ["net", "mnt"]:
    assert os.stat("/proc/self/ns/" + namespace).st_ino != os.stat("/proc/1/ns/" + namespace).st_ino
run = subprocess.check_call
run(["mount", "--make-rprivate", "/"])
run(["mount", "-t", "tmpfs", "tmpfs", "/run"])
run(["ip", "link", "set", "lo", "up"])
run(["ip", "link", "add", "labdns0", "type", "dummy"])
run(["ip", "addr", "add", "192.0.2.1/24", "dev", "labdns0"])
run(["ip", "link", "set", "labdns0", "up"])
Path("/run/dbus").mkdir()
Path("/run/systemd/resolve").mkdir(parents=True)
account = pwd.getpwnam("systemd-resolve")
os.chown("/run/systemd/resolve", account.pw_uid, account.pw_gid)
bus = resolver = monitor = None
records = queue.Queue()
rows = {}
seq = 0
generation = 0
service = "org.freedesktop.resolve1"


def has_owner():
    return subprocess.check_output(["busctl", "--system", "call", "org.freedesktop.DBus",
                                    "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                                    "s", service], text=True).strip() == "b true"


def until(condition):
    limit = time.monotonic() + 8
    while not condition():
        if time.monotonic() >= limit:
            raise TimeoutError("Private service failed to change state")
        time.sleep(0.05)


def start_bus(log):
    proc = subprocess.Popen(["dbus-daemon", "--system", "--nofork", "--nopidfile"],
                            stdout=log, stderr=log)
    try:
        until(lambda: subprocess.run(["busctl", "--system", "list", "--no-pager"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0)
        return proc
    except BaseException:
        stop(proc)
        raise


def start_resolver(log):
    proc = subprocess.Popen(["/usr/lib/systemd/systemd-resolved"], stdout=log, stderr=log)
    try:
        until(has_owner)
        return proc
    except BaseException:
        stop(proc)
        raise


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def consume(action, timeout=12):
    global seq, generation
    limit = time.monotonic() + timeout
    controls = []
    while True:
        raw = records.get(timeout=max(0.01, limit - time.monotonic()))
        assert raw, "Monitor exited before recovery"
        event = json.loads(raw)["data"]
        seq += 1
        assert int(event["seq"]) == seq
        key = event["key"]
        if key is None:
            controls.append(event["action"])
        else:
            assert rows.get(key) == event["before"]
            if event["after"] is None:
                del rows[key]
            else:
                rows[key] = event["after"]
        if event["action"] == action:
            if action == "resync_end":
                assert "gap" in controls and "resync_begin" in controls
                assert int(event["generation"]) > generation
            generation = int(event["generation"])
            break


def read_pipe(stream):
    for line in stream:
        records.put(line)
    records.put(None)


try:
    with tempfile.TemporaryDirectory() as tmp:
        # Overlay the resolved target in this mount namespace for the reader
        # while the private daemon stops, independently of the guest's owner.
        target = Path("/etc/resolv.conf").resolve()
        if not target.exists():
            assert target.is_relative_to("/run"), "Expected the system resolver target to exist"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
        fixture = Path(tmp, "static")
        fixture.write_text("nameserver 192.0.2.54\n")
        run(["mount", "--bind", str(fixture), str(target)])
        with Path(tmp, "service.log").open("w+") as log:
            try:
                bus = start_bus(log)
                resolver = start_resolver(log)
                run(["resolvectl", "dns", "labdns0", "192.0.2.53"])
                monitor = subprocess.Popen([binary, "--json", "monitor", "--topic", "dns", "--initial",
                                            "--interval", "150"], stdout=subprocess.PIPE, text=True)
                threading.Thread(target=read_pipe, args=(monitor.stdout,), daemon=True).start()
                consume("ready")
                stop(resolver)
                until(lambda: not has_owner())
                consume("resync_end")
                resolver = start_resolver(log)
                consume("resync_end")
                stop(resolver)
                until(lambda: not has_owner())
                consume("resync_end")
                stop(bus)
                consume("resync_end")
                bus = start_bus(log)
                resolver = start_resolver(log)
                consume("resync_end", timeout=40)
                snapshot = json.loads(subprocess.check_output([binary, "--json", "dns"]))["data"]["items"]
                norm = lambda row: json.dumps(row, sort_keys=True)
                assert sorted(map(norm, rows.values())) == sorted(map(norm, snapshot))
                dns = subprocess.check_output(["resolvectl", "dns", "labdns0"], text=True)
                exported = [s["ip"]["address"] for row in snapshot if row["provider"] == "systemd-resolved"
                            for s in row["servers"]]
                assert ("192.0.2.53" in exported) == ("192.0.2.53" in dns)
                assert any(row["provider"] == "systemd-resolved" for row in snapshot)
                print("Verified resolver and system bus restart, gap generations, exact consumer replay and independent resolver state")
                monitor.send_signal(signal.SIGINT)
                assert monitor.wait(timeout=5) == 130
            except BaseException:
                log.seek(0)
                sys.stderr.write(log.read()[-3000:])
                raise
finally:
    for proc in [monitor, resolver, bus]:
        stop(proc)
