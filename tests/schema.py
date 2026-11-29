"""Validate real CLI output with JSON Schema Draft 2020-12."""
from pathlib import Path
from datetime import date
import json
import re
import subprocess
import sys

from jsonschema import Draft202012Validator, FormatChecker

if not __debug__:
    raise SystemExit("Verification requires Python assertions")

root = Path(__file__).resolve().parents[1]
schema = json.loads((root / "schema/v1/contract.json").read_text())
Draft202012Validator.check_schema(schema)
formats = FormatChecker()


@formats.checks("date-time", raises=ValueError)
def utc_timestamp(value):
    if not isinstance(value, str):
        return True
    # The v1 contract restricts RFC 3339 to UTC. Validate calendar dates
    # even on systems that omit jsonschema's optional format dependencies.
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z", value, re.ASCII)
    if not match:
        return False
    date.fromisoformat(match[1])
    hour, minute, second = map(int, match.groups()[1:])
    return hour <= 23 and minute <= 59 and (second <= 59 or (hour, minute, second) == (23, 59, 60))


validator = Draft202012Validator(schema, format_checker=formats)
binary = sys.argv[1]


def check(args, expected=0):
    result = subprocess.run([binary, "--json", *args], capture_output=True, timeout=15)
    accepted = (expected,) if isinstance(expected, int) else expected
    assert result.returncode in accepted, (args, result.returncode, result.stderr)
    stream = result.stderr if result.returncode else result.stdout
    assert stream.endswith(b"\n") and not (result.stdout if result.returncode else result.stderr)
    rows = [json.loads(line) for line in stream.splitlines()]
    for row in rows:
        validator.validate(row)
        if result.returncode:
            assert row["error"]["exit"] == result.returncode
    return rows


for command in ["if", "addr", "rt", "neigh", "socket", "dns", "stats", "capabilities"]:
    check([command])
links = check(["interface", "list"])[0]["data"]["items"]
loopback = next(r for r in links if r["kind"] == "loopback")
check(["interface", "show", loopback["dev"]])
check(["interface", "default"], expected=(0, 3))
check(["interface", "set", loopback["dev"], "--state", loopback["admin"], "--dry-run"])
check(["stats", "watch", "--interval", "100", "--count", "2"])
check(["mon", "--topic", "stats", "--initial", "--count", "1"])
check(["rt", "get", "127.0.0.1"])
check(["rt", "get", "invalid"], expected=2)
check(["if", "show", "name:absent-nesh-interface"], expected=3)
check(["if", "show", "index:+1"], expected=2)
device = loopback["dev"]
check(["addr", "add", "198.51.100.211/+32", "--dev", device, "--dry-run"], expected=2)
check(["addr", "add", "198.51.100.211/32", "--dev", device, "--dry-run"])
check(["addr", "delete", "198.51.100.211/32", "--dev", device, "--dry-run"], expected=(0, 3))
for verb in ("add", "replace", "delete"):
    result = check(["rt", verb, "203.0.113.209/32", "--dev", device, "--dry-run"], expected=(0, 3, 6))[0]
    if result["kind"] == "mutation" and result["data"]["intended"]:
        row = result["data"]["intended"][0]
        platform = result["platform"]
        if platform == "windows":
            assert row["context"].startswith("compartment:") and row["metric_kind"] == "route_offset"
        elif platform in ("freebsd", "openbsd"):
            prefix = "fib" if platform == "freebsd" else "rtable"
            assert row["context"] == f"{prefix}:{row['table']}"
        else:
            assert row["context"] == "current"
        if platform in ("freebsd", "netbsd", "macos"):
            assert row["metric_kind"] is None
ethernet = next((r for r in links if r["kind"] not in ("loopback", "point_to_point") and r["link_address"]), None)
if ethernet:
    for verb in ("add", "replace", "delete"):
        lladdr = [] if verb == "delete" else ["--lladdr", "02:00:00:00:00:21"]
        check(["neigh", verb, "192.0.2.219", "--dev", ethernet["dev"], *lladdr, "--dry-run"], expected=(0, 3, 5, 6))
    check(["dns", "propose", "-4", "--dev", ethernet["dev"], "--server", "192.0.2.53", "--dry-run"], expected=(0, 5))
for verb, fields in (("set", ["--search", "schema.test"]), ("clear", ["--field", "search"])):
    check(["dns", verb, "--dev", device, *fields, "--dry-run"], expected=(0, 3, 4, 5, 6))
for sample in (root / "schema/v1/examples").glob("*.json"):
    validator.validate(json.loads(sample.read_text()))

example = json.loads((root / "schema/v1/examples/address-list.json").read_text())
row = example["data"]["items"][0]
row["origin"] = "future_provider"
validator.validate(example)
assert not validator.is_valid(dict(example, new_metadata=True))
for invalid_time in ("2026-02-30T12:00:00Z", "yesterday", "2026-11-22"):
    assert not validator.is_valid(dict(example, time=invalid_time))
row["extra_fact"] = True
assert not validator.is_valid(example)
# An absent counter, a measured zero and an exact integer above the
# JavaScript safe range remain distinct at the public JSON boundary.
stats = check(["stats", "show", "--dev", loopback["dev"]])[0]
for value in (None, "0", "9007199254740993"):
    stats["data"]["items"][0]["counters"]["rx_bytes"] = value
    validator.validate(stats)
for value in (0, "01", "-1", "1e9"):
    stats["data"]["items"][0]["counters"]["rx_bytes"] = value
    assert not validator.is_valid(stats)
print("Validated native envelopes, NDJSON, diagnostics and v1 schema constraints.")
