# nesh CLI reference

nesh operates on the local machine in the caller's network namespace, routing context or compartment. Read commands use the current account's visibility. A mutation runs with the same credentials as the calling process.

## Commands

```text
nesh [--json] COMMAND
nesh -h | --help | -V | --version
nesh help [COMMAND [VERB]]
nesh capabilities [--dev IF]

nesh interface list [--table]
nesh interface show IF [--table]
nesh interface default [--table]
nesh interface set IF [--state up|down] [--mtu BYTES] [--dry-run]

nesh address list [--dev IF] [-4|-6]
nesh address add CIDR --dev IF [--peer IP] [--dry-run]
nesh address delete CIDR --dev IF [--peer IP] [--dry-run]

nesh route list [-4|-6] [--dev IF] [--table TABLE]
nesh route get IP [--dev IF]
nesh route add PREFIX --dev IF [--via IP] [--metric N] [--table TABLE] [--dry-run]
nesh route replace PREFIX --dev IF [--via IP] [--metric N] [--table TABLE] [--dry-run]
nesh route delete PREFIX --dev IF [--via IP] [--metric N] [--table TABLE] [--dry-run]

nesh neighbor list [-4|-6] [--dev IF]
nesh neighbor add IP --dev IF --lladdr LINKADDR [--dry-run]
nesh neighbor replace IP --dev IF --lladdr LINKADDR [--dry-run]
nesh neighbor delete IP --dev IF [--dry-run]

nesh socket list [-4|-6] [--protocol tcp|udp] [--state TCPSTATE]
                 [--local-port PORT] [--remote-port PORT] [--owners]
nesh dns show [--dev IF | --service ID | --global]
nesh dns set TARGET [--server IP ...] [--search DOMAIN ...] [--dry-run]
nesh dns clear TARGET --field servers|search|both [--dry-run]
nesh dns propose --dev IF (-4|-6) (--server IP ... | --withdraw) [--dry-run]

nesh stats show [--dev IF]
nesh stats watch [--dev IF] [--interval MS] [--count N]
nesh monitor [--topic TOPIC ...] [--initial] [--interval MS] [--count N]
```

The short forms are `if`, `addr`, `rt`, `neigh`, `sock` and `mon`. Use `ls` for `list` and `del` for `delete`. A resource without a verb uses its list or show operation. Help and version always produce plain text.

### Interface views

`nesh if` displays a tree of interfaces with link state and all assigned IPv4 and IPv6 addresses. A `[default]` marker identifies the interface selected by netdev. Use `nesh if --table` for a side-by-side comparison.

`nesh if default` opens the same detail view as `nesh if show IF`. It includes address prefixes, traffic counters, and available link speed, gateway and DNS information. If netdev cannot identify a default interface, the command exits with status 3. Both commands also accept `--table`.

Human-readable device columns show the interface name followed by its index, for example `en0 (4)`. An unresolved device retains its native identifier. JSON uses canonical device identifiers such as `index:4` or a Windows adapter GUID.

### Selectors and values

- An interface selector accepts the OS name, `name:TEXT` for a literal name or `index:DECIMAL` for the current index. Windows also accepts `guid:GUID` and unique adapter aliases. When a selector is ambiguous, choose one of the canonical devices in the diagnostic.
- IP addresses are numeric. A link-local IPv6 address needs a zone such as `%en0` or an unambiguous device. Address assignments retain host bits. Route prefixes require a network address. Use `0.0.0.0/0` or `::/0` for a default.
- A DNS target is `--dev IF`, `--service ID` on macOS, or `--global --provider file`. Repeat the option for each server or search domain. List order is significant.
- Ports range from 0 to 65535. Intervals range from 100 to 60000 milliseconds and default to 1000. Counts are positive. Use `-4` or `-6` where a command accepts an address family.
- Route tables are numeric. By default Linux lists accessible tables and writes to the main table. Linux reserves table 0. On Linux, a new IPv6 route defaults to metric 1024 and requires a positive metric when one is specified. Other systems use the current routing context. FreeBSD and OpenBSD support explicit table selection.

### Changes

`--dry-run` returns the target, provider, before-image, intended fields, steps and side effects. An identical manual setting can return `unchanged`. Deleting a missing assignment, route or mapping returns `not_found`. Changes can affect the connection used to invoke nesh.

Address deletion matches the prefix as well as the local address. Route replacement accepts a single static unicast route. Omitting the gateway requests an on-link route. Omitting the metric retains an existing metric. A device restriction on a route lookup goes to the native lookup API. On Windows, changes to a route with finite lifetimes are refused when setting its fields could reset the expiry.

Neighbor additions install permanent mappings. Deleting a learned mapping permits the OS to relearn it on subsequent traffic. DNS changes replace only the requested fields. OpenBSD DNS proposals return `submitted` once the native send succeeds. See the [platform notes](providers.md) for provider selection and persistence.

## Machine output

With `--json`, a successful one-shot command writes one UTF-8 JSON object and a newline to standard output. Streams write one complete object per line. A fatal diagnostic goes to standard error and includes the stable error code and exit status. Earlier stream records remain valid.

The envelope carries `schema_version`, the canonical command, platform, timestamp, result kind, data and issues. An empty list represents a known empty collection. A nullable field can represent unavailable information. Counters and sequence numbers use unsigned decimal strings. Timestamps use RFC 3339 UTC. Human table formatting can change. See the [v1 schema](../schema/v1/contract.json) and [example envelopes](../schema/v1/examples).

### Streams

`stats watch` counts samples. The first sample has no elapsed interval or rate. A selected interface disappearing ends the watch with a stale-target error. Counter deltas use actual elapsed time and account for resets and native widths.

`monitor` defaults to interface, address, route, neighbor and DNS events. Repeated `--topic` options select the desired set, including socket or stats. Native notifications can coalesce changes. A sampled topic can miss states shorter than its interval. Use `--initial` to build a materialized view. `--count` counts data records, including initial and recovery records, and excludes control records.

A `gap` signals loss of continuity. Apply recovery records between `resync_begin` and `resync_end` to the previous view. A stream ending during recovery leaves an incomplete generation. Start a new initial snapshot before treating the view as complete.

## Exit status

| Status | Meaning |
| ---: | --- |
| 0 | Successful read, verified change, unchanged state, plan or submitted proposal |
| 2 | Invalid or conflicting arguments |
| 3 | Target not found |
| 4 | Permission denied |
| 5 | Unsupported operation or field, or externally managed configuration |
| 6 | Ambiguous or stale target, conflicting state, unsafe side effect or duplicate address |
| 7 | Native, provider, transport or data failure, resource limit or timeout |
| 8 | Partial change or unknown outcome |
| 9 | Internal error |
| 130 | Interrupted |

For exit 8, inspect the target and the diagnostic's recovery information before retrying. A rollback can restore the original fields and still return the original operation's error.
