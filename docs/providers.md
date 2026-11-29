# Platform support

`nesh capabilities` reports the providers, delivery mode, persistence and limits available to the caller. A restricted account can see fewer interfaces or socket owners than an administrator.

| Platform | Routing and interfaces | DNS |
| --- | --- | --- |
| Linux | rtnetlink in the caller's network namespace. Route dumps retain multipath hops and referenced nexthop groups. | NetworkManager active connection, systemd-resolved link, or a global resolver file. Service changes require a provider in the same network namespace. |
| Windows | IP Helper in the current routing compartment. Adapter GUIDs identify interfaces across separate IPv4 and IPv6 indexes. Route metrics are offsets from the interface metric. | DNS Client exposes configured adapter settings by family. IP Helper also exposes active servers. |
| macOS | Routing sockets, routing sysctl and interface ioctls. Route identity includes interface scope. | SystemConfiguration exposes configured services and active resolver data. Service writes use locked preferences, commit and apply. |
| FreeBSD | Routing sockets and sysctl. Route lists and changes support explicit FIBs. | Global resolver file. |
| NetBSD | Routing sockets and sysctl. MTU-only changes can require sampled reconciliation. | Global resolver file. |
| OpenBSD | Routing sockets and sysctl. Route lists and changes support explicit routing tables. | Global resolver file or a per-interface nameserver proposal submitted to the routing socket. |

## DNS configuration

Select an interface with `--dev`, a macOS network service with `--service`, or an administrator-managed resolver file with `--global --provider file`. A DNS set replaces the supplied lists and preserves omitted fields. Clear removes the specified manual fields. The active result can still include automatic configuration, split DNS or a local stub.

File writes require a regular, unmanaged file and preserve unrelated directives. A symlink or evidence of a resolver manager prevents direct replacement. OpenBSD proposals report submission. Resolver adoption is asynchronous.

On macOS, concurrent privileged address writes on the same interface use an advisory record lock in `/var/run/nesh-address.lock`. The kernel releases the lock when the process exits. External configuration tools can still change the interface.

## Sockets and counters

Use `socket list --owners` to request process information. An owner or process name can be unavailable when a process exits during enumeration or the caller lacks access. Windows' UDP endpoint table does not expose remote peers. The Unix providers can report connected UDP peers when they can identify the socket. On a busy macOS host, a snapshot can include a `snapshot_changed` issue when UDP endpoints change throughout collection.

`stats show` includes native counter widths. Rate calculations use elapsed monotonic time. Discontinuities, ambiguous wraps and unsupported counters produce null values. On Darwin, the interface MIB provides 64-bit byte and packet counters and a 32-bit send queue drop counter.

The crate versions, features and archive checksums used by the native adapters are recorded in [Cargo.toml](../Cargo.toml) and [Cargo.lock](../Cargo.lock). The BSD UDP peer reader uses the native socket record ABI built by netsock. Changes to that dependency require a native ABI check.

On macOS and the BSDs, the build reads structure sizes, field offsets and ioctl numbers from the target SDK. The resulting object contains only layout constants and is never linked or executed. Rust reads and writes the kernel records using those constants.
