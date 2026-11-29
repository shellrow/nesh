use crate::error::{Error, Result};
use clap::{Arg, ArgAction, ArgMatches, Command as CliCommand, builder::OsStringValueParser};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    net::IpAddr,
};

pub const GROUPS: &[(&str, &str, &[&str])] = &[
    ("interface", "if", &["list", "show", "default", "set"]),
    ("address", "addr", &["list", "add", "delete"]),
    ("route", "rt", &["list", "get", "add", "replace", "delete"]),
    ("neighbor", "neigh", &["list", "add", "replace", "delete"]),
    ("socket", "sock", &["list"]),
    ("dns", "", &["show", "set", "clear", "propose"]),
    ("stats", "", &["show", "watch"]),
];
pub const TOPICS: [&str; 7] = [
    "interface",
    "address",
    "route",
    "neighbor",
    "dns",
    "socket",
    "stats",
];
const STATES: [&str; 13] = [
    "listen",
    "syn_sent",
    "syn_received",
    "established",
    "fin_wait_1",
    "fin_wait_2",
    "close_wait",
    "closing",
    "last_ack",
    "time_wait",
    "closed",
    "bound",
    "unknown",
];

fn opt(id: &'static str, label: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(id).value_name(label).help(help)
}
fn flag(id: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
}
fn dev() -> Arg {
    opt(
        "dev",
        "IF",
        "Interface name, name:TEXT, index:N or Windows guid:GUID",
    )
    .value_parser(OsStringValueParser::new())
}
fn family(c: CliCommand) -> CliCommand {
    c.arg(
        Arg::new("v4")
            .short('4')
            .action(ArgAction::SetTrue)
            .conflicts_with("v6")
            .help("Select IPv4"),
    )
    .arg(
        Arg::new("v6")
            .short('6')
            .action(ArgAction::SetTrue)
            .help("Select IPv6"),
    )
}
fn timing(c: CliCommand) -> CliCommand {
    c.arg(
        opt(
            "interval",
            "MS",
            "Sampling interval in milliseconds (100..60000, default 1000)",
        )
        .value_parser(clap::value_parser!(u32).range(100..=60000)),
    )
    .arg(
        opt("count", "N", "Stop after N samples or matching data events")
            .value_parser(clap::value_parser!(u32).range(1..)),
    )
}
fn target(c: CliCommand) -> CliCommand {
    c.arg(dev())
        .arg(opt("service", "ID", "macOS network service ID").conflicts_with("dev"))
        .arg(flag("global", "Select global DNS").conflicts_with_all(["service", "dev"]))
}
fn servers() -> Arg {
    opt(
        "server",
        "IP",
        "Ordered numeric DNS server (repeat the flag for each server)",
    )
    .action(ArgAction::Append)
}
fn usage_note(group: &str, verb: &str) -> &'static str {
    match (group, verb) {
        ("interface", "list") => "Example: nesh if ls",
        ("interface", "default") => "Example: nesh if default",
        ("interface", "show") => "Example: nesh interface show index:3",
        ("interface", "set") => {
            "Set one or both properties. Setting admin down can disconnect active sessions. Windows sets the MTU of each enabled family.\nExample: nesh if set lab0 --mtu 1400 --state up --dry-run"
        }
        ("address", "list") => "Example: nesh addr ls -6 --dev lab0",
        ("address", "add") => {
            "Use a numeric host and prefix length. A peer requires a supported point-to-point interface.\nExample: nesh addr add 2001:db8:1::20/64 --dev lab0"
        }
        ("address", "delete") => {
            "Match the assigned host, prefix and device.\nExample: nesh addr del 192.0.2.20/24 --dev lab0"
        }
        ("route", "list") => {
            "Table selection is available on Linux, FreeBSD and OpenBSD.\nExample: nesh rt ls -4 --dev lab0"
        }
        ("route", "get") => {
            "Ask the kernel for a route to a numeric destination. Link-local IPv6 requires a zone or a device.\nExample: nesh rt get fe80::1%lab0"
        }
        ("route", "add") => {
            "Supply a network with clear host bits. Omit the gateway for an on-link route.\nExample: nesh rt add 198.51.100.0/24 --via 192.0.2.1 --dev lab0"
        }
        ("route", "replace") => {
            "Upsert one static route. Omitting the gateway selects an on-link route. Omitting the metric preserves an existing metric.\nExample: nesh rt replace 198.51.100.0/24 --via 192.0.2.2 --dev lab0"
        }
        ("route", "delete") => {
            "Specify a gateway or metric to narrow a match.\nExample: nesh rt del 198.51.100.0/24 --dev lab0 --via 192.0.2.2"
        }
        ("neighbor", "list") => "Example: nesh neigh ls -6 --dev lab0",
        ("neighbor", "add") => {
            "Create a permanent unicast mapping.\nExample: nesh neigh add 192.0.2.22 --dev lab0 --lladdr 02:00:00:00:00:22"
        }
        ("neighbor", "replace") => {
            "Replace or create a permanent mapping. Learned state may be lost.\nExample: nesh neigh replace fe80::22 --dev lab0 --lladdr 02:00:00:00:00:23"
        }
        ("neighbor", "delete") => {
            "Traffic can recreate a learned mapping.\nExample: nesh neigh del fe80::22 --dev lab0"
        }
        ("socket", "list") => {
            "Ports are decimal in 0..65535. A state implies TCP. Owner visibility depends on the invoking identity.\nExample: nesh sock ls -6 --state listen --local-port 8443 --owners"
        }
        ("dns", "show") => {
            "Inspect configured and active resolver inputs, scoped to an interface, macOS service or global configuration.\nExample: nesh dns show --dev lab0"
        }
        ("dns", "set") => {
            "Replace supplied lists; preserve omitted fields. Select --dev IF, --service ID (macOS), or --global --provider file (unmanaged Linux/BSD file).\nExample: nesh dns set --dev lab0 --server 192.0.2.53 --search lab.example --dry-run"
        }
        ("dns", "clear") => {
            "Remove the specified manual fields. Automatic input may become visible again.\nExample: nesh dns clear --dev lab0 --field servers --dry-run"
        }
        ("dns", "propose") => {
            "OpenBSD only. Submit up to five same-family servers, or withdraw that family's proposal.\nExample: nesh dns propose -6 --dev lab0 --server 2001:db8::53"
        }
        ("stats", "show") => "Example: nesh stats show --dev lab0",
        ("stats", "watch") => {
            "The first sample establishes a baseline. Rates use measured monotonic time.\nExample: nesh --json stats watch --dev lab0 --interval 500 --count 3"
        }
        _ => unreachable!(),
    }
}
fn leaf(group: &str, verb: &'static str, mut c: CliCommand) -> CliCommand {
    if group == "interface" && matches!(verb, "list" | "show" | "default") {
        c = c.arg(flag("table", "Display interface information in tables"));
    }
    if verb == "list" {
        c = c.visible_alias("ls");
    } else if verb == "delete" {
        c = c.visible_alias("del");
    }
    if ["add", "replace", "delete", "set", "clear", "propose"].contains(&verb) {
        c = c.arg(flag("dry-run", "Validate and print the planned change"));
    }
    match (group, verb) {
        ("interface", "default") => c.about("Inspect the default network interface"),
        ("interface", "list") => c.about("List visible network interfaces"),
        ("interface", "show" | "set") => {
            c = c.arg(
                Arg::new("if")
                    .value_name("IF")
                    .required(true)
                    .value_parser(OsStringValueParser::new()),
            );
            if verb == "set" {
                c.arg(
                    opt("mtu", "BYTES", "Positive link MTU")
                        .value_parser(clap::value_parser!(u32).range(1..)),
                )
                .arg(opt("state", "STATE", "Administrative state").value_parser(["up", "down"]))
            } else {
                c.about("Inspect one interface, its addresses and its counters")
            }
        }
        ("address" | "neighbor" | "route", "list") => {
            c = family(c.arg(dev()));
            if group == "route" {
                c = c.arg(
                    opt("table", "TABLE", "Native table, FIB or rtable")
                        .value_parser(clap::value_parser!(u32)),
                );
            }
            c
        }
        ("route", "get") => c
            .arg(Arg::new("value").value_name("IP").required(true))
            .arg(dev()),
        ("address" | "neighbor" | "route", _) => {
            c = c.arg(dev().required(true)).arg(
                Arg::new("value")
                    .value_name(match group {
                        "address" => "CIDR",
                        "route" => "PREFIX",
                        _ => "IP",
                    })
                    .required(true),
            );
            match group {
                "address" => c.arg(opt("peer", "IP", "Opposite point-to-point endpoint")),
                "route" => c
                    .arg(opt("via", "IP", "Gateway on the target link"))
                    .arg(
                        opt("metric", "N", "Native route metric")
                            .value_parser(clap::value_parser!(u32)),
                    )
                    .arg(
                        opt("table", "TABLE", "Native table, FIB or rtable")
                            .value_parser(clap::value_parser!(u32)),
                    ),
                _ if verb != "delete" => c.arg(
                    opt("lladdr", "LINKADDR", "Colon-separated unicast link address")
                        .required(true),
                ),
                _ => c,
            }
        }
        ("socket", _) => family(c)
            .arg(opt("protocol", "PROTO", "Transport protocol").value_parser(["tcp", "udp"]))
            .arg(opt("state", "TCPSTATE", "TCP state (implies TCP)").value_parser(STATES))
            .arg(
                opt("local-port", "PORT", "Local port (0..65535)")
                    .value_parser(clap::value_parser!(u16)),
            )
            .arg(
                opt("remote-port", "PORT", "Known remote port (0..65535)")
                    .value_parser(clap::value_parser!(u16)),
            )
            .arg(flag("owners", "Include visible socket owners")),
        ("dns", "propose") => family(c.arg(dev().required(true)))
            .arg(servers().required_unless_present("withdraw"))
            .arg(flag("withdraw", "Withdraw this family's proposal").conflicts_with("server")),
        ("dns", "show") => target(c),
        ("dns", _) => {
            c = target(c).arg(
                opt("provider", "PROVIDER", "Global resolver-file provider")
                    .value_parser(["file"])
                    .requires("global"),
            );
            if verb == "clear" {
                c.arg(
                    opt("field", "FIELD", "Manual override fields to clear")
                        .value_parser(["servers", "search", "both"])
                        .required(true),
                )
            } else {
                c.arg(servers()).arg(
                    opt(
                        "search",
                        "DOMAIN",
                        "Ordered ASCII search domain (repeat for each domain)",
                    )
                    .action(ArgAction::Append),
                )
            }
        }
        ("stats", "watch") => timing(c.arg(dev())),
        ("stats", _) => c.arg(dev()),
        _ => unreachable!(),
    }
}

pub fn grammar() -> CliCommand {
    let mut root = CliCommand::new("nesh")
        .about("Inspect and configure the local network")
        .version(env!("CARGO_PKG_VERSION"))
        .color(clap::ColorChoice::Never)
        .disable_help_subcommand(true)
        .arg(flag("json", "Write JSON v1 (NDJSON for streams)").global(true));
    for &(g, a, verbs) in GROUPS {
        let mut group = CliCommand::new(g);
        if !a.is_empty() {
            group = group.visible_alias(a);
        }
        // Default leaves accept exactly the same options as the explicit verb.
        group = group.about(format!("Manage {g} information (default: {})", verbs[0]));
        for &v in verbs {
            group = group.subcommand(leaf(g, v, CliCommand::new(v).after_help(usage_note(g, v))));
        }
        root = root.subcommand(group);
    }
    root.subcommand(
        CliCommand::new("capabilities")
            .about("Show available operations and provider limits")
            .arg(dev()),
    )
    .subcommand(timing(
        CliCommand::new("monitor")
            .visible_alias("mon")
            .about("Stream observed network changes")
            .after_help("The default topics are interface, address, route, neighbor and dns. Explicit topics replace the default set. Count includes initial rows and excludes control records.\nExample: nesh --json mon --topic address --topic route --initial")
            .arg(
                opt("topic", "TOPIC", "Topics to monitor (repeatable)")
                    .value_parser(TOPICS)
                    .action(ArgAction::Append),
            )
            .arg(flag("initial", "Emit baseline rows after ready")),
    ))
    .subcommand(CliCommand::new("help").arg(Arg::new("path").num_args(0..=2)))
}

pub struct Query {
    pub group: String,
    pub verb: String,
    pub args: ArgMatches,
}
impl Query {
    pub(crate) fn unfiltered(group: &str) -> Self {
        Self {
            group: group.into(),
            verb: if matches!(group, "stats" | "dns") {
                "show"
            } else {
                "list"
            }
            .into(),
            args: ArgMatches::default(),
        }
    }
    pub fn path(&self) -> String {
        format!("{} {}", self.group, self.verb).trim_end().into()
    }
    pub fn string(&self, id: &str) -> Option<&str> {
        self.args
            .try_get_one::<String>(id)
            .ok()
            .flatten()
            .map(String::as_str)
    }
    pub fn num(&self, id: &str) -> Option<u32> {
        self.args.try_get_one::<u32>(id).ok().flatten().copied()
    }
    pub fn flag(&self, id: &str) -> bool {
        self.args
            .try_get_one::<bool>(id)
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false)
    }
    pub fn values(&self, id: &str) -> Vec<&str> {
        self.args
            .try_get_many::<String>(id)
            .ok()
            .flatten()
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect()
    }
    pub fn selector(&self) -> Option<&OsStr> {
        ["if", "dev"]
            .into_iter()
            .find_map(|id| self.args.try_get_one::<OsString>(id).ok().flatten())
            .map(OsString::as_os_str)
    }
    pub fn allows(&self, ip: IpAddr) -> bool {
        !(self.flag("v4") && ip.is_ipv6() || self.flag("v6") && ip.is_ipv4())
    }
}

pub fn scoped_ip(v: &str) -> Result<(IpAddr, Option<&str>)> {
    let (addr, zone) = v.split_once('%').map_or((v, None), |(a, z)| (a, Some(z)));
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| Error::usage(format!("Expected a numeric IP address, got {v:?}")))?;
    if zone.is_some_and(|z| {
        z.is_empty() || z.contains('%') || !matches!(ip,IpAddr::V6(a) if a.is_unicast_link_local())
    }) {
        return Err(Error::usage("Invalid IPv6 zone"));
    }
    Ok((ip, zone))
}
pub fn prefix(v: &str, network: bool) -> Result<(ipnet::IpNet, Option<&str>)> {
    let (host, len) = v
        .split_once('/')
        .ok_or_else(|| Error::usage("A prefix length is required"))?;
    let (ip, zone) = scoped_ip(host)?;
    if !len.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::usage("Invalid prefix length"));
    }
    let len = len
        .parse()
        .map_err(|_| Error::usage("Invalid prefix length"))?;
    let net = ipnet::IpNet::new(ip, len)
        .map_err(|_| Error::usage("Prefix length exceeds address width"))?;
    if network && net.addr() != net.network() {
        return Err(Error::usage(format!(
            "Route destination has host bits set. Use {}.",
            net.trunc()
        )));
    }
    Ok((net, zone))
}
pub fn domain(value: &str) -> Result<String> {
    let domain = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if domain.len() > 253
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::usage(format!("Invalid search domain {value:?}")));
    }
    Ok(domain)
}

fn is_unicast_host(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v) if v.is_broadcast())
}

pub fn validate(q: &Query) -> Result<()> {
    let g = q.group.as_str();
    let v = q.verb.as_str();
    if g == "interface" && q.flag("table") && q.flag("json") {
        return Err(Error::usage("--table and --json cannot be used together"));
    }
    let mut family = None;
    if let Some(value) = q.string("value") {
        let ip = if g == "address" || (g == "route" && v != "get") {
            prefix(value, g == "route")?.0.addr()
        } else {
            scoped_ip(value)?.0
        };
        if matches!(g, "address" | "neighbor") && !is_unicast_host(ip) {
            return Err(Error::usage("A unicast host address is required"));
        }
        family = Some(ip.is_ipv4());
    }
    if cfg!(target_os = "linux") && g == "route" {
        if q.num("table") == Some(0) {
            return Err(Error::usage(
                "Linux table 0 is reserved for an unspecified table",
            ));
        }
        if matches!(v, "add" | "replace") && family == Some(false) && q.num("metric") == Some(0) {
            return Err(Error::usage(
                "Linux cannot install an IPv6 route with metric zero",
            ));
        }
    }
    for id in ["via", "peer"] {
        if let Some(value) = q.string(id) {
            let (ip, _) = scoped_ip(value)?;
            if Some(ip.is_ipv4()) != family || !is_unicast_host(ip) {
                return Err(Error::usage(
                    "Gateway or peer must be a same-family unicast address",
                ));
            }
        }
    }
    if let Some(mac) = q.string("lladdr") {
        let bytes = mac
            .split(':')
            .map(|s| {
                if s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    u8::from_str_radix(s, 16).ok()
                } else {
                    None
                }
            })
            .collect::<Option<Vec<_>>>()
            .filter(|a| {
                !a.is_empty() && a.len() <= 32 && a[0] & 1 == 0 && a.iter().any(|b| *b != 0)
            });
        if bytes.is_none() {
            return Err(Error::usage(
                "Expected a unicast link address in colon-separated hexadecimal",
            ));
        }
    }
    if g == "interface" && v == "set" && q.num("mtu").is_none() && q.string("state").is_none() {
        return Err(Error::usage("Specify --mtu or --state"));
    }
    if q.string("protocol") == Some("udp") && q.string("state").is_some() {
        return Err(Error::new(
            2,
            "conflicting_options",
            "TCP state cannot filter UDP sockets",
        ));
    }
    if g == "dns"
        && matches!(v, "set" | "clear")
        && q.selector().is_none()
        && q.string("service").is_none()
        && !(q.flag("global") && q.string("provider") == Some("file"))
    {
        return Err(Error::usage(
            "Select --dev, --service or --global --provider file",
        ));
    }
    let servers = q.values("server");
    let searches = q.values("search");
    if g == "dns" && v == "set" && servers.is_empty() && searches.is_empty() {
        return Err(Error::usage("Specify at least one server or search domain"));
    }
    if v == "propose" && (!q.flag("v4") && !q.flag("v6") || servers.len() > 5) {
        return Err(Error::usage("Select a family and at most five servers"));
    }
    let mut seen = HashSet::new();
    // A DNS change has one target, so equivalent spellings of its zone
    // cannot distinguish two servers with the same address.
    for s in servers {
        let (ip, _) = scoped_ip(s)?;
        if !is_unicast_host(ip) || !q.allows(ip) || !seen.insert(ip) {
            return Err(Error::usage("Invalid or duplicate DNS server"));
        }
    }
    let mut seen = HashSet::new();
    for s in searches {
        if !seen.insert(domain(s)?) {
            return Err(Error::usage("Duplicate search domain"));
        }
    }
    let topics = q.values("topic");
    if topics.iter().collect::<HashSet<_>>().len() != topics.len() {
        return Err(Error::usage("Duplicate monitor topic"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_prefix_boundaries_and_zones() {
        for value in [
            "0.0.0.0/0",
            "192.0.2.0/31",
            "192.0.2.3/32",
            "::/0",
            "2001:db8::2/127",
            "2001:db8::3/128",
            "fe80::1%eth0/128",
        ] {
            assert!(prefix(value, true).is_ok(), "{value}");
        }
        for value in ["192.0.2.1/0", "192.0.2.1/31", "2001:db8::3/127"] {
            assert!(prefix(value, true).is_err());
            assert!(prefix(value, false).is_ok());
        }
        for value in ["::/129", "::/-1", "1.2.3.4/33", "localhost/32", "::"] {
            assert!(prefix(value, false).is_err(), "{value}");
        }
        assert_eq!(scoped_ip("fe80::1%3").unwrap().1, Some("3"));
        for value in ["fe80::1%", "fe80::1%3%4", "1.2.3.4%1", "2001:db8::1%2"] {
            assert!(scoped_ip(value).is_err(), "{value}");
        }
    }

    #[test]
    fn search_domain_normalization_and_limits() {
        assert_eq!(domain("EXAmple.TEST.").unwrap(), "example.test");
        assert!(domain(&"a".repeat(63)).is_ok());
        assert!(domain(&"a".repeat(64)).is_err());
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert!(domain(&longest).is_ok());
        assert!(domain(&(longest + "x")).is_err());
        for value in [
            "",
            ".",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "x\ny",
            "r\u{e9}sum\u{e9}.test",
        ] {
            assert!(domain(value).is_err(), "{value:?}");
        }
    }
}
