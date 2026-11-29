mod owner;
use crate::{
    cli::{self, Query},
    error::{Error, Result},
    model::*,
    platform,
};
use serde_json::{Value, json};
use std::{ffi::OsStr, net::IpAddr};
pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
pub fn select<'a>(q: &Query, inv: &'a Inventory) -> Result<Option<&'a Link>> {
    let v4 = q
        .flag("v4")
        .then_some(true)
        .or(q.flag("v6").then_some(false))
        .or_else(|| {
            q.string("value")
                .and_then(|s| cli::scoped_ip(s.split('/').next()?).ok())
                .map(|(ip, _)| ip.is_ipv4())
        });
    q.selector().map(|s| inv.resolve(s, v4)).transpose()
}
pub fn zone<'a>(
    ip: IpAddr,
    z: Option<&str>,
    l: Option<&'a Link>,
    inv: &'a Inventory,
) -> Result<Option<&'a Link>> {
    if let Some(z) = z {
        let selector = if z.bytes().all(|b| b.is_ascii_digit()) {
            format!("index:{z}")
        } else if z.starts_with("index:") || z.starts_with("guid:") || z.starts_with("name:") {
            z.to_owned()
        } else {
            format!("name:{z}")
        };
        let resolved = inv.resolve(OsStr::new(&selector), Some(false))?;
        if l.is_some_and(|l| l.dev != resolved.dev) {
            return Err(Error::usage(
                "IPv6 zone does not match the target interface",
            ));
        }
        Ok(Some(resolved))
    } else if matches!(ip,IpAddr::V6(a) if a.is_unicast_link_local()) && l.is_none() {
        Err(Error::usage("Link-local IPv6 requires a zone or --dev"))
    } else {
        Ok(l)
    }
}
fn sock_error(e: netsock::error::Error) -> Error {
    use netsock::error::Error::*;
    match e {
        OsError(e) | FailedToListProcesses(e) | FailedToQueryFileDescriptors(e) => {
            Error::io("netsock", e)
        }
        e => Error::new(7, "native_failure", e.to_string()),
    }
}
fn sockets(q: &Query) -> Result<Payload> {
    use netsock::{family::AddressFamilyFlags as F, protocol::ProtocolFlags as P, state::TcpState};
    let f = if q.flag("v4") {
        F::IPV4
    } else if q.flag("v6") {
        F::IPV6
    } else {
        F::all()
    };
    let p = match (q.string("protocol"), q.string("state")) {
        (Some("tcp"), _) | (_, Some(_)) => P::TCP,
        (Some("udp"), _) => P::UDP,
        _ => P::all(),
    };
    #[cfg(windows)]
    if p == P::UDP && q.args.get_one::<u16>("remote-port").is_some() {
        return Err(Error::unsupported(
            "The Windows UDP endpoint table does not export remote ports",
        ));
    }
    let owners = q.flag("owners");
    let mut identity = owners.then(owner::OwnerSnapshot::begin);
    let rows = if owners {
        netsock::get_sockets(f, p)
    } else {
        netsock::iter_sockets_without_processes(f, p).and_then(|it| it.collect())
    }
    .map_err(sock_error)?;
    let port = |id| q.args.try_get_one::<u16>(id).ok().flatten().copied();
    let mut out = vec![];
    let mut udp = false;
    #[cfg(target_os = "linux")]
    use platform::linux::udp_peers;
    #[cfg(all(unix, not(target_os = "linux")))]
    use platform::udp_peers;
    #[cfg(unix)]
    let (peers, peer_issue) = if p.contains(P::UDP) {
        match udp_peers(f.contains(F::IPV4), f.contains(F::IPV6)) {
            Ok(peers) => (Some(peers), None),
            Err(error) if port("remote-port").is_some() => return Err(error),
            Err(error) => (None, Some(error.message)),
        }
    } else {
        (None, None)
    };
    #[cfg(windows)]
    let peer_issue: Option<String> = None;
    for s in rows {
        if port("local-port").is_some_and(|v| v != s.local_port()) {
            continue;
        }
        let (_, state) = match s.tcp_info() {
            Some(t) => (
                true,
                Some(match t.state {
                    TcpState::SynReceived => "syn_received".into(),
                    TcpState::DeleteTcb => "closed".into(),
                    t => t.to_string().to_ascii_lowercase(),
                }),
            ),
            None => (false, None),
        };
        let remote = s
            .remote_addr()
            .zip(s.remote_port())
            .filter(|(ip, p)| !ip.is_unspecified() || *p != 0);
        #[cfg(target_os = "linux")]
        let observed = peers
            .as_ref()
            .and_then(|p| p.get(&(s.inode, s.local_addr(), s.local_port())));
        #[cfg(all(unix, not(target_os = "linux")))]
        let observed = peers
            .as_ref()
            .and_then(|p| p.get((s.local_addr(), s.local_port())));
        #[cfg(windows)]
        let observed: Option<&Option<(IpAddr, u16)>> = None;
        let observed = if s.is_udp() { observed } else { None };
        let remote = remote.or_else(|| observed.copied().flatten());
        let missing_peer = s.is_udp() && observed.is_none();
        udp |= missing_peer;
        if port("remote-port").is_some_and(|v| remote.is_none_or(|(_, p)| p != v))
            || q.string("state")
                .is_some_and(|v| state.as_deref() != Some(v))
        {
            continue;
        }
        let endpoint = |ip: IpAddr, p: u16| json!({"ip":ip_value(ip,None),"port":p});
        let owner = identity.as_mut().and_then(|ids| {
            let mut processes: Vec<_> = s.processes.iter().filter(|p| p.pid != 0).collect();
            processes.sort_by_key(|p| p.pid);
            processes.dedup_by_key(|p| p.pid);
            (!processes.is_empty()).then(|| {
                processes
                    .into_iter()
                    .map(|p| json!({"pid":p.pid,"name":ids.name(p.pid, &p.name)}))
                    .collect::<Vec<_>>()
            })
        });
        #[cfg(target_os = "linux")]
        let native_id = (s.inode != 0).then(|| s.inode.to_string());
        #[cfg(not(target_os = "linux"))]
        let native_id: Option<String> = None;
        out.push(json!({"row":"socket","protocol":if s.is_tcp(){"tcp"}else{"udp"},"family":family(s.local_addr()),"local":endpoint(s.local_addr(),s.local_port()),"remote":remote.map(|(ip,p)|endpoint(ip,p)),
            "state":state,"peer_status":if remote.is_some(){"known"}else if missing_peer{"unavailable"}else{"none"},"owners":owner,"native_id":native_id}));
    }
    let endpoint_key = |v: &Value| {
        Some((
            v["ip"]["address"].as_str()?.parse::<IpAddr>().ok()?,
            v["port"].as_u64()?,
        ))
    };
    out.sort_by_cached_key(|r| {
        (
            r["protocol"] != "tcp",
            endpoint_key(&r["local"]),
            endpoint_key(&r["remote"]),
            r["native_id"].as_str().and_then(|v| v.parse::<u64>().ok()),
            r["state"].as_str().unwrap_or("").to_owned(),
        )
    });
    let mut result = Payload::list(out);
    #[cfg(target_os = "macos")]
    if peers.as_ref().is_some_and(|p| p.changed) {
        result.issues.push(issue("snapshot_changed", "/items",
            "The UDP table changed during collection. Peer observations use the opening generation."));
    }
    if udp || peer_issue.is_some() {
        result.issues.push(issue(
            "peer_unavailable",
            "/items",
            peer_issue.as_deref().unwrap_or(if cfg!(windows) {
                "The socket provider does not export UDP peers"
            } else {
                "A UDP endpoint could not be matched to a unique peer observation"
            }),
        ))
    }
    if owners || cfg!(target_os = "macos") {
        result.issues.push(issue(
            "visibility_limited",
            "/items",
            "Process visibility is limited to the calling identity",
        ))
    }
    Ok(result)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn routes(_: &Inventory, table: Option<u32>) -> Result<Vec<Value>> {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    if let Some(id) = table {
        return platform::table_routes(id);
    }
    #[cfg(target_os = "freebsd")]
    if let Some(id) = platform::current_table(0)? {
        return platform::table_routes(id);
    }
    let _ = table;
    platform::native_routes()
}
#[cfg(windows)]
pub fn routes(inv: &Inventory, _: Option<u32>) -> Result<Vec<Value>> {
    use netroute::RouteFlag;
    let mut out = vec![];
    for r in netroute::list_routes().map_err(|e| Error::io("netroute", e))? {
        let dev = r
            .ifindex
            .and_then(|idx| inv.ip_link(idx, r.destination.addr))
            .map(|l| l.dev.as_str());
        let ip = r.destination.addr;
        let hops = if r.on_link || r.gateway.is_some() {
            vec![
                json!({"dev":dev,"via":r.gateway.map(|v|ip_value(v,dev)),"weight":r.next_hop_weight,"native":[]}),
            ]
        } else {
            vec![]
        };
        let context = platform::compartment();
        let table = r.table;
        let attrs = r
            .flags
            .iter()
            .map(|f| json!({"name":"flag","value":format!("{f:?}")}))
            .collect::<Vec<_>>();
        let attrs = attrs
            .into_iter()
            .chain(
                r.ifindex
                    .and_then(|i| platform::metric_attribute(inv, i, ip)),
            )
            .collect::<Vec<_>>();
        let protocol = r
            .protocol
            .map(|p| match p {
                netroute::RouteProtocol::Other(s) => s,
                p => format!("{p:?}").to_ascii_lowercase(),
            })
            .or_else(|| {
                r.flags
                    .contains(&RouteFlag::Static)
                    .then(|| "static".into())
            });
        out.push(json!({"row":"route","family":family(ip),"destination":ip_value(ip,dev),"prefix_len":r.destination.prefix_len,"table":table,"context":context,
            "type":if r.flags.contains(&RouteFlag::Reject){"unreachable"}else if ip.is_multicast(){"multicast"}else if r.flags.contains(&RouteFlag::Loopback){"local"}else{"unicast"},"source_prefix":r.source.map(|s|s.to_string()),
            "metric":r.metric,"metric_kind":r.metric.map(|_|"route_offset"),"protocol":protocol,"hops":hops,
            "native":attrs}));
    }
    Ok(out)
}
#[cfg(target_os = "linux")]
pub fn routes(_: &Inventory, _: Option<u32>) -> Result<Vec<Value>> {
    platform::linux::routes()
}
pub fn neighbors(inv: &Inventory) -> Result<Vec<Value>> {
    #[cfg(target_os = "linux")]
    {
        let _ = inv;
        platform::linux::neighbors()
    }
    #[cfg(not(target_os = "linux"))]
    {
        platform::neighbors(inv)
    }
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RouteOrder {
    table: Option<u64>,
    address: Option<IpAddr>,
    prefix: Option<u64>,
    kind: String,
    metric: Option<u64>,
    hops: String,
    source: Option<String>,
    native: String,
}
impl From<&Value> for RouteOrder {
    fn from(r: &Value) -> Self {
        Self {
            table: r["table"].as_u64(),
            address: r["destination"]["address"]
                .as_str()
                .and_then(|s| s.parse().ok()),
            prefix: r["prefix_len"].as_u64(),
            kind: r["type"].as_str().unwrap_or("").to_owned(),
            metric: r["metric"].as_u64(),
            hops: r["hops"].to_string(),
            source: r["source_prefix"].as_str().map(str::to_owned),
            native: r["native"].to_string(),
        }
    }
}
pub fn ordered_routes(items: &mut [Value]) {
    items.sort_by_cached_key(|row| RouteOrder::from(row));
}
pub fn snapshot(q: &Query) -> Result<Payload> {
    if q.group == "socket" {
        return sockets(q);
    }
    snapshot_with_inventory(q, false, &inventory_for(q, false)?)
}
pub fn snapshot_for_output(q: &Query, compact_json: bool) -> Result<(Payload, Option<Inventory>)> {
    if q.group == "socket" {
        return Ok((sockets(q)?, None));
    }
    let inv = inventory_for(q, !compact_json)?;
    let payload = snapshot_with_inventory(q, compact_json, &inv)?;
    Ok((payload, (!compact_json).then_some(inv)))
}
fn inventory_for(q: &Query, human: bool) -> Result<Inventory> {
    if q.group == "stats" {
        return platform::stats_inventory();
    }
    let with_stats = q.group == "interface" && matches!(q.verb.as_str(), "show" | "default");
    if q.group == "interface" && (human || q.verb == "default") {
        platform::interface_inventory(with_stats)
    } else {
        platform::inventory(with_stats)
    }
}
pub fn snapshot_with_inventory(q: &Query, compact_json: bool, inv: &Inventory) -> Result<Payload> {
    let g = q.group.as_str();
    let l = select(q, inv)?;
    if g == "capabilities" {
        return Ok(crate::capabilities::list(l));
    }
    if g == "dns" {
        return crate::dns::inspect(q, inv, l);
    }
    if g == "route" && q.verb == "get" {
        let (ip, z) = cli::scoped_ip(q.string("value").unwrap())?;
        let l = zone(ip, z, l, inv)?;
        #[cfg(target_os = "linux")]
        let data = platform::linux::lookup(ip, l)?;
        #[cfg(not(target_os = "linux"))]
        let data = platform::lookup(ip, l, inv)?;
        return Ok(Payload {
            kind: "lookup",
            data,
            issues: vec![],
        });
    }
    let time = now();
    let mut items = vec![];
    let mut issues = vec![];
    if g == "interface" && matches!(q.verb.as_str(), "show" | "default") {
        let l = if q.verb == "default" {
            inv.metadata
                .iter()
                .find(|(_, m)| m.default)
                .and_then(|(index, _)| inv.links.get(index))
                .ok_or_else(|| Error::missing("No default interface was found"))?
        } else {
            l.ok_or_else(|| Error::usage("Select an interface"))?
        };
        return Ok(Payload {
            kind: "interface",
            data: json!({"interface":l,"addresses":inv.addresses_for(l).map(|a|a.row(&l.dev)).collect::<Vec<_>>(),"stats":inv.stats.get(&l.index).map(|s|s.row(&l.dev,&time))}),
            issues,
        });
    }
    match g {
        "interface" => {
            for link in inv.links.values() {
                items.push(json!(link))
            }
        }
        "address" => {
            for a in &inv.addresses {
                if q.allows(a.ip) && l.is_none_or(|v| v.index == a.index) {
                    let link = inv
                        .links
                        .get(&a.index)
                        .ok_or_else(|| Error::conflict("Address interface disappeared"))?;
                    items.push(a.row(&link.dev));
                }
            }
        }
        "stats" => {
            for link in inv
                .links
                .values()
                .filter(|v| l.is_none_or(|l| l.index == v.index))
            {
                let s = inv.stats.get(&link.index).ok_or_else(|| {
                    Error::new(
                        7,
                        "native_failure",
                        format!("No counters returned for {}", link.dev),
                    )
                })?;
                if s.values.contains(&None) {
                    issues.push(issue(
                        "counter_unavailable",
                        &format!("/items/{}/counters", items.len()),
                        "Provider does not export all counters",
                    ))
                }
                items.push(s.row(&link.dev, &time))
            }
        }
        "route" | "neighbor" => {
            let table = q.num("table");
            if table.is_some()
                && !cfg!(any(
                    target_os = "linux",
                    target_os = "openbsd",
                    target_os = "freebsd"
                ))
            {
                return Err(Error::unsupported(
                    "Explicit table selection is unavailable in this routing context",
                ));
            }
            let rows = if g == "route" {
                routes(inv, table)?
            } else {
                neighbors(inv)?
            };
            items = rows
                .into_iter()
                .filter(|r| {
                    let ip = if g == "route" {
                        &r["destination"]
                    } else {
                        &r["ip"]
                    };
                    let family = ip["family"].as_str();
                    (!q.flag("v4") || family == Some("ipv4"))
                        && (!q.flag("v6") || family == Some("ipv6"))
                        && table.is_none_or(|t| r["table"].as_u64() == Some(t.into()))
                        && l.is_none_or(|l| {
                            r["dev"] == l.dev
                                || r["hops"]
                                    .as_array()
                                    .is_some_and(|h| h.iter().any(|h| h["dev"] == l.dev))
                        })
                })
                .collect();
            if g == "route" {
                if !compact_json {
                    ordered_routes(&mut items);
                }
            } else {
                items.sort_by_cached_key(|r| {
                    (
                        inv.links
                            .values()
                            .find(|l| r["dev"] == l.dev)
                            .map(|l| l.index),
                        r["ip"]["address"]
                            .as_str()
                            .and_then(|s| s.parse::<IpAddr>().ok()),
                    )
                })
            }
        }
        _ => return Err(Error::usage("Unknown inspection command")),
    }
    if g == "address"
        && items
            .iter()
            .any(|a| a["preferred_lifetime_s"].is_null() || a["origin"] == "unknown")
    {
        issues.push(issue(
            "metadata_unavailable",
            "/items",
            "Some address origin or lifetime metadata is unavailable",
        ))
    }
    if g == "neighbor" {
        let unknown = items.iter().filter(|r| r["permanent"].is_null()).count();
        if unknown > 0 {
            issues.push(issue(
                "metadata_unavailable",
                "/items",
                &format!(
                    "The provider could not establish permanence for {unknown} neighbor entries"
                ),
            ));
        }
    }
    let mut payload = Payload::list(items);
    payload.issues = issues;
    Ok(payload)
}
