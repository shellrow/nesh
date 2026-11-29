mod nexthop;
use crate::{
    error::{Error, Result},
    model::*,
};
use netlink_packet_core::*;
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Msg,
    address::*,
    link::{LinkAttribute, LinkFlags, LinkMessage},
    neighbour::*,
    route::*,
};
use nix::sys::{
    socket::{self, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, sockopt},
    time::TimeVal,
};
use serde_json::{Value, json};
use std::{
    io,
    net::IpAddr,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
const PROVIDER: &str = "rtnetlink";

fn family_of(ip: IpAddr) -> AddressFamily {
    if ip.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    }
}
fn exchange<M: Clone + NetlinkSerializable + NetlinkDeserializable>(
    body: M,
    flags: u16,
    dump: bool,
) -> Result<Vec<M>> {
    for attempt in 0..4 {
        let mut submitted = false;
        match transact(body.clone(), flags, dump, &mut submitted) {
            Err(e) if submitted => {
                let mut err = Error::io(PROVIDER, e);
                err.exit = 8;
                err.code = "outcome_unknown";
                return Err(err);
            }
            Err(e)
                if dump
                    && attempt < 3
                    && (e.kind() == io::ErrorKind::Interrupted
                        || e.raw_os_error() == Some(libc::ENOBUFS)) =>
            {
                continue;
            }
            r => return r.map_err(|e| Error::io(PROVIDER, e)),
        }
    }
    unreachable!()
}
fn transact<M: NetlinkSerializable + NetlinkDeserializable>(
    body: M,
    flags: u16,
    dump: bool,
    submitted: &mut bool,
) -> io::Result<Vec<M>> {
    let fd = socket::socket(
        socket::AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    socket::setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(2, 0))?;
    let fd = fd.as_raw_fd();
    let kernel = NetlinkAddr::new(0, 0);
    let mut request =
        NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::InnerMessage(body));
    request.header.sequence_number = 1;
    request.header.flags = NLM_F_REQUEST | flags | if dump { NLM_F_DUMP } else { 0 };
    request.finalize();
    let mut buf = vec![0; request.buffer_len()];
    request.serialize(&mut buf);
    socket::sendto(fd, &buf, &kernel, MsgFlags::empty())?;
    *submitted = flags & NLM_F_ACK != 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut rows = vec![];
    let mut total = 0usize;
    while Instant::now() < deadline {
        let len = socket::recv(fd, &mut [], MsgFlags::MSG_PEEK | MsgFlags::MSG_TRUNC)?;
        total = total.saturating_add(len);
        if len == 0 || total > 64 * 1024 * 1024 {
            return Err(io::Error::other(
                "Routing reply exceeds size limit or is empty",
            ));
        }
        buf.resize(len, 0);
        let (n, from) = socket::recvfrom::<NetlinkAddr>(fd, &mut buf)?;
        if from != Some(kernel) {
            continue;
        }
        if n != len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated netlink reply",
            ));
        }
        let mut rest = buf.as_slice();
        while !rest.is_empty() {
            let h = NetlinkBuffer::new_checked(rest).map_err(io::Error::other)?;
            let len = h.length() as usize;
            if len < 16 || len > rest.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid netlink frame length",
                ));
            }
            let (frame, tail) = rest.split_at(len);
            rest = if tail.is_empty() {
                tail
            } else {
                tail.get(..)
                    .and_then(|t| t.get(len.next_multiple_of(4) - len..))
                    .ok_or_else(|| io::Error::other("Invalid netlink padding"))?
            };
            if h.sequence_number() != 1 {
                continue;
            }
            if h.flags() & NLM_F_DUMP_INTR != 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let msg = NetlinkMessage::<M>::deserialize(frame).map_err(io::Error::other)?;
            match msg.payload {
                NetlinkPayload::Done(d) if d.code != 0 => {
                    return Err(io::Error::from_raw_os_error(d.code.saturating_abs()));
                }
                NetlinkPayload::Done(_) => return Ok(rows),
                NetlinkPayload::Error(e) => {
                    *submitted = false;
                    return match e.code {
                        Some(n) => Err(io::Error::from_raw_os_error(n.get().saturating_abs())),
                        None => Ok(rows),
                    };
                }
                NetlinkPayload::Overrun(_) => {
                    return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
                }
                NetlinkPayload::InnerMessage(m) => {
                    rows.push(m);
                    if !dump && flags & NLM_F_ACK == 0 {
                        return Ok(rows);
                    }
                }
                _ => {}
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
pub fn stats(inv: &mut Inventory) -> Result<()> {
    macro_rules! counters {
        ($s:expr,$w:expr) => {{
            let s = $s;
            Some(Stats {
                values: [
                    s.rx_bytes,
                    s.tx_bytes,
                    s.rx_packets,
                    s.tx_packets,
                    s.rx_errors,
                    s.tx_errors,
                    s.rx_dropped,
                    s.tx_dropped,
                ]
                .map(|v| Some(v as u64)),
                widths: [$w; 8],
                source: if $w == 64 {
                    "IFLA_STATS64"
                } else {
                    "IFLA_STATS"
                },
            })
        }};
    }
    for m in exchange(Msg::GetLink(LinkMessage::default()), 0, true)? {
        if let Msg::NewLink(l) = m {
            let mut best = None;
            for a in l.attributes {
                match a {
                    LinkAttribute::Stats64(s) => {
                        best = counters!(s, 64);
                        break;
                    }
                    LinkAttribute::Stats(s) => best = counters!(s, 32),
                    _ => {}
                }
            }
            if let Some(s) = best {
                inv.stats.insert(l.header.index, s);
            }
        }
    }
    Ok(())
}
pub fn addresses() -> Result<Vec<Assignment>> {
    let mut out = vec![];
    for m in exchange(Msg::GetAddress(AddressMessage::default()), 0, true)? {
        let Msg::NewAddress(a) = m else { continue };
        let mut addr = None;
        let mut local = None;
        let mut origin = "unknown";
        let mut flags = u32::from(a.header.flags.bits());
        let mut preferred = None;
        let mut valid = None;
        let lifetime = |n: u32| {
            Some(if n == u32::MAX {
                "infinite".into()
            } else {
                n.to_string()
            })
        };
        for attr in a.attributes {
            match attr {
                AddressAttribute::Address(v) => addr = Some(v),
                AddressAttribute::Local(v) => local = Some(v),
                AddressAttribute::Flags(f) => flags = f.bits(),
                AddressAttribute::Protocol(v) => {
                    origin = match v {
                        AddressProtocol::Loopback => "kernel",
                        AddressProtocol::RouterAnnouncement => "router_advertisement",
                        AddressProtocol::LinkLocal => "link_local",
                        _ => "unknown",
                    }
                }
                AddressAttribute::CacheInfo(c) => {
                    preferred = lifetime(c.ifa_preferred);
                    valid = lifetime(c.ifa_valid)
                }
                _ => {}
            }
        }
        let Some(ip) = local.or(addr) else {
            return Err(Error::invalid("Address record lacks a local address"));
        };
        if origin == "unknown" && flags & 128 != 0 {
            origin = "manual"
        }
        out.push(Assignment {
            index: a.header.index,
            ip,
            prefix: Some(a.header.prefix_len),
            peer: addr.filter(|p| *p != ip),
            origin,
            state: if flags & 8 != 0 {
                "duplicate"
            } else if flags & 64 != 0 {
                "tentative"
            } else if flags & 32 != 0 {
                "deprecated"
            } else {
                "preferred"
            },
            temporary: Some(ip.is_ipv6() && flags & 1 != 0),
            preferred,
            valid,
        });
    }
    Ok(out)
}
pub fn address_edit(l: &Link, net: ipnet::IpNet, peer: Option<IpAddr>, add: bool) -> Result<()> {
    let mut a = AddressMessage::default();
    a.header.family = family_of(net.addr());
    a.header.index = l.index;
    a.header.prefix_len = net.prefix_len();
    a.header.scope = if net.addr().is_loopback() {
        AddressScope::Host
    } else if matches!(net.addr(),IpAddr::V6(v) if v.is_unicast_link_local()) {
        AddressScope::Link
    } else {
        AddressScope::Universe
    };
    a.attributes.push(AddressAttribute::Local(net.addr()));
    a.attributes
        .push(AddressAttribute::Address(peer.unwrap_or(net.addr())));
    let (m, flags) = if add {
        (Msg::NewAddress(a), NLM_F_CREATE | NLM_F_EXCL)
    } else {
        (Msg::DelAddress(a), 0)
    };
    exchange(m, NLM_F_ACK | flags, false).map(|_| ())
}
fn ra(ip: IpAddr) -> RouteAddress {
    match ip {
        IpAddr::V4(a) => RouteAddress::Inet(a),
        IpAddr::V6(a) => RouteAddress::Inet6(a),
    }
}
fn ip(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(a) => Some((*a).into()),
        RouteAddress::Inet6(a) => Some((*a).into()),
        _ => None,
    }
}
fn hop(index: Option<u32>, gateway: Option<IpAddr>, weight: Option<u16>) -> Value {
    let dev = index.map(|n| format!("index:{n}"));
    json!({"dev":dev,"via":gateway.map(|v|ip_value(v,dev.as_deref())),"weight":weight,"native":[]})
}
fn route_row(r: &RouteMessage) -> Result<(Value, Option<IpAddr>)> {
    let h = &r.header;
    let mut dest: IpAddr = match h.address_family {
        AddressFamily::Inet => std::net::Ipv4Addr::UNSPECIFIED.into(),
        AddressFamily::Inet6 => std::net::Ipv6Addr::UNSPECIFIED.into(),
        _ => return Err(Error::invalid("Non-IP route")),
    };
    let (mut src, mut pref, mut dev, mut via, mut metric) = (None, None, None, None, None);
    let mut table = u32::from(h.table);
    let mut hops = vec![];
    let mut attrs = vec![
        json!({"name":"scope","value":format!("{:?}",h.scope)}),
        json!({"name":"tos","value":h.tos.to_string()}),
    ];
    if !h.flags.is_empty() {
        attrs.push(json!({"name":"route_flags","value":h.flags.bits().to_string()}));
    }
    for a in &r.attributes {
        match a {
            RouteAttribute::Destination(v) => {
                dest = ip(v).ok_or_else(|| Error::invalid("Unexpected route destination family"))?
            }
            RouteAttribute::Source(v) => src = ip(v),
            RouteAttribute::PrefSource(v) => {
                let ip =
                    ip(v).ok_or_else(|| Error::invalid("Unexpected preferred source family"))?;
                pref = Some(ip);
                attrs.push(json!({"name":"preferred_source","value":ip.to_string()}));
            }
            RouteAttribute::Gateway(v) => via = ip(v),
            RouteAttribute::Oif(i) => dev = Some(*i),
            RouteAttribute::Priority(p) => metric = Some(*p),
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::MultiPath(v) => {
                for n in v {
                    let gw = n.attributes.iter().find_map(|a| {
                        if let RouteAttribute::Gateway(v) = a {
                            ip(v)
                        } else {
                            None
                        }
                    });
                    hops.push(hop(
                        Some(n.interface_index),
                        gw,
                        Some(1 + u16::from(n.hops)),
                    ))
                }
            }
            RouteAttribute::NhId(id) => {
                attrs.push(json!({"name":"nexthop_id","value":id.to_string()}))
            }
            RouteAttribute::Preference(RoutePreference::Medium) => {
                attrs.push(json!({"name":"preference","value":"medium"}))
            }
            RouteAttribute::CacheInfo(_) => {}
            other => attrs.push(json!({"name":"attribute","value":format!("{other:?}")})),
        }
    }
    if hops.is_empty() && (dev.is_some() || via.is_some()) {
        hops.push(hop(dev, via, None))
    }
    let dev = dev.map(|i| format!("index:{i}"));
    Ok((
        json!({"row":"route","family":family(dest),"destination":ip_value(dest,dev.as_deref()),"prefix_len":h.destination_prefix_length,
        "source_prefix":src.map(|s|format!("{s}/{}",h.source_prefix_length)),"table":table,"context":"current","type":format!("{:?}",h.kind).to_ascii_lowercase(),
        "protocol":format!("{:?}",h.protocol).to_ascii_lowercase(),"metric":metric,"metric_kind":"priority","hops":hops,"native":attrs}),
        pref,
    ))
}
pub fn routes() -> Result<Vec<Value>> {
    let mut rows = exchange(Msg::GetRoute(RouteMessage::default()), 0, true)?
        .into_iter()
        .filter_map(|m| match m {
            Msg::NewRoute(r)
                if matches!(
                    r.header.address_family,
                    AddressFamily::Inet | AddressFamily::Inet6
                ) =>
            {
                Some(route_row(&r).map(|v| v.0))
            }
            _ => None,
        })
        .collect::<Result<Vec<_>>>()?;
    nexthop::resolve(&mut rows)?;
    Ok(rows)
}
pub fn lookup(addr: IpAddr, dev: Option<&Link>) -> Result<Value> {
    let mut r = RouteMessage::default();
    r.header.address_family = family_of(addr);
    r.header.destination_prefix_length = if addr.is_ipv4() { 32 } else { 128 };
    r.attributes.push(RouteAttribute::Destination(ra(addr)));
    if let Some(d) = dev {
        r.attributes.push(RouteAttribute::Oif(d.index))
    }
    for m in exchange(Msg::GetRoute(r), 0, false).map_err(|e| {
        if matches!(
            e.native,
            Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ESRCH)
        ) {
            Error::missing("No kernel route to the destination")
        } else {
            e
        }
    })? {
        if let Msg::NewRoute(r) = m {
            let (mut row, src) = route_row(&r)?;
            row["native"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name":"lookup_scope","value":"resolved_host"}));
            return Ok(
                json!({"selected_hop":row["hops"].get(0),"source":src.map(|a|ip_value(a,row["hops"][0]["dev"].as_str())),"route":row}),
            );
        }
    }
    Err(Error::missing("Kernel returned no route"))
}
pub fn route_edit(
    net: ipnet::IpNet,
    l: &Link,
    via: Option<IpAddr>,
    table: u32,
    metric: Option<u32>,
    preferred_source: Option<IpAddr>,
    verb: &str,
) -> Result<()> {
    let mut r = RouteMessage::default();
    r.header.address_family = family_of(net.addr());
    r.header.destination_prefix_length = net.prefix_len();
    r.header.table = u8::try_from(table).unwrap_or(0);
    r.header.kind = RouteType::Unicast;
    r.header.protocol = RouteProtocol::Static;
    r.header.scope = if via.is_some() || net.addr().is_ipv6() {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    r.attributes = vec![
        RouteAttribute::Destination(ra(net.addr())),
        RouteAttribute::Oif(l.index),
        RouteAttribute::Table(table),
    ];
    if let Some(source) = preferred_source {
        r.attributes.push(RouteAttribute::PrefSource(ra(source)));
    }
    if let Some(v) = via {
        r.attributes.push(RouteAttribute::Gateway(ra(v)))
    }
    if let Some(m) = metric {
        r.attributes.push(RouteAttribute::Priority(m))
    }
    let (msg, f) = match verb {
        "delete" => (Msg::DelRoute(r), 0),
        "replace" => (Msg::NewRoute(r), NLM_F_CREATE | NLM_F_REPLACE),
        _ => (Msg::NewRoute(r), NLM_F_CREATE | NLM_F_EXCL),
    };
    exchange(msg, NLM_F_ACK | f, false).map(|_| ())
}
pub fn neighbors() -> Result<Vec<Value>> {
    let mut out = vec![];
    for m in exchange(Msg::GetNeighbour(NeighbourMessage::default()), 0, true)? {
        let Msg::NewNeighbour(n) = m else { continue };
        if !matches!(n.header.family, AddressFamily::Inet | AddressFamily::Inet6) {
            continue;
        }
        let mut dest = None;
        let mut mac = None;
        for a in n.attributes {
            match a {
                NeighbourAttribute::Destination(NeighbourAddress::Inet(v)) => {
                    dest = Some(IpAddr::V4(v))
                }
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(v)) => {
                    dest = Some(IpAddr::V6(v))
                }
                NeighbourAttribute::LinkLayerAddress(b) => mac = Some(crate::inspect::hex(&b)),
                _ => {}
            }
        }
        let ip = dest.ok_or_else(|| Error::invalid("Neighbor lacks destination"))?;
        let dev = format!("index:{}", n.header.ifindex);
        out.push(json!({"row":"neighbor","ip":ip_value(ip,Some(&dev)),"dev":dev,"state":format!("{:?}",n.header.state).to_ascii_lowercase(),"permanent":n.header.state==NeighbourState::Permanent,
            "router":n.header.flags.contains(NeighbourFlags::Router),"link_address":mac,"native":[{"name":"flags","value":n.header.flags.bits().to_string()},{"name":"type","value":format!("{:?}",n.header.kind)}]}));
    }
    Ok(out)
}
pub fn neighbor_edit(addr: IpAddr, l: &Link, mac: Option<Vec<u8>>, verb: &str) -> Result<()> {
    let mut n = NeighbourMessage::default();
    n.header.family = family_of(addr);
    n.header.ifindex = l.index;
    n.attributes
        .push(NeighbourAttribute::Destination(match addr {
            IpAddr::V4(v) => NeighbourAddress::Inet(v),
            IpAddr::V6(v) => NeighbourAddress::Inet6(v),
        }));
    if let Some(mac) = mac {
        n.header.state = NeighbourState::Permanent;
        n.attributes.push(NeighbourAttribute::LinkLayerAddress(mac))
    }
    let (m, f) = match verb {
        "delete" => (Msg::DelNeighbour(n), 0),
        "replace" => (Msg::NewNeighbour(n), NLM_F_CREATE | NLM_F_REPLACE),
        _ => (Msg::NewNeighbour(n), NLM_F_CREATE | NLM_F_EXCL),
    };
    exchange(m, NLM_F_ACK | f, false).map(|_| ())
}
pub fn safe_alias_delete(l: &Link, net: ipnet::IpNet) -> Result<bool> {
    for m in exchange(Msg::GetAddress(AddressMessage::default()), 0, true)? {
        if let Msg::NewAddress(a) = m
            && a.header.index == l.index
            && a.header.prefix_len == net.prefix_len()
            && a.attributes
                .iter()
                .any(|v| matches!(v,AddressAttribute::Local(ip) if *ip==net.addr()))
            && a.header.flags.contains(AddressHeaderFlags::Secondary)
        {
            return Ok(true);
        }
    }
    for name in [std::ffi::OsStr::new("all"), l.raw_name.as_os_str()] {
        let value = std::fs::read_to_string(
            std::path::Path::new("/proc/sys/net/ipv4/conf")
                .join(name)
                .join("promote_secondaries"),
        )
        .map_err(|e| Error::io("ipv4 sysctl", e))?;
        if value.trim() == "1" {
            return Ok(true);
        }
    }
    Ok(false)
}

// netsock exposes a stable inode and local tuple but omits the UDP peer.
// Read the kernel's UDP seq_file for that tuple within the calling namespace.
pub type UdpPeers = std::collections::HashMap<(u32, IpAddr, u16), Option<(IpAddr, u16)>>;
pub fn udp_peers(v4: bool, v6: bool) -> Result<UdpPeers> {
    use std::io::{BufRead, BufReader};
    let mut peers = UdpPeers::new();
    for (family, path) in [(true, "/proc/net/udp"), (false, "/proc/net/udp6")] {
        if (family && !v4) || (!family && !v6) {
            continue;
        }
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !family => continue,
            Err(e) => return Err(Error::io("procfs UDP", e)),
        };
        let endpoint = |s: &str| -> Option<(IpAddr, u16)> {
            let (a, p) = s.split_once(':')?;
            if a.len() != if family { 8 } else { 32 } {
                return None;
            }
            let mut bytes = [0u8; 16];
            for (i, chunk) in a.as_bytes().as_chunks::<8>().0.iter().enumerate() {
                let n = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&n.to_ne_bytes());
            }
            Some((
                if family {
                    IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?)
                } else {
                    IpAddr::from(bytes)
                },
                u16::from_str_radix(p, 16).ok()?,
            ))
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut total = 0;
        reader
            .read_line(&mut line)
            .map_err(|e| Error::io("procfs UDP", e))?;
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| Error::io("procfs UDP", e))?;
            if n == 0 {
                break;
            }
            total += n;
            if n > 8192 || total > 64 * 1024 * 1024 {
                return Err(Error::new(
                    7,
                    "resource_limit",
                    "UDP accounting table exceeds size limit",
                ));
            }
            let mut words = line.split_ascii_whitespace().skip(1);
            let local = words
                .next()
                .and_then(endpoint)
                .ok_or_else(|| Error::invalid("Invalid local UDP endpoint"))?;
            let remote = words
                .next()
                .and_then(endpoint)
                .ok_or_else(|| Error::invalid("Invalid remote UDP endpoint"))?;
            let inode = words.nth(6).and_then(|s| s.parse::<u32>().ok());
            if let Some(inode) = inode {
                peers.insert(
                    (inode, local.0, local.1),
                    (!remote.0.is_unspecified() || remote.1 != 0).then_some(remote),
                );
            }
        }
    }
    Ok(peers)
}

pub fn set_field(link: &Link, field: &str, value: u32) -> Result<()> {
    let mut message = LinkMessage::default();
    message.header.index = link.index;
    match field {
        "admin" => {
            message.header.change_mask = LinkFlags::Up;
            message.header.flags.set(LinkFlags::Up, value != 0);
        }
        "mtu" => message.attributes.push(LinkAttribute::Mtu(value)),
        _ => return Err(Error::unsupported("Unknown Linux interface field")),
    }
    exchange(Msg::NewLink(message), NLM_F_ACK, false).map(|_| ())
}
