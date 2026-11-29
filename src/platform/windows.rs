use crate::{
    error::{Error, Result},
    inspect::hex,
    model::*,
};
use serde_json::{Value, json};
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::{
    Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*},
    core::GUID,
};
const PROVIDER: &str = "IP Helper";
fn status(rc: u32) -> Result<()> {
    if rc == 0 {
        return Ok(());
    }
    let mut e = Error::io(PROVIDER, std::io::Error::from_raw_os_error(rc as i32));
    if matches!(rc, 1168 | 1231 | 1232) {
        e.exit = 3;
        e.code = "not_found"
    } else if rc == 5010 {
        e.exit = 6;
        e.code = "already_exists"
    }
    Err(e)
}
struct Table(*mut c_void);
impl Drop for Table {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0) }
    }
}
// Each successful table getter transfers a single allocation to FreeMibTable.
// The ABI places NumEntries consecutive rows at Table, including any alignment gap.
macro_rules! rows {
    ($ty:ty,$get:expr) => {{
        let mut p: *mut $ty = ptr::null_mut();
        status(unsafe { ($get)(&mut p) })?;
        if p.is_null() {
            return Err(Error::invalid("IP Helper returned a null table"));
        }
        let owner = Table(p.cast());
        let n = unsafe { (*p).NumEntries } as usize;
        if n > 1_000_000 {
            return Err(Error::new(
                7,
                "resource_limit",
                "IP Helper table exceeds the row limit",
            ));
        }
        let data = unsafe { std::slice::from_raw_parts(ptr::addr_of!((*p).Table).cast::<_>(), n) }
            .to_vec();
        drop(owner);
        data
    }};
}
fn wide(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|v| *v == 0).unwrap_or(s.len())])
}
pub fn guid(l: &Link) -> Result<GUID> {
    let n = l
        .dev
        .strip_prefix("guid:")
        .and_then(|s| u128::from_str_radix(&s.replace('-', ""), 16).ok())
        .ok_or_else(|| Error::invalid("Invalid adapter GUID"))?;
    Ok(GUID::from_u128(n))
}
fn luid(link: &Link) -> Result<windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH> {
    let mut value = Default::default();
    status(unsafe { ConvertInterfaceGuidToLuid(&guid(link)?, &mut value) })?;
    Ok(value)
}
fn family_index(link: &Link, addr: IpAddr) -> Result<u32> {
    (if addr.is_ipv4() {
        link.index_v4
    } else {
        link.index_v6
    })
    .ok_or_else(|| Error::missing("IP family is unavailable on this interface"))
}
fn canonical(g: GUID) -> String {
    let b = g.data4;
    format!(
        "guid:{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}
fn ip(s: &SOCKADDR_INET) -> Result<IpAddr> {
    // si_family discriminates the sockaddr union returned by IP Helper.
    unsafe {
        match s.si_family {
            AF_INET => Ok(Ipv4Addr::from(s.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Ok(Ipv6Addr::from(s.Ipv6.sin6_addr.u.Byte).into()),
            _ => Err(Error::invalid("Unexpected socket address family")),
        }
    }
}
fn sockaddr(ip: IpAddr, index: u32) -> SOCKADDR_INET {
    let mut s = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(a) => {
            s.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(a.octets()),
                    },
                },
                ..Default::default()
            }
        }
        IpAddr::V6(a) => {
            s.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: a.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: if a.is_unicast_link_local() { index } else { 0 },
                },
                ..Default::default()
            }
        }
    }
    s
}
fn ipif(
    index: u32,
    family: u16,
    luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH,
) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: index,
        InterfaceLuid: luid,
        ..Default::default()
    };
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if matches!(rc, 1168 | 2 | 50) {
        Ok(None)
    } else {
        status(rc)?;
        Ok(Some(row))
    }
}
pub(super) fn link_inventory(with_stats: bool, with_metadata: bool) -> Result<Inventory> {
    let mut inv = Inventory::default();
    let mut metadata = None;
    let families: Vec<MIB_IPINTERFACE_ROW> =
        rows!(MIB_IPINTERFACE_TABLE, |p| GetIpInterfaceTable(AF_UNSPEC, p));
    let families: std::collections::HashMap<_, _> = families
        .into_iter()
        .map(|row| ((unsafe { row.InterfaceLuid.Value }, row.Family), row))
        .collect();
    let links: Vec<MIB_IF_ROW2> = rows!(MIB_IF_TABLE2, GetIfTable2);
    for r in links {
        let index = r.InterfaceIndex;
        let name = wide(&r.Alias);
        let description = wide(&r.Description);
        let luid = unsafe { r.InterfaceLuid.Value };
        let v4 = families.get(&(luid, AF_INET));
        let v6 = families.get(&(luid, AF_INET6));
        for (v4, row) in [(true, v4), (false, v6)] {
            if let Some(row) = row {
                inv.ip_interfaces
                    .insert((row.InterfaceIndex, v4), (index, row.Metric));
            }
        }
        let mac = r
            .PhysicalAddress
            .get(..r.PhysicalAddressLength as usize)
            .ok_or_else(|| Error::invalid("Invalid link address length"))?;
        let dev = canonical(r.InterfaceGuid);
        let meta = if with_metadata || description.is_empty() {
            let adapters = metadata.get_or_insert_with(|| {
                netdev::get_interfaces()
                    .into_iter()
                    .map(|m| {
                        let guid = m.name.trim_matches(['{', '}']).to_ascii_lowercase();
                        (format!("guid:{guid}"), m)
                    })
                    .collect::<std::collections::HashMap<_, _>>()
            });
            adapters.remove(&dev)
        } else {
            None
        };
        inv.links.insert(
            index,
            Link {
                row: "interface",
                dev,
                index,
                name: name.clone(),
                raw_name: name.into(),
                description: if description.is_empty() {
                    meta.as_ref().and_then(|m| m.description.clone())
                } else {
                    Some(description)
                },
                kind: match r.Type {
                    6 => "ethernet",
                    24 => "loopback",
                    71 => "wifi",
                    23 => "point_to_point",
                    131 => "tunnel",
                    _ => "unknown",
                }
                .into(),
                admin: match r.AdminStatus {
                    1 => "up",
                    2 => "down",
                    _ => "unknown",
                }
                .into(),
                oper: match r.OperStatus {
                    1 => "up",
                    2 => "down",
                    3 => "testing",
                    5 => "dormant",
                    6 => "not_present",
                    7 => "lower_layer_down",
                    _ => "unknown",
                }
                .into(),
                index_v4: v4.map(|r| r.InterfaceIndex),
                index_v6: v6.map(|r| r.InterfaceIndex),
                mtu: Some(r.Mtu),
                mtu_v4: v4.map(|r| r.NlMtu),
                mtu_v6: v6.map(|r| r.NlMtu),
                link_address: (!mac.is_empty()).then(|| hex(mac)),
                flags: vec![],
            },
        );
        if let Some(m) = meta
            && with_metadata
        {
            inv.metadata.insert(index, m);
        }
        if with_stats {
            inv.stats.insert(
                index,
                Stats {
                    source: "MIB_IF_ROW2",
                    widths: [64; 8],
                    values: [
                        Some(r.InOctets),
                        Some(r.OutOctets),
                        r.InUcastPkts.checked_add(r.InNUcastPkts),
                        r.OutUcastPkts.checked_add(r.OutNUcastPkts),
                        Some(r.InErrors),
                        Some(r.OutErrors),
                        Some(r.InDiscards),
                        Some(r.OutDiscards),
                    ],
                },
            );
        }
    }
    Ok(inv)
}
pub fn inventory(with_stats: bool) -> Result<Inventory> {
    inventory_with_metadata(with_stats, false)
}
pub fn interface_inventory(with_stats: bool) -> Result<Inventory> {
    inventory_with_metadata(with_stats, true)
}
fn inventory_with_metadata(with_stats: bool, with_metadata: bool) -> Result<Inventory> {
    let mut inv = link_inventory(with_stats, with_metadata)?;
    let addresses: Vec<MIB_UNICASTIPADDRESS_ROW> =
        rows!(MIB_UNICASTIPADDRESS_TABLE, |p| GetUnicastIpAddressTable(
            AF_UNSPEC, p
        ));
    let life = |n: u32| {
        Some(if n == u32::MAX {
            "infinite".into()
        } else {
            n.to_string()
        })
    };
    for a in addresses {
        let addr = ip(&a.Address)?;
        let index = inv
            .ip_link(a.InterfaceIndex, addr)
            .ok_or_else(|| Error::conflict("Address interface disappeared"))?
            .index;
        inv.addresses.push(Assignment {
            index,
            ip: addr,
            prefix: Some(a.OnLinkPrefixLength),
            peer: None,
            origin: match a.PrefixOrigin {
                1 => "manual",
                2 => "kernel",
                3 => "dhcp",
                4 => "router_advertisement",
                _ => "unknown",
            },
            state: match a.DadState {
                0 => "invalid",
                1 => "tentative",
                2 => "duplicate",
                3 => "deprecated",
                4 => "preferred",
                _ => "unknown",
            },
            temporary: Some(a.SuffixOrigin == 5),
            preferred: life(a.PreferredLifetime),
            valid: life(a.ValidLifetime),
        });
    }
    inv.addresses.sort_by_key(|a| (a.index, a.ip, a.prefix));
    Ok(inv)
}
pub fn set_field(l: &Link, field: &str, value: u32) -> Result<()> {
    if field == "admin" {
        let mut index = 0;
        status(unsafe { ConvertInterfaceLuidToIndex(&luid(l)?, &mut index) })?;
        let r = MIB_IFROW {
            dwIndex: index,
            dwAdminStatus: if value == 1 { 1 } else { 2 },
            ..Default::default()
        };
        return status(unsafe { SetIfEntry(&r) });
    }
    let family = if field == "mtu_v4" { AF_INET } else { AF_INET6 };
    let mut r =
        ipif(0, family, luid(l)?)?.ok_or_else(|| Error::missing("IP family no longer enabled"))?;
    r.NlMtu = value;
    if family == AF_INET {
        r.SitePrefixLength = 0
    }
    status(unsafe { SetIpInterfaceEntry(&mut r) })
}
pub fn address_edit(l: &Link, net: ipnet::IpNet, peer: Option<IpAddr>, add: bool) -> Result<()> {
    if peer.is_some() {
        return Err(Error::unsupported(
            "Windows unicast rows cannot store a peer",
        ));
    }
    let mut r = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut r) };
    r.InterfaceLuid = luid(l)?;
    r.Address = sockaddr(net.addr(), family_index(l, net.addr())?);
    r.OnLinkPrefixLength = net.prefix_len();
    r.ValidLifetime = u32::MAX;
    r.PreferredLifetime = u32::MAX;
    r.PrefixOrigin = 1;
    r.SuffixOrigin = 1;
    if add {
        return status(unsafe { CreateUnicastIpAddressEntry(&r) });
    }
    let rc = unsafe { DeleteUnicastIpAddressEntry(&r) };
    // A competing delete can leave IP Helper reporting an invalid parameter.
    // Check the same address and LUID before classifying it as missing.
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND};
    if rc == ERROR_INVALID_PARAMETER
        && unsafe { GetUnicastIpAddressEntry(&mut r) } == ERROR_NOT_FOUND
    {
        let mut error = Error::missing("Address assignment disappeared before deletion");
        error.provider = Some(PROVIDER);
        error.native = Some(rc as i32);
        return Err(error);
    }
    status(rc)
}
pub fn neighbors(inv: &Inventory) -> Result<Vec<Value>> {
    let rows: Vec<MIB_IPNET_ROW2> = rows!(MIB_IPNET_TABLE2, |p| GetIpNetTable2(AF_UNSPEC, p));
    let mut out = vec![];
    for r in rows {
        let l = inv
            .ip_link(r.InterfaceIndex, ip(&r.Address)?)
            .ok_or_else(|| Error::conflict("Neighbor interface disappeared"))?;
        let mac = r
            .PhysicalAddress
            .get(..r.PhysicalAddressLength as usize)
            .ok_or_else(|| Error::invalid("Invalid neighbor address length"))?;
        out.push(json!({"row":"neighbor","dev":l.dev,"ip":ip_value(ip(&r.Address)?,Some(&l.dev)),"link_address":(mac.iter().any(|b|*b!=0)).then(||hex(mac)),
            "state":match r.State{0=>"failed",1=>"incomplete",2=>"probe",3=>"delay",4=>"stale",5=>"reachable",6=>"permanent",_=>"unknown"},
            "permanent":r.State==6,"router":unsafe{r.Anonymous.Flags}&1!=0,"native":[]}));
    }
    Ok(out)
}
pub fn neighbor_edit(addr: IpAddr, l: &Link, mac: Option<Vec<u8>>, verb: &str) -> Result<()> {
    let mut n = MIB_IPNET_ROW2 {
        InterfaceLuid: luid(l)?,
        Address: sockaddr(addr, family_index(l, addr)?),
        ..Default::default()
    };
    if let Some(m) = mac {
        if m.len() > n.PhysicalAddress.len() {
            return Err(Error::usage("Link address too long"));
        }
        n.PhysicalAddress[..m.len()].copy_from_slice(&m);
        n.PhysicalAddressLength = m.len() as u32;
        n.State = 6
    }
    status(unsafe {
        match verb {
            "delete" => DeleteIpNetEntry2(&n),
            "replace" => SetIpNetEntry2(&n),
            _ => CreateIpNetEntry2(&n),
        }
    })
}
pub fn compartment() -> String {
    format!("compartment:{}", unsafe { GetCurrentThreadCompartmentId() })
}

pub fn metric_attribute(inv: &Inventory, idx: u32, addr: IpAddr) -> Option<Value> {
    inv.ip_interfaces
        .get(&(idx, addr.is_ipv4()))
        .map(|(_, m)| json!({"name":"interface_metric","value":m.to_string()}))
}

pub fn lookup(addr: IpAddr, dev: Option<&Link>, inv: &Inventory) -> Result<Value> {
    let idx = match dev {
        Some(l) => (if addr.is_ipv4() {
            l.index_v4
        } else {
            l.index_v6
        })
        .ok_or_else(|| Error::missing("IP family is unavailable on this interface"))?,
        None => 0,
    };
    let mut r = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    status(unsafe {
        GetBestRoute2(
            ptr::null(),
            idx,
            ptr::null(),
            &sockaddr(addr, idx),
            0,
            &mut r,
            &mut src,
        )
    })?;
    let dev = inv.ip_link(r.InterfaceIndex, addr).map(|l| l.dev.as_str());
    let via = ip(&r.NextHop)?;
    let dest = ip(&r.DestinationPrefix.Prefix)?;
    let attrs = metric_attribute(inv, r.InterfaceIndex, dest)
        .into_iter()
        .collect::<Vec<_>>();
    let ty = if dest.is_multicast() {
        "multicast"
    } else if r.Loopback {
        "local"
    } else {
        "unicast"
    };
    let protocol = match r.Protocol {
        MIB_IPPROTO_LOCAL => "local".into(),
        MIB_IPPROTO_NETMGMT => "netmgmt".into(),
        MIB_IPPROTO_NT_STATIC => "static".into(),
        MIB_IPPROTO_DHCP => "dhcp".into(),
        MIB_IPPROTO_ICMP => "icmp".into(),
        other => other.to_string(),
    };
    let hop = json!({"dev":dev,"via":(!via.is_unspecified()).then(||ip_value(via,dev)),"weight":null,"native":[]});
    Ok(
        json!({"route":{"row":"route","family":family(dest),"destination":ip_value(dest,dev),"prefix_len":r.DestinationPrefix.PrefixLength,"source_prefix":null,"table":null,"context":compartment(),"type":ty,"protocol":protocol,"metric":(r.Metric!=u32::MAX).then_some(r.Metric),"metric_kind":"route_offset","hops":[hop],"native":attrs},"source":ip_value(ip(&src)?,dev),"selected_hop":hop}),
    )
}
fn route_key(net: ipnet::IpNet, link: &Link, via: Option<IpAddr>) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid(link)?;
    let index = family_index(link, net.addr())?;
    row.DestinationPrefix.Prefix = sockaddr(net.addr(), index);
    row.DestinationPrefix.PrefixLength = net.prefix_len();
    let direct = if net.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    row.NextHop = sockaddr(via.unwrap_or(direct), index);
    Ok(row)
}
pub fn existing_route(
    net: ipnet::IpNet,
    link: &Link,
    via: Option<IpAddr>,
    metric: Option<u32>,
    modifying: bool,
) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row = route_key(net, link, via)?;
    status(unsafe { GetIpForwardEntry2(&mut row) })?;
    if metric.is_some_and(|m| m != row.Metric)
        || !matches!(row.Protocol, MIB_IPPROTO_NETMGMT | MIB_IPPROTO_NT_STATIC)
    {
        return Err(Error::conflict("Static route changed during preparation"));
    }
    if modifying && (row.ValidLifetime != u32::MAX || row.PreferredLifetime != u32::MAX) {
        return Err(Error::new(
            6,
            "unsafe_side_effect",
            "Updating this route would reset a finite lifetime",
        ));
    }
    Ok(row)
}
pub fn route_edit(
    net: ipnet::IpNet,
    l: &Link,
    via: Option<IpAddr>,
    metric: Option<u32>,
    verb: &str,
    previous: Option<&MIB_IPFORWARD_ROW2>,
) -> Result<()> {
    let mut row = route_key(net, l, via)?;
    if let Some(old) = previous {
        if verb != "add" {
            status(unsafe { GetIpForwardEntry2(&mut row) })?;
            if row.Metric != old.Metric
                || row.Protocol != old.Protocol
                || row.SitePrefixLength != old.SitePrefixLength
                || row.Publish != old.Publish
                || row.Immortal != old.Immortal
                || row.AutoconfigureAddress != old.AutoconfigureAddress
                || (verb == "replace"
                    && (row.ValidLifetime != old.ValidLifetime
                        || row.PreferredLifetime != old.PreferredLifetime))
            {
                return Err(Error::conflict(
                    "Native route attributes changed before submission",
                ));
            }
        } else {
            row.SitePrefixLength = old.SitePrefixLength;
            row.Protocol = old.Protocol;
            row.ValidLifetime = old.ValidLifetime;
            row.PreferredLifetime = old.PreferredLifetime;
            row.Publish = old.Publish;
            row.Immortal = old.Immortal;
            row.Loopback = old.Loopback;
            row.AutoconfigureAddress = old.AutoconfigureAddress;
        }
    } else {
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Loopback = false;
        row.AutoconfigureAddress = false;
        row.Publish = false;
    }
    row.Metric = metric.unwrap_or(0);
    status(unsafe {
        match verb {
            "delete" => DeleteIpForwardEntry2(&row),
            "replace" => SetIpForwardEntry2(&row),
            _ => CreateIpForwardEntry2(&row),
        }
    })
}
pub fn native_topic(t: &str) -> bool {
    matches!(t, "interface" | "address" | "route")
}
struct NotifyContext {
    tx: std::sync::mpsc::SyncSender<u8>,
    lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
unsafe fn hint(ctx: *const c_void, topic: u8) {
    // The subscription retains this allocation until cancellation completes.
    let c = unsafe { &*ctx.cast::<NotifyContext>() };
    if c.tx.try_send(topic).is_err() {
        c.lost.store(true, std::sync::atomic::Ordering::Release)
    }
}
unsafe extern "system" fn interface_hint(
    c: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { hint(c, super::LINK_HINT) }
}
unsafe extern "system" fn address_hint(
    c: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { hint(c, super::ADDRESS_HINT) }
}
unsafe extern "system" fn route_hint(
    c: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { hint(c, super::ROUTE_HINT) }
}
pub struct Subscription {
    handles: Vec<*mut c_void>,
    ctx: std::sync::Arc<NotifyContext>,
}
impl Drop for Subscription {
    fn drop(&mut self) {
        let mut active = false;
        for &handle in &self.handles {
            active |= unsafe { CancelMibChangeNotify2(handle) } != 0;
        }
        if active {
            // An unconfirmed cancellation may still call back until process exit.
            std::mem::forget(self.ctx.clone());
        }
    }
}
pub fn subscribe(
    tx: std::sync::mpsc::SyncSender<u8>,
    lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _topics: &[&str],
) -> Result<Subscription> {
    let mut s = Subscription {
        handles: vec![],
        ctx: std::sync::Arc::new(NotifyContext { tx, lost }),
    };
    let c = std::ptr::from_ref(s.ctx.as_ref()).cast();
    let mut h = ptr::null_mut();
    status(unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_hint), c, false, &mut h) })?;
    s.handles.push(h);
    status(unsafe {
        NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_hint), c, false, &mut h)
    })?;
    s.handles.push(h);
    status(unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_hint), c, false, &mut h) })?;
    s.handles.push(h);
    Ok(s)
}
