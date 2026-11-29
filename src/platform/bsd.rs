use super::{abi, bsd_sys};
use crate::{
    error::{Error, Result},
    inspect::hex,
    model::*,
};
use serde_json::{Value, json};
use std::net::IpAddr;
#[cfg(target_os = "freebsd")]
use std::ptr;
mod wire;
use wire::Request;
pub(crate) use wire::hint;
#[derive(Default)]
struct NativeRoute {
    index: u32,
    flags: u32,
    table: u32,
    metric: u32,
    family: u8,
    dst: [u8; 16],
    prefix: u8,
    via_family: u8,
    via: [u8; 16],
    ll: [u8; 32],
    llen: u8,
    permanent: u8,
    local: u8,
    proxy: u8,
    nd_state: u8,
    router: u8,
    mask: [u8; 16],
    route_kind: u8,
}
fn ip(f: u8, v: [u8; 16]) -> IpAddr {
    if f == 4 {
        [v[0], v[1], v[2], v[3]].into()
    } else {
        v.into()
    }
}
fn neighbor_row(r: NativeRoute) -> Value {
    let dev = format!("index:{}", r.index);
    json!({"row":"neighbor","dev":dev,"ip":ip_value(ip(r.family,r.dst),Some(&dev)),
        "link_address":(r.llen>0).then(||hex(&r.ll[..r.llen as usize])),"state":if r.llen==0{"incomplete"}else if r.permanent==1{"permanent"}else {match r.nd_state {1=>"incomplete",2=>"reachable",3=>"stale",4=>"delay",5=>"probe",_=>"unknown"}},
        "permanent":(r.permanent<2).then_some(r.permanent==1),"router":(r.router!=0).then_some(r.router==2),"native":[{"name":"flags","value":r.flags.to_string()},{"name":"local","value":(r.local!=0).to_string()},{"name":"proxy","value":(r.proxy!=0).to_string()}]})
}
pub fn neighbors(_: &Inventory) -> Result<Vec<Value>> {
    Ok(wire::neighbors()
        .map_err(|e| Error::io("PF_ROUTE", e))?
        .into_iter()
        .map(neighbor_row)
        .collect())
}
pub fn lookup(addr: IpAddr, l: Option<&Link>, _: &Inventory) -> Result<Value> {
    if !cfg!(target_os = "macos")
        && l.is_some()
        && !matches!(addr,IpAddr::V6(v) if v.is_unicast_link_local())
    {
        return Err(Error::unsupported(
            "PF_ROUTE cannot constrain this destination lookup to an interface",
        ));
    }
    let r = Request {
        kind: abi::RTM_GET,
        dst: addr,
        prefix: 0,
        index: l.map_or(0, |l| l.index),
        gateway: None,
        mac: None,
        table: None,
        metric: None,
        scoped: true,
    }
    .execute()?
    .ok_or_else(|| Error::invalid("Missing route lookup reply"))?;
    let table = current_table(r.table)?;
    let route = route_row(&r, table);
    Ok(json!({"selected_hop":route["hops"].get(0),"route":route,"source":null}))
}
fn op(verb: &str) -> u32 {
    match verb {
        "delete" => abi::RTM_DELETE,
        "replace" => abi::RTM_CHANGE,
        _ => abi::RTM_ADD,
    }
}
pub fn neighbor_edit(addr: IpAddr, l: &Link, mac: Option<Vec<u8>>, verb: &str) -> Result<()> {
    Request {
        kind: op(verb),
        dst: addr,
        prefix: if addr.is_ipv4() { 32 } else { 128 },
        index: l.index,
        gateway: None,
        mac: Some(mac.unwrap_or_default()),
        table: None,
        metric: None,
        scoped: true,
    }
    .execute()
    .map(|_| ())
}
pub fn route_edit(
    net: ipnet::IpNet,
    l: &Link,
    via: Option<IpAddr>,
    table: Option<u32>,
    metric: Option<u32>,
    verb: &str,
    scoped: bool,
) -> Result<()> {
    Request {
        kind: op(verb),
        dst: net.addr(),
        prefix: net.prefix_len(),
        index: l.index,
        gateway: via,
        mac: None,
        table,
        metric,
        scoped,
    }
    .execute()
    .map(|_| ())
}
#[cfg(target_os = "openbsd")]
pub fn propose(l: &Link, v4: bool, ips: &[IpAddr]) -> Result<()> {
    wire::proposal(l.index, v4, ips)
}
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub fn table_routes(table: u32) -> Result<Vec<Value>> {
    Ok(wire::routes(Some(table))
        .map_err(|e| Error::io("routing table sysctl", e))?
        .iter()
        .map(|r| route_row(r, Some(table)))
        .collect())
}
pub fn current_table(reported: u32) -> Result<Option<u32>> {
    #[cfg(target_os = "freebsd")]
    {
        let _ = reported;
        let mut fib = 0u32;
        let mut size = size_of::<u32>();
        let rc = unsafe {
            libc::sysctlbyname(
                c"net.my_fibnum".as_ptr(),
                std::ptr::from_mut(&mut fib).cast(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc < 0 {
            return Err(Error::io("current FIB", std::io::Error::last_os_error()));
        }
        if size != size_of::<u32>() {
            return Err(Error::invalid("Invalid FIB identifier"));
        }
        Ok(Some(fib))
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        Ok(cfg!(target_os = "openbsd").then_some(reported))
    }
}

pub fn process_route_table() -> Result<Option<u32>> {
    #[cfg(target_os = "openbsd")]
    {
        unsafe extern "C" {
            fn getrtable() -> libc::c_int;
        }
        let id = unsafe { getrtable() };
        Ok(Some(u32::try_from(id).map_err(|_| {
            Error::invalid("Invalid routing table identifier")
        })?))
    }
    #[cfg(not(target_os = "openbsd"))]
    current_table(0)
}

pub fn route_context(table: Option<u32>) -> String {
    table.map_or_else(
        || "current".to_owned(),
        |id| {
            format!(
                "{}:{id}",
                if cfg!(target_os = "freebsd") {
                    "fib"
                } else {
                    "rtable"
                }
            )
        },
    )
}

fn route_row(r: &NativeRoute, table: Option<u32>) -> Value {
    let addr = ip(r.family, r.dst);
    let dev = (r.index != 0).then(|| format!("index:{}", r.index));
    let via = (r.via_family != 0).then(|| ip_value(ip(r.via_family, r.via), dev.as_deref()));
    let ty = if r.flags & libc::RTF_BLACKHOLE as u32 != 0 {
        "blackhole"
    } else if r.flags & libc::RTF_REJECT as u32 != 0 {
        "unreachable"
    } else if r.route_kind == 1 {
        "local"
    } else if r.route_kind == 2 {
        "broadcast"
    } else if r.route_kind == 3 || addr.is_multicast() {
        "multicast"
    } else {
        "unicast"
    };
    let hops = if matches!(ty, "unreachable" | "blackhole") {
        vec![]
    } else {
        vec![json!({"dev":dev,"via":via,"weight":null,"native":[]})]
    };
    let mut attrs = vec![json!({"name":"flags","value":r.flags.to_string()})];
    if r.prefix == 255 {
        attrs.push(json!({"name":"netmask","value":ip(r.family, r.mask).to_string()}));
    }
    let context = route_context(table);
    json!({"row":"route","context":context,"family":family(addr),"destination":ip_value(addr,dev.as_deref()),"prefix_len":(r.prefix!=255).then_some(r.prefix),
            "source_prefix":null,"table":table,"type":ty,"protocol":(r.flags&libc::RTF_STATIC as u32!=0).then_some("static"),"metric":cfg!(target_os="openbsd").then_some(r.metric),"metric_kind":cfg!(target_os="openbsd").then_some("priority"),"hops":hops,"native":attrs})
}

pub fn native_routes() -> Result<Vec<Value>> {
    Ok(wire::routes(None)
        .map_err(|e| Error::io("routing table sysctl", e))?
        .iter()
        .map(|r| route_row(r, cfg!(target_os = "openbsd").then_some(r.table)))
        .collect())
}
pub fn is_scoped(row: &Value) -> bool {
    #[cfg(target_os = "macos")]
    {
        row["native"].as_array().is_some_and(|attrs| {
            attrs.iter().any(|a| {
                a["name"] == "flags"
                    && a["value"]
                        .as_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .is_some_and(|flags| flags & libc::RTF_IFSCOPE as u32 != 0)
            })
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = row;
        false
    }
}
