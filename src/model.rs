use crate::error::{Error, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    net::IpAddr,
};

pub fn now() -> String {
    let t = time::UtcDateTime::now();
    format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        t.date(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}
pub fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ipv4" } else { "ipv6" }
}
pub fn ip_value(ip: IpAddr, dev: Option<&str>) -> Value {
    json!({"family":family(ip),"address":ip.to_string(),"zone":dev.filter(|_|matches!(ip,IpAddr::V6(a) if a.is_unicast_link_local()))})
}
pub fn issue(code: &str, path: &str, reason: &str) -> Value {
    json!({"code":code,"path":path,"reason":reason})
}
pub fn display_name(s: &OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut out = String::new();
        for chunk in s.as_bytes().utf8_chunks() {
            out.push_str(&chunk.valid().replace('\\', "\\\\"));
            for b in chunk.invalid() {
                out.push_str(&format!("\\x{b:02x}"))
            }
        }
        out
    }
    #[cfg(windows)]
    {
        s.to_string_lossy().into_owned()
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Link {
    #[serde(skip)]
    pub raw_name: OsString,
    pub row: &'static str,
    pub dev: String,
    pub index: u32,
    pub index_v4: Option<u32>,
    pub index_v6: Option<u32>,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub admin: String,
    pub oper: String,
    pub mtu: Option<u32>,
    pub mtu_v4: Option<u32>,
    pub mtu_v6: Option<u32>,
    pub link_address: Option<String>,
    pub flags: Vec<String>,
}
impl Link {
    pub fn same_identity(&self, other: &Self) -> bool {
        self.dev == other.dev
            && self.raw_name == other.raw_name
            && self.link_address == other.link_address
            && self.kind == other.kind
    }
}
#[derive(Clone, Debug)]
pub struct Assignment {
    pub index: u32,
    pub ip: IpAddr,
    pub prefix: Option<u8>,
    pub peer: Option<IpAddr>,
    pub origin: &'static str,
    pub state: &'static str,
    pub temporary: Option<bool>,
    pub preferred: Option<String>,
    pub valid: Option<String>,
}
impl Assignment {
    pub fn row(&self, dev: &str) -> Value {
        json!({"row":"address","dev":dev,"local":ip_value(self.ip,Some(dev)),"prefix_len":self.prefix,
            "peer":self.peer.map(|a|ip_value(a,Some(dev))),"origin":self.origin,"state":self.state,
            "temporary":self.temporary,"preferred_lifetime_s":self.preferred,"valid_lifetime_s":self.valid})
    }
}
pub const COUNTERS: [&str; 8] = [
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_drops",
    "tx_drops",
];
#[derive(Clone, Debug)]
pub struct Stats {
    pub values: [Option<u64>; 8],
    pub widths: [u8; 8],
    pub source: &'static str,
}
impl Stats {
    pub fn row(&self, dev: &str, t: &str) -> Value {
        let mut counters = json!({});
        let mut widths = json!({});
        for ((id, value), width) in COUNTERS.iter().zip(self.values).zip(self.widths) {
            counters[*id] = json!(value.map(|v| v.to_string()));
            if value.is_some() {
                widths[*id] = json!(width)
            }
        }
        json!({"row":"stats","dev":dev,"sampled_at":t,"counters":counters,"widths":widths,"source":self.source})
    }
}
#[derive(Default)]
pub struct Inventory {
    #[cfg(windows)]
    pub ip_interfaces: BTreeMap<(u32, bool), (u32, u32)>,
    pub links: BTreeMap<u32, Link>,
    pub metadata: BTreeMap<u32, netdev::Interface>,
    pub addresses: Vec<Assignment>,
    pub stats: BTreeMap<u32, Stats>,
}
#[cfg(windows)]
fn name_matches(a: &OsStr, b: &OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    let a: Vec<_> = a.encode_wide().collect();
    let b: Vec<_> = b.encode_wide().collect();
    let (Ok(na), Ok(nb)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    unsafe { CompareStringOrdinal(a.as_ptr(), na, b.as_ptr(), nb, 1) == CSTR_EQUAL }
}
#[cfg(unix)]
fn name_matches(a: &OsStr, b: &OsStr) -> bool {
    a == b
}
impl Inventory {
    #[cfg(windows)]
    pub fn ip_link(&self, index: u32, addr: IpAddr) -> Option<&Link> {
        let (link_index, _) = self.ip_interfaces.get(&(index, addr.is_ipv4()))?;
        self.links.get(link_index)
    }

    pub fn resolve(&self, selector: &OsStr, v4: Option<bool>) -> Result<&Link> {
        let mut candidates = vec![];
        let bytes = selector.as_encoded_bytes();
        let index = if bytes.starts_with(b"index:") {
            let n = selector
                .to_str()
                .map(|s| &s[6..])
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| Error::usage("Invalid interface index"))?;
            Some(n)
        } else {
            None
        };
        for l in self.links.values() {
            let matched = if let Some(idx) = index {
                if cfg!(windows) {
                    match v4 {
                        Some(true) => l.index_v4 == Some(idx),
                        Some(false) => l.index_v6 == Some(idx),
                        None => l.index_v4 == Some(idx) || l.index_v6 == Some(idx),
                    }
                } else {
                    l.index == idx
                }
            } else if let Some(raw) = bytes.strip_prefix(b"name:") {
                // The ASCII prefix ends at an encoding boundary in the original OS string.
                let name = unsafe { OsStr::from_encoded_bytes_unchecked(raw) };
                name_matches(name, &l.raw_name)
            } else if cfg!(windows) && bytes.starts_with(b"guid:") {
                selector.to_str().is_some_and(|s| {
                    let guid = s[5..]
                        .strip_prefix('{')
                        .and_then(|v| v.strip_suffix('}'))
                        .unwrap_or(&s[5..]);
                    l.dev[5..].eq_ignore_ascii_case(guid)
                })
            } else {
                name_matches(selector, &l.raw_name)
            };
            if matched {
                candidates.push(l)
            }
        }
        match candidates.as_slice() {
            [l] => Ok(l),
            [] => Err(Error::missing(format!(
                "Interface {:?} was not found",
                display_name(selector)
            ))),
            _ => {
                let mut e = Error::new(
                    6,
                    "ambiguous_target",
                    "Selector matches multiple interfaces",
                );
                e.candidates = candidates.iter().map(|i| i.dev.clone()).collect();
                Err(e)
            }
        }
    }
    pub fn addresses_for(&self, link: &Link) -> std::slice::Iter<'_, Assignment> {
        // Both platform inventories sort assignments by link index before returning.
        let start = self.addresses.partition_point(|a| a.index < link.index);
        let rows = &self.addresses[start..];
        rows[..rows.partition_point(|a| a.index == link.index)].iter()
    }
}
pub struct Payload {
    pub kind: &'static str,
    pub data: Value,
    pub issues: Vec<Value>,
}
impl Payload {
    pub fn list(items: Vec<Value>) -> Self {
        Self {
            kind: "list",
            data: Value::Object(
                [("items".into(), Value::Array(items))]
                    .into_iter()
                    .collect(),
            ),
            issues: vec![],
        }
    }
}
