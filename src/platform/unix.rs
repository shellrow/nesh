#[cfg(not(target_os = "linux"))]
pub(crate) use super::bsd_sys::{address_edit, set_field};
use crate::{
    error::{Error, Result},
    model::*,
};
use std::{
    collections::BTreeMap,
    ffi::{CStr, OsString},
    io,
    os::unix::ffi::OsStringExt,
};

struct IfAddrs(*mut libc::ifaddrs);
impl Drop for IfAddrs {
    fn drop(&mut self) {
        unsafe { libc::freeifaddrs(self.0) }
    }
}
#[cfg(any(target_os = "openbsd", target_os = "freebsd", target_os = "netbsd"))]
pub fn status(provider: &'static str, rc: i32) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::io(provider, io::Error::from_raw_os_error(rc)))
    }
}
pub fn inventory(with_stats: bool) -> Result<Inventory> {
    // A link can disappear between getifaddrs and its per-interface ioctls.
    // Discard the entire partial inventory and restart with fresh identities.
    let mut result = inventory_once(with_stats);
    for _ in 0..2 {
        if !result.as_ref().is_err_and(|error| {
            matches!(
                error.native,
                Some(libc::ENXIO | libc::ENODEV | libc::EAGAIN | libc::EINTR)
            )
        }) {
            break;
        }
        std::thread::yield_now();
        result = inventory_once(with_stats);
    }
    result
}
fn inventory_once(with_stats: bool) -> Result<Inventory> {
    let mut first = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } < 0 {
        return Err(Error::io("getifaddrs", io::Error::last_os_error()));
    }
    let list = IfAddrs(first);
    let mut names = BTreeMap::new();
    let mut inv = Inventory::default();
    let mut cursor = list.0;
    while let Some(ifa) = unsafe { cursor.as_ref() } {
        cursor = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(Error::io(
                "getifaddrs",
                io::Error::from_raw_os_error(libc::ENXIO),
            ));
        }
        names
            .entry(index)
            .or_insert_with(|| (OsString::from_vec(name.to_bytes().to_vec()), ifa.ifa_flags));
        #[cfg(not(target_os = "linux"))]
        if let Some(a) = unsafe { super::bsd_sys::assignment(ifa, index) } {
            inv.addresses.push(a);
        }
        #[cfg(not(target_os = "linux"))]
        if with_stats
            && !ifa.ifa_addr.is_null()
            && unsafe { (*ifa.ifa_addr).sa_family as i32 } == libc::AF_LINK
            && let Some(s) =
                super::bsd_sys::stats(index, name, ifa).map_err(|e| Error::io("getifaddrs", e))?
        {
            inv.stats.insert(index, s);
        }
    }
    drop(list);
    let mut meta: BTreeMap<_, _> = netdev::get_interfaces()
        .into_iter()
        .map(|i| (i.index, i))
        .collect();
    for (index, (raw_name, flags)) in names {
        let i = meta
            .remove(&index)
            .filter(|i| raw_name.to_string_lossy() == i.name);
        let set = |f: i32| flags & f as u32 != 0;
        let loopback = set(libc::IFF_LOOPBACK);
        let p2p = set(libc::IFF_POINTOPOINT);
        let kind = if loopback {
            "loopback"
        } else if p2p {
            "point_to_point"
        } else {
            match i.as_ref().map(|i| i.if_type) {
                Some(netdev::prelude::InterfaceType::Ethernet) => "ethernet",
                Some(netdev::prelude::InterfaceType::Wireless80211) => "wifi",
                _ => "unknown",
            }
        };
        let native_flags = [
            (libc::IFF_UP, "UP"),
            (libc::IFF_RUNNING, "RUNNING"),
            (libc::IFF_LOOPBACK, "LOOPBACK"),
            (libc::IFF_POINTOPOINT, "POINTOPOINT"),
            (libc::IFF_BROADCAST, "BROADCAST"),
            (libc::IFF_MULTICAST, "MULTICAST"),
        ];
        let name = display_name(&raw_name);
        let oper = match i.as_ref().map(|m| m.oper_state.as_str()) {
            Some("lowerlayerdown") => "lower_layer_down",
            Some("notpresent") => "not_present",
            Some(s) => s,
            None => "unknown",
        };
        let link = Link {
            row: "interface",
            dev: format!("index:{index}"),
            index,
            index_v4: None,
            index_v6: None,
            name,
            raw_name,
            kind: kind.into(),
            description: i
                .as_ref()
                .and_then(|i| i.description.clone().or_else(|| i.friendly_name.clone())),
            oper: oper.into(),
            admin: if set(libc::IFF_UP) { "up" } else { "down" }.into(),
            mtu: i.as_ref().and_then(|m| m.mtu),
            mtu_v4: None,
            mtu_v6: None,
            link_address: i
                .as_ref()
                .and_then(|m| m.mac_addr)
                .map(|a| a.to_string())
                .filter(|s| s != "00:00:00:00:00:00"),
            flags: native_flags
                .into_iter()
                .filter(|(f, _)| set(*f))
                .map(|(_, s)| s.into())
                .collect(),
        };
        #[cfg(not(target_os = "linux"))]
        for a in inv.addresses.iter_mut().filter(|a| a.index == index) {
            super::bsd_sys::address_info(&link, a);
        }
        if let Some(i) = i {
            inv.metadata.insert(index, i);
        }
        inv.links.insert(index, link);
    }
    #[cfg(target_os = "linux")]
    {
        inv.addresses = super::linux::addresses()?;
        if with_stats {
            super::linux::stats(&mut inv)?;
        }
    }
    inv.addresses
        .sort_by_key(|a| (a.index, a.ip, a.prefix, a.peer));
    Ok(inv)
}
#[cfg(target_os = "macos")]
pub fn address_writer(index: u32) -> Result<std::fs::File> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};

    // One byte per interface. The kernel releases the record lock on process exit.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/var/run/nesh-address.lock")
        .map_err(|e| Error::io("address lock", e))?;
    let lock = libc::flock {
        l_start: i64::from(index),
        l_len: 1,
        l_pid: 0,
        l_type: libc::F_WRLCK,
        l_whence: libc::SEEK_SET as i16,
    };
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) } < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::EAGAIN | libc::EACCES) => {
                Error::conflict("Another address change is in progress on this interface")
            }
            _ => Error::io("address lock", err),
        });
    }
    Ok(file)
}
#[cfg(target_os = "linux")]
pub use super::linux::{address_edit, set_field};
