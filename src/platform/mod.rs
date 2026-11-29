#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(all(unix, not(target_os = "linux")))]
mod bsd;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(all(unix, not(target_os = "linux")))]
pub use bsd::*;
#[cfg(unix)]
mod notify;
#[cfg(unix)]
pub use notify::*;
#[cfg(all(unix, not(target_os = "linux")))]
mod udp;
#[cfg(all(unix, not(target_os = "linux")))]
pub use udp::udp_peers;

#[cfg(unix)]
pub use unix::inventory as interface_inventory;

pub fn stats_inventory() -> crate::error::Result<crate::model::Inventory> {
    #[cfg(windows)]
    return windows::link_inventory(true, false);
    #[cfg(unix)]
    return inventory(true);
}

pub const LINK_HINT: u8 = 1;
pub const ADDRESS_HINT: u8 = 2;
pub const ROUTE_HINT: u8 = 4;
pub const NEIGHBOR_HINT: u8 = 8;
pub const DNS_HINT: u8 = 16;

pub fn topic_mask(topic: &str) -> u8 {
    match topic {
        "interface" => LINK_HINT,
        "address" => ADDRESS_HINT,
        "route" => ROUTE_HINT,
        "neighbor" => NEIGHBOR_HINT,
        "dns" => DNS_HINT,
        _ => 0,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
#[path = "bsd/abi.rs"]
pub(crate) mod abi;
#[cfg(all(unix, not(target_os = "linux")))]
#[path = "bsd/sys.rs"]
pub(crate) mod bsd_sys;

#[cfg(target_os = "macos")]
mod dns_watch;
