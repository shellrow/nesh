#[cfg(target_os = "macos")]
use super::dns_watch::DnsWatch;
use crate::error::{Error, Result};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
};
pub fn native_topic(t: &str) -> bool {
    matches!(t, "address" | "interface" | "route" | "neighbor")
        || (cfg!(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "openbsd"
        )) && t == "dns")
}
pub struct Subscription {
    #[cfg(target_os = "macos")]
    _dns: Option<DnsWatch>,
    #[cfg(target_os = "linux")]
    resolver_thread: Option<std::thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
#[cfg(target_os = "linux")]
impl Subscription {
    pub fn has_resolver(&self) -> bool {
        self.resolver_thread.is_some()
    }
}
impl Subscription {
    pub fn needs_reconnect(&self, _check_dns: bool) -> bool {
        #[cfg(target_os = "linux")]
        if self
            .resolver_thread
            .as_ref()
            .is_some_and(|t| t.is_finished())
            || (_check_dns
                && self.resolver_thread.is_none()
                && std::path::Path::new("/run/dbus/system_bus_socket").exists())
        {
            return true;
        }
        self.thread.as_ref().is_some_and(|t| t.is_finished())
    }
}
impl Drop for Subscription {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Some(t) = self.resolver_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
pub fn subscribe(
    tx: SyncSender<u8>,
    lost: Arc<AtomicBool>,
    _topics: &[&str],
) -> Result<Subscription> {
    #[cfg(target_os = "linux")]
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let raw = std::os::fd::IntoRawFd::into_raw_fd(
        super::bsd_sys::socket(libc::PF_ROUTE, libc::SOCK_RAW)
            .map_err(|e| Error::io("routing notifications", e))?,
    );
    if raw < 0 {
        return Err(Error::io(
            "routing notifications",
            io::Error::last_os_error(),
        ));
    }
    // The socket is owned exclusively by this worker and closed on all exits.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "linux")]
    {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 1 | 4 | 0x10 | 0x40 | 0x100 | 0x400;
        if _topics.contains(&"route") {
            addr.nl_groups |= 1 << (libc::RTNLGRP_NEXTHOP - 1);
        }
        if unsafe {
            libc::bind(
                raw,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        } < 0
        {
            return Err(Error::io("rtnetlink multicast", io::Error::last_os_error()));
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let shutdown = stop.clone();
    #[cfg(target_os = "macos")]
    let dns = _topics
        .contains(&"dns")
        .then(|| DnsWatch::start(tx.clone(), lost.clone()))
        .transpose()?;
    #[cfg(target_os = "linux")]
    let resolver_thread = if _topics.contains(&"dns") {
        crate::dns::subscribe_linux(tx.clone(), lost.clone(), stop.clone())?
    } else {
        None
    };
    let thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        while !shutdown.load(Ordering::Acquire) {
            let ready = unsafe { libc::poll(&mut p, 1, 100) };
            if ready <= 0 {
                if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    lost.store(true, Ordering::Release);
                    break;
                }
                continue;
            }
            if p.revents & (libc::POLLHUP | libc::POLLNVAL) != 0 {
                lost.store(true, Ordering::Release);
                break;
            }
            let n = unsafe { libc::recv(p.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                let err = io::Error::last_os_error();
                if n < 0 && err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                lost.store(true, Ordering::Release);
                if n < 0 && err.raw_os_error() == Some(libc::ENOBUFS) {
                    continue;
                }
                break;
            }
            let mask = if n as usize >= buf.len() {
                None
            } else {
                message_topics(&buf[..n as usize])
            };
            match mask {
                Some(0) => {}
                Some(mask) if tx.try_send(mask).is_ok() => {}
                _ => lost.store(true, Ordering::Release),
            }
        }
    });
    Ok(Subscription {
        #[cfg(target_os = "linux")]
        resolver_thread,
        #[cfg(target_os = "macos")]
        _dns: dns,
        stop,
        thread: Some(thread),
    })
}

#[cfg(not(target_os = "linux"))]
fn message_topics(bytes: &[u8]) -> Option<u8> {
    super::bsd::hint(bytes)
}

#[cfg(target_os = "linux")]
fn message_topics(mut bytes: &[u8]) -> Option<u8> {
    let mut mask = 0;
    while !bytes.is_empty() {
        let header = bytes.get(..16)?;
        let len = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
        if len < 16 || len > bytes.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        mask |= match kind {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => super::LINK_HINT,
            libc::RTM_NEWADDR | libc::RTM_DELADDR => super::ADDRESS_HINT,
            // RTM_NEWNEXTHOP and RTM_DELNEXTHOP can change a referenced group
            // without issuing a new route message.
            libc::RTM_NEWROUTE | libc::RTM_DELROUTE | 104 | 105 => super::ROUTE_HINT,
            libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => super::NEIGHBOR_HINT,
            2 | 4 => return None, // NLMSG_ERROR and NLMSG_OVERRUN
            _ => 0,
        };
        if len == bytes.len() {
            break;
        }
        bytes = bytes.get(len.next_multiple_of(4)..)?;
    }
    Some(mask)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn message(kind: u16) -> Vec<u8> {
        let mut bytes = vec![0; 16];
        bytes[..4].copy_from_slice(&16u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes
    }

    #[test]
    fn netlink_hints_combine_and_preserve_loss() {
        let mut hints = message(libc::RTM_NEWLINK);
        hints.extend(message(104));
        assert_eq!(
            message_topics(&hints),
            Some(super::super::LINK_HINT | super::super::ROUTE_HINT)
        );
        for length in 1..16 {
            assert!(message_topics(&hints[..length]).is_none());
            assert!(message_topics(&hints[..16 + length]).is_none());
        }
        hints.extend(message(4));
        assert_eq!(message_topics(&hints), None);
        for n in [0u32, 1, 15, u32::MAX] {
            hints[..4].copy_from_slice(&n.to_ne_bytes());
            assert_eq!(message_topics(&hints), None);
        }
    }
}
