use super::abi::*;
use crate::model::{Assignment, Link, Stats};
use std::{
    ffi::{CStr, CString},
    io,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    ptr,
};

pub(super) fn errno(n: i32) -> io::Error {
    io::Error::from_raw_os_error(n)
}
pub(super) fn checked(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub(crate) fn socket(domain: i32, kind: i32) -> io::Result<OwnedFd> {
    #[cfg(not(target_os = "macos"))]
    let kind = kind | libc::SOCK_CLOEXEC;
    let raw = unsafe { libc::socket(domain, kind, 0) };
    checked(raw)?;
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "macos")]
    checked(unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(fd)
}
pub(super) fn ioctl(fd: &OwnedFd, cmd: u32, buf: &mut [u8]) -> io::Result<()> {
    checked(unsafe { libc::ioctl(fd.as_raw_fd(), cmd as _, buf.as_mut_ptr()) })
}
pub(super) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}
pub(super) fn family(ip: IpAddr) -> i32 {
    if ip.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    }
}
pub(super) fn sockaddr(ip: IpAddr, index: u32, embedded: bool) -> Vec<u8> {
    let v4 = ip.is_ipv4();
    let mut b = vec![
        0;
        if v4 {
            size_of::<libc::sockaddr_in>()
        } else {
            size_of::<libc::sockaddr_in6>()
        }
    ];
    b[0] = b.len() as u8;
    b[1] = family(ip) as u8;
    let offset = if v4 { 4 } else { 8 };
    let addr = ip_bytes(ip);
    b[offset..offset + addr.len()].copy_from_slice(&addr);
    if matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local()) {
        if embedded {
            b[10..12].copy_from_slice(&(index as u16).to_be_bytes());
        } else {
            b[24..28].copy_from_slice(&index.to_ne_bytes());
        }
    }
    b
}
pub(super) fn read_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    if family == libc::AF_INET as u8 {
        Some(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?.into())
    } else if family == libc::AF_INET6 as u8 {
        let mut ip = <[u8; 16]>::try_from(bytes.get(8..24)?).ok()?;
        if ip[0] == 0xfe && ip[1] & 0xc0 == 0x80 {
            ip[2..4].fill(0);
        }
        Some(ip.into())
    } else {
        None
    }
}
pub(super) fn prefix(mask: &[u8]) -> Option<u8> {
    let ones = mask.iter().map(|b| b.count_ones()).sum::<u32>() as u8;
    mask.iter()
        .enumerate()
        .all(|(i, &b)| b == mask_byte(ones, i))
        .then_some(ones)
}
fn mask_byte(bits: u8, i: usize) -> u8 {
    let used = (bits as usize).saturating_sub(i * 8).min(8);
    (0xff00u16 >> used) as u8
}
pub(super) fn mask_ip(ip: IpAddr, bits: u8) -> IpAddr {
    if ip.is_ipv4() {
        IpAddr::from(std::array::from_fn::<_, 4, _>(|i| mask_byte(bits, i)))
    } else {
        IpAddr::from(std::array::from_fn::<_, 16, _>(|i| mask_byte(bits, i)))
    }
}
fn put(buf: &mut [u8], field: Field, bytes: &[u8]) {
    assert!(bytes.len() <= field.1);
    buf[field.0..field.0 + bytes.len()].copy_from_slice(bytes);
}
fn named(link: &Link, size: usize) -> io::Result<Vec<u8>> {
    let name = CString::new(link.raw_name.as_bytes()).map_err(|_| errno(libc::EINVAL))?;
    let bytes = name.as_bytes_with_nul();
    if bytes.len() > libc::IFNAMSIZ || unsafe { libc::if_nametoindex(name.as_ptr()) } != link.index
    {
        return Err(errno(libc::ENXIO));
    }
    let mut req = vec![0; size];
    req[..bytes.len()].copy_from_slice(bytes);
    Ok(req)
}
pub(crate) fn set_field(link: &Link, field: &str, v: u32) -> crate::error::Result<()> {
    let run = || {
        let mut req = named(link, IFREQ_SIZE)?;
        let fd = socket(libc::AF_INET, libc::SOCK_DGRAM)?;
        let cmd = if field == "admin" {
            ioctl(&fd, SIOCGIFFLAGS, &mut req)?;
            let flags = IFREQ_IFR_FLAGS.read(&req);
            let up = libc::IFF_UP as u64;
            IFREQ_IFR_FLAGS.write(&mut req, if v == 0 { flags & !up } else { flags | up });
            SIOCSIFFLAGS
        } else {
            if v > i32::MAX as u32 {
                return Err(errno(libc::EINVAL));
            }
            IFREQ_IFR_MTU.write(&mut req, v.into());
            SIOCSIFMTU
        };
        ioctl(&fd, cmd, &mut req)
    };
    run().map_err(|e| crate::error::Error::io("interface ioctl", e))
}
pub(crate) fn address_edit(
    link: &Link,
    net: ipnet::IpNet,
    peer: Option<IpAddr>,
    add: bool,
) -> crate::error::Result<()> {
    let run = || {
        let ip = net.addr();
        let (size, addr, cmd) = match (ip.is_ipv4(), add) {
            (true, true) => (ALIAS_SIZE, ALIAS_IFRA_ADDR, SIOCAIFADDR),
            (true, false) => (IFREQ_SIZE, IFREQ_IFR_ADDR, SIOCDIFADDR),
            (false, true) => (ALIAS6_SIZE, ALIAS6_IFRA_ADDR, SIOCAIFADDR_IN6),
            (false, false) => (IFREQ6_SIZE, IFREQ6_IFR_ADDR, SIOCDIFADDR_IN6),
        };
        let mut req = named(link, size)?;
        put(&mut req, addr, &sockaddr(ip, link.index, false));
        if add {
            let (mask, dst) = if ip.is_ipv4() {
                (ALIAS_IFRA_MASK, ALIAS_IFRA_BROADADDR)
            } else {
                ALIAS6_IA6T_VLTIME.write(&mut req, u32::MAX.into());
                ALIAS6_IA6T_PLTIME.write(&mut req, u32::MAX.into());
                (ALIAS6_IFRA_PREFIXMASK, ALIAS6_IFRA_DSTADDR)
            };
            put(
                &mut req,
                mask,
                &sockaddr(mask_ip(ip, net.prefix_len()), 0, false),
            );
            if let Some(p) = peer {
                put(&mut req, dst, &sockaddr(p, link.index, false));
            }
        }
        ioctl(&socket(family(ip), libc::SOCK_DGRAM)?, cmd, &mut req)
    };
    run().map_err(|e| crate::error::Error::io("address ioctl", e))
}
pub(crate) fn address_info(link: &Link, a: &mut Assignment) {
    if a.ip.is_ipv4() {
        return;
    }
    let (Ok(fd), Ok(mut flags)) = (
        socket(libc::AF_INET6, libc::SOCK_DGRAM),
        named(link, IFREQ6_SIZE),
    ) else {
        return;
    };
    put(
        &mut flags,
        IFREQ6_IFR_ADDR,
        &sockaddr(a.ip, link.index, false),
    );
    let mut life = flags.clone();
    if ioctl(&fd, SIOCGIFAFLAG_IN6, &mut flags).is_ok() {
        let f = IFREQ6_IFRU_FLAGS6.read(&flags) as u32;
        a.state = if f & IN6_IFF_DUPLICATED != 0 {
            "duplicate"
        } else if f & IN6_IFF_TENTATIVE != 0 {
            "tentative"
        } else if f & IN6_IFF_DEPRECATED != 0 {
            "deprecated"
        } else {
            "preferred"
        };
        a.temporary = Some(f & IN6_IFF_TEMPORARY != 0);
        if f & IN6_IFF_AUTOCONF != 0 {
            a.origin = "router_advertisement";
        } else if matches!(a.ip,IpAddr::V6(v) if v.is_unicast_link_local()) {
            a.origin = "link_local";
        }
    }
    if ioctl(&fd, SIOCGIFALIFETIME_IN6, &mut life).is_ok() {
        let lifetime = |n: u64| {
            if n == u64::from(u32::MAX) {
                "infinite".into()
            } else {
                n.to_string()
            }
        };
        a.preferred = Some(lifetime(IFREQ6_IA6T_PLTIME.read(&life)));
        a.valid = Some(lifetime(IFREQ6_IA6T_VLTIME.read(&life)));
    }
}
// The caller holds the getifaddrs allocation for this observation.
pub(crate) unsafe fn assignment(ifa: &libc::ifaddrs, index: u32) -> Option<Assignment> {
    let view = |p: *const libc::sockaddr| {
        if p.is_null() {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(p.cast::<u8>(), usize::from((*p).sa_len)) })
        }
    };
    let sa = view(ifa.ifa_addr)?;
    let f = *sa.get(1)?;
    let ip = read_ip(f, sa)?;
    let prefix = view(ifa.ifa_netmask).and_then(|b| {
        let mut mask = [0u8; 16];
        let (start, len) = if ip.is_ipv4() { (4, 4) } else { (8, 16) };
        let bytes = b.get(start..).unwrap_or_default();
        let n = len.min(bytes.len());
        mask[..n].copy_from_slice(&bytes[..n]);
        prefix(&mask[..len])
    });
    let peer = (ifa.ifa_flags & libc::IFF_POINTOPOINT as u32 != 0)
        .then(|| view(ifa.ifa_dstaddr))
        .flatten()
        .and_then(|b| (*b.get(1)? == f).then(|| read_ip(f, b)).flatten());
    Some(Assignment {
        index,
        ip,
        prefix,
        peer,
        origin: "unknown",
        state: "unknown",
        temporary: None,
        preferred: None,
        valid: None,
    })
}
#[cfg(target_os = "macos")]
pub(crate) fn stats(index: u32, name: &CStr, _ifa: &libc::ifaddrs) -> io::Result<Option<Stats>> {
    let mut row: libc::ifmibdata = unsafe { std::mem::zeroed() };
    let mut size = size_of_val(&row);
    let mut mib = [
        libc::CTL_NET,
        libc::PF_LINK,
        0,
        libc::IFMIB_IFDATA,
        index as i32,
        libc::IFDATA_GENERAL,
    ];
    checked(unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            ptr::from_mut(&mut row).cast(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    })?;
    if size != size_of_val(&row)
        || !row
            .ifmd_name
            .iter()
            .map(|c| *c as u8)
            .take_while(|&b| b != 0)
            .eq(name.to_bytes().iter().copied())
    {
        return Err(errno(libc::ENXIO));
    }
    let d = row.ifmd_data;
    Ok(Some(Stats {
        values: [
            d.ifi_ibytes,
            d.ifi_obytes,
            d.ifi_ipackets,
            d.ifi_opackets,
            d.ifi_ierrors,
            d.ifi_oerrors,
            d.ifi_iqdrops,
            row.ifmd_snd_drops.into(),
        ]
        .map(Some),
        widths: [64, 64, 64, 64, 64, 64, 64, 32],
        source: "IFMIB_IFDATA/IFDATA_GENERAL",
    }))
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn stats(_: u32, _: &CStr, ifa: &libc::ifaddrs) -> io::Result<Option<Stats>> {
    if ifa.ifa_data.is_null() {
        return Ok(None);
    }
    let data = unsafe { std::slice::from_raw_parts(ifa.ifa_data.cast::<u8>(), DATA_SIZE) };
    let fields = [
        DATA_IFI_IBYTES,
        DATA_IFI_OBYTES,
        DATA_IFI_IPACKETS,
        DATA_IFI_OPACKETS,
        DATA_IFI_IERRORS,
        DATA_IFI_OERRORS,
        DATA_IFI_IQDROPS,
    ];
    let mut values = [None; 8];
    let mut widths = [0; 8];
    for (i, f) in fields.into_iter().enumerate() {
        values[i] = Some(f.read(data));
        widths[i] = (f.1 * 8) as u8;
    }
    #[cfg(not(target_os = "netbsd"))]
    {
        values[7] = Some(DATA_IFI_OQDROPS.read(data));
        widths[7] = (DATA_IFI_OQDROPS.1 * 8) as u8;
    }
    Ok(Some(Stats {
        values,
        widths,
        source: "if_data",
    }))
}

pub(super) fn dump(
    mut query: impl FnMut(*mut libc::c_void, &mut usize) -> i32,
) -> io::Result<Vec<u8>> {
    for _ in 0..4 {
        let mut size = 0;
        checked(query(ptr::null_mut(), &mut size))?;
        if size == 0 {
            return Ok(Vec::new());
        }
        if size > 64 * 1024 * 1024 {
            return Err(errno(libc::EOVERFLOW));
        }
        let mut buf = vec![0; size];
        match checked(query(buf.as_mut_ptr().cast(), &mut size)) {
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => continue,
            result => result?,
        }
        if size > buf.len() {
            continue;
        }
        buf.truncate(size);
        return Ok(buf);
    }
    Err(errno(libc::ENOMEM))
}
