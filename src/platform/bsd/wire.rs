use super::{NativeRoute, abi::*, bsd_sys::*};
use crate::platform::{ADDRESS_HINT, DNS_HINT, LINK_HINT, NEIGHBOR_HINT, ROUTE_HINT};
use std::{
    io,
    net::IpAddr,
    os::fd::AsRawFd,
    ptr,
    time::{Duration, Instant},
};

fn rounded(n: usize) -> usize {
    let alignment = if cfg!(target_os = "macos") {
        4
    } else if cfg!(target_os = "netbsd") {
        8
    } else {
        size_of::<libc::c_long>()
    };
    n.max(1).next_multiple_of(alignment)
}
fn proto() -> io::Error {
    errno(libc::EPROTO)
}
fn octets(ip: IpAddr) -> [u8; 16] {
    let mut bytes = [0; 16];
    let addr = ip_bytes(ip);
    bytes[..addr.len()].copy_from_slice(&addr);
    bytes
}
fn decode(buf: &[u8]) -> io::Result<Option<NativeRoute>> {
    if buf.len() < ROUTE_SIZE
        || ROUTE_RTM_VERSION.read(buf) != u64::from(RTM_VERSION)
        || ROUTE_RTM_MSGLEN.read(buf) != buf.len() as u64
    {
        return Err(proto());
    }
    let mut offset = ROUTE_SIZE;
    let mut r = NativeRoute::default();
    #[cfg(target_os = "openbsd")]
    {
        offset = ROUTE_RTM_HDRLEN.read(buf) as usize;
        if !(ROUTE_SIZE..=buf.len()).contains(&offset) {
            return Err(proto());
        }
        r.table = ROUTE_RTM_TABLEID.read(buf) as u32;
        r.metric = ROUTE_RTM_PRIORITY.read(buf) as u32;
    }
    let bits = ROUTE_RTM_ADDRS.read(buf);
    let mut addrs = [&[][..]; RTAX_MAX as usize];
    for (i, sa) in addrs.iter_mut().enumerate() {
        if bits & (1 << i) == 0 {
            continue;
        }
        let tail = buf.get(offset..).ok_or_else(proto)?;
        if tail.len() < 2 {
            return Err(proto());
        }
        let n = tail[0] as usize;
        if n > size_of::<libc::sockaddr_storage>() {
            return Err(proto());
        }
        *sa = tail.get(..n).ok_or_else(proto)?;
        offset += if n == tail.len() { n } else { rounded(n) };
        if offset > buf.len() {
            return Err(proto());
        }
    }
    let ip = |sa: &[u8]| read_ip(*sa.get(1)?, sa);
    let Some(dst) = ip(addrs[RTAX_DST as usize]) else {
        return Ok(None);
    };
    r.index = ROUTE_RTM_INDEX.read(buf) as u32;
    r.flags = ROUTE_RTM_FLAGS.read(buf) as u32;
    r.family = if dst.is_ipv4() { 4 } else { 6 };
    r.dst = octets(dst);
    if r.flags & RTF_GATEWAY != 0
        && let Some(v) = ip(addrs[RTAX_GATEWAY as usize])
    {
        r.via_family = if v.is_ipv4() { 4 } else { 6 };
        r.via = octets(v);
    }
    let len = if dst.is_ipv4() { 4 } else { 16 };
    r.prefix = if r.flags & RTF_HOST != 0 || bits & u64::from(RTA_NETMASK) == 0 {
        (len * 8) as u8
    } else {
        let bytes = addrs[RTAX_NETMASK as usize]
            .get(if len == 4 { 4.. } else { 8.. })
            .unwrap_or_default();
        let n = len.min(bytes.len());
        r.mask[..n].copy_from_slice(&bytes[..n]);
        prefix(&r.mask[..len]).unwrap_or(255)
    };
    let dl = addrs[RTAX_GATEWAY as usize];
    if dl.get(1) == Some(&(libc::AF_LINK as u8)) {
        if dl.len() < LINK_SDL_DATA.0 {
            return Err(proto());
        }
        let n = dl[6] as usize;
        let start = LINK_SDL_DATA.0 + usize::from(dl[5]);
        let bytes = dl.get(start..start + n).ok_or_else(proto)?;
        if n > r.ll.len() {
            return Err(proto());
        }
        let index = u16::from_ne_bytes([dl[2], dl[3]]);
        if index != 0 {
            r.index = index.into();
        }
        r.ll[..n].copy_from_slice(bytes);
        r.llen = n as u8;
    }
    r.route_kind = if r.flags & RTF_MULTICAST != 0 {
        3
    } else if r.flags & RTF_BROADCAST != 0 {
        2
    } else {
        u8::from(r.flags & RTF_LOCAL != 0)
    };
    r.permanent = u8::from(
        ROUTE_RMX_EXPIRE.read(buf) == 0
            || (RTF_PERMANENT_ARP != 0 && r.flags & (RTF_PERMANENT_ARP | RTF_LOCAL) != 0),
    );
    r.local = u8::from(
        r.flags & RTF_LOCAL != 0 || (cfg!(target_os = "freebsd") && r.flags & RTF_PINNED != 0),
    );
    r.proxy = u8::from(r.flags & RTF_ANNOUNCE != 0);
    Ok(Some(r))
}
fn walk(
    af: i32,
    neighbors: bool,
    table: Option<u32>,
    mut visit: impl FnMut(NativeRoute, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut mib = vec![
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        af,
        if neighbors { NET_RT_FLAGS } else { NET_RT_DUMP } as i32,
        if neighbors { RTF_LLDATA as i32 } else { 0 },
    ];
    #[cfg(target_os = "openbsd")]
    mib.push(table.map_or_else(|| unsafe { getrtable() }, |v| v as i32));
    #[cfg(target_os = "freebsd")]
    if let Some(t) = table {
        mib.push(t as i32);
    }
    let data = dump(|p, len| unsafe {
        libc::sysctl(mib.as_mut_ptr(), mib.len() as _, p, len, ptr::null_mut(), 0)
    })?;
    let mut records = &data[..];
    while !records.is_empty() {
        let head = records.get(..ROUTE_SIZE).ok_or_else(proto)?;
        let len = ROUTE_RTM_MSGLEN.read(head) as usize;
        let row = records.get(..len).ok_or_else(proto)?;
        if let Some(mut r) = decode(row)?
            && neighbors == (r.flags & RTF_LLDATA != 0)
            && (neighbors || !cfg!(target_os = "macos") || r.flags & RTF_WASCLONED == 0)
        {
            if let Some(t) = table {
                r.table = t;
            }
            visit(r, row)?;
        }
        records = &records[len..];
    }
    Ok(())
}
pub(super) fn routes(table: Option<u32>) -> io::Result<Vec<NativeRoute>> {
    #[cfg(target_os = "freebsd")]
    if let Some(t) = table {
        let mut count = 0u32;
        let mut size = size_of_val(&count);
        checked(unsafe {
            libc::sysctlbyname(
                c"net.fibs".as_ptr(),
                ptr::from_mut(&mut count).cast(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        })?;
        if t >= count {
            return Err(errno(libc::ENOENT));
        }
    }
    #[cfg(target_os = "openbsd")]
    if table.is_some_and(|t| t > RT_TABLEID_MAX) {
        return Err(errno(libc::EINVAL));
    }
    let mut rows = Vec::new();
    for af in [libc::AF_INET, libc::AF_INET6] {
        walk(af, false, table, |r, _| {
            rows.push(r);
            Ok(())
        })?;
    }
    Ok(rows)
}
pub(super) fn neighbors() -> io::Result<Vec<NativeRoute>> {
    let mut rows = Vec::new();
    walk(libc::AF_INET, true, None, |r, _| {
        rows.push(r);
        Ok(())
    })?;
    let fd = socket(libc::AF_INET6, libc::SOCK_DGRAM).ok();
    walk(libc::AF_INET6, true, None, |mut r, _| {
        if cfg!(target_os = "macos")
            && r.permanent != 0
            && r.local == 0
            && r.flags & RTF_STATIC == 0
        {
            r.permanent = 2;
        }
        let mut info = vec![0; NEIGH_SIZE];
        info[NEIGH_ADDR.0..NEIGH_ADDR.0 + 16].copy_from_slice(&r.dst);
        if let Some(fd) = &fd
            && !unsafe { libc::if_indextoname(r.index, info.as_mut_ptr().cast()) }.is_null()
            && ioctl(fd, SIOCGNBRINFO_IN6, &mut info).is_ok()
        {
            r.permanent = u8::from(NEIGH_EXPIRE.read(&info) == 0);
            r.router = if NEIGH_ISROUTER.read(&info) != 0 {
                2
            } else {
                1
            };
            r.nd_state = match NEIGH_STATE.read(&info) as u32 {
                ND6_LLINFO_INCOMPLETE => 1,
                ND6_LLINFO_REACHABLE => 2,
                ND6_LLINFO_STALE => 3,
                ND6_LLINFO_DELAY => 4,
                ND6_LLINFO_PROBE => 5,
                _ => 0,
            };
        }
        rows.push(r);
        Ok(())
    })?;
    Ok(rows)
}
fn append(msg: &mut Vec<u8>, bit: u32, sa: &[u8]) {
    let offset = msg.len();
    msg.resize(offset + rounded(sa.len()), 0);
    msg[offset..offset + sa.len()].copy_from_slice(sa);
    let len = msg.len() as u64;
    ROUTE_RTM_MSGLEN.write(msg, len);
    let flags = ROUTE_RTM_ADDRS.read(msg);
    ROUTE_RTM_ADDRS.write(msg, flags | u64::from(bit));
}
fn header(kind: u32, index: u32) -> io::Result<Vec<u8>> {
    if index > u16::MAX.into() {
        return Err(errno(libc::EINVAL));
    }
    let mut msg = vec![0; ROUTE_SIZE];
    for (f, v) in [
        (ROUTE_RTM_MSGLEN, ROUTE_SIZE as u32),
        (ROUTE_RTM_VERSION, RTM_VERSION),
        (ROUTE_RTM_TYPE, kind),
        (ROUTE_RTM_INDEX, index),
        (ROUTE_RTM_SEQ, 1),
    ] {
        f.write(&mut msg, v.into());
    }
    #[cfg(target_os = "openbsd")]
    {
        ROUTE_RTM_TABLEID.write(&mut msg, unsafe { getrtable() } as u64);
        ROUTE_RTM_HDRLEN.write(&mut msg, ROUTE_SIZE as u64);
    }
    Ok(msg)
}
pub(super) struct Request {
    pub kind: u32,
    pub dst: IpAddr,
    pub prefix: u8,
    pub index: u32,
    pub gateway: Option<IpAddr>,
    pub mac: Option<Vec<u8>>,
    pub table: Option<u32>,
    pub metric: Option<u32>,
    pub scoped: bool,
}
impl Request {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let Self {
            kind,
            dst,
            index,
            prefix,
            ..
        } = *self;
        let mut msg = header(kind, index)?;
        #[cfg(target_os = "openbsd")]
        {
            if self.table.is_some_and(|v| v > u16::MAX.into())
                || self.metric.is_some_and(|v| v > 255)
            {
                return Err(errno(libc::EINVAL));
            }
            if let Some(v) = self.table {
                ROUTE_RTM_TABLEID.write(&mut msg, v.into());
            }
            if let Some(v) = self.metric {
                ROUTE_RTM_PRIORITY.write(&mut msg, v.into());
            }
        }
        #[cfg(not(target_os = "openbsd"))]
        if self.metric.is_some() || (self.table.is_some() && !cfg!(target_os = "freebsd")) {
            return Err(errno(libc::EOPNOTSUPP));
        }
        let host = prefix == if dst.is_ipv4() { 32 } else { 128 };
        let mut flags = if kind == RTM_GET {
            0
        } else {
            RTF_UP | RTF_STATIC
        };
        if kind != RTM_GET && host {
            flags |= RTF_HOST;
        }
        if self.gateway.is_some() {
            flags |= RTF_GATEWAY;
        }
        let mut dl = vec![0; LINK_SIZE];
        dl[0] = dl.len() as u8;
        dl[1] = libc::AF_LINK as u8;
        dl[2..4].copy_from_slice(&(index as u16).to_ne_bytes());
        if let Some(mac) = &self.mac {
            if mac.len() > LINK_SDL_DATA.1 || mac.len() > 32 {
                return Err(errno(libc::EINVAL));
            }
            dl[4] = IFT_ETHER as u8;
            dl[6] = mac.len() as u8;
            dl[LINK_SDL_DATA.0..LINK_SDL_DATA.0 + mac.len()].copy_from_slice(mac);
            flags |= RTF_HOST | RTF_LLDATA;
            if cfg!(target_os = "macos") && dst.is_ipv6() && kind != RTM_DELETE {
                // XNU adds LLINFO itself when creating an IPv6 neighbor.
                flags &= !RTF_LLDATA;
            }
            if kind != RTM_DELETE {
                flags |= RTF_PERMANENT_ARP;
            }
            ROUTE_RTM_INITS.write(&mut msg, RTV_EXPIRE.into());
        }
        #[cfg(target_os = "macos")]
        if index != 0 && self.scoped {
            flags |= libc::RTF_IFSCOPE as u32;
        }
        #[cfg(not(target_os = "macos"))]
        let _ = self.scoped;
        ROUTE_RTM_FLAGS.write(&mut msg, flags.into());
        append(&mut msg, RTA_DST, &sockaddr(dst, index, true));
        if let Some(v) = self.gateway {
            append(&mut msg, RTA_GATEWAY, &sockaddr(v, index, true));
        } else if kind != RTM_GET {
            append(&mut msg, RTA_GATEWAY, &dl);
        }
        if kind != RTM_GET && self.mac.is_none() && !host {
            append(
                &mut msg,
                RTA_NETMASK,
                &sockaddr(mask_ip(dst, prefix), 0, true),
            );
        }
        if index != 0 && self.mac.is_none() {
            append(&mut msg, RTA_IFP, &dl);
        }
        if self.mac.is_some() && kind == RTM_DELETE {
            let mut found = None;
            walk(family(dst), true, None, |row, raw| {
                if row.index == index && row.dst == octets(dst) {
                    if found.is_some() || row.local != 0 || row.proxy != 0 {
                        return Err(errno(libc::EBUSY));
                    }
                    if raw.len() > ROUTE_SIZE + 1024 {
                        return Err(errno(libc::EOVERFLOW));
                    }
                    found = Some(raw.to_vec());
                }
                Ok(())
            })?;
            msg = found.ok_or_else(|| errno(libc::ESRCH))?;
            ROUTE_RTM_TYPE.write(&mut msg, kind.into());
            ROUTE_RTM_SEQ.write(&mut msg, 1);
            ROUTE_RTM_ERRNO.write(&mut msg, 0);
            let flags = ROUTE_RTM_FLAGS.read(&msg);
            ROUTE_RTM_FLAGS.write(&mut msg, flags | u64::from(RTF_LLDATA));
        }
        Ok(msg)
    }
    pub(super) fn execute(&self) -> crate::error::Result<Option<NativeRoute>> {
        let mut pending = false;
        let mut run = || {
            let msg = self.encode()?;
            let fd = socket(libc::PF_ROUTE, libc::SOCK_RAW)?;
            let raw = fd.as_raw_fd();
            #[cfg(target_os = "freebsd")]
            if let Some(t) = self.table {
                checked(unsafe {
                    libc::setsockopt(
                        raw,
                        libc::SOL_SOCKET,
                        libc::SO_SETFIB,
                        ptr::from_ref(&t).cast(),
                        size_of_val(&t) as _,
                    )
                })?;
            }
            let written = unsafe { libc::write(raw, msg.as_ptr().cast(), msg.len()) };
            if written < 0 {
                return Err(io::Error::last_os_error());
            }
            pending = self.kind != RTM_GET;
            if written as usize != msg.len() {
                return Err(errno(libc::EIO));
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = [0u8; 16384];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(errno(libc::ETIMEDOUT));
                }
                let mut poll = libc::pollfd {
                    fd: raw,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut poll, 1, remaining.as_millis() as i32) };
                checked(rc)?;
                if rc == 0 {
                    return Err(errno(libc::ETIMEDOUT));
                }
                let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                let b = &buf[..n as usize];
                if b.len() < ROUTE_SIZE
                    || ROUTE_RTM_TYPE.read(b) != u64::from(self.kind)
                    || ROUTE_RTM_PID.read(b) != unsafe { libc::getpid() } as u64
                    || ROUTE_RTM_SEQ.read(b) != 1
                {
                    continue;
                }
                pending = false;
                let err = ROUTE_RTM_ERRNO.read(b) as i32;
                if err != 0 {
                    return Err(errno(err));
                }
                return if self.kind == RTM_GET {
                    decode(b)?
                        .map(Some)
                        .ok_or_else(|| errno(libc::EAFNOSUPPORT))
                } else {
                    Ok(None)
                };
            }
        };
        run().map_err(|e| {
            if self.kind == RTM_GET
                && matches!(
                    e.raw_os_error(),
                    Some(libc::ESRCH | libc::ENETUNREACH | libc::EHOSTUNREACH)
                )
            {
                return crate::error::Error::missing("The kernel returned no route");
            }
            let mut e = crate::error::Error::io("PF_ROUTE", e);
            if pending {
                e.exit = 8;
                e.code = "outcome_unknown";
            }
            e
        })
    }
}
#[cfg(target_os = "openbsd")]
pub(super) fn proposal(index: u32, v4: bool, ips: &[IpAddr]) -> crate::error::Result<()> {
    use crate::error::Error;
    let execute = || {
        if ips.len() > 5 {
            return Err(errno(libc::EINVAL));
        }
        let mut msg = header(RTM_PROPOSAL, index)?;
        ROUTE_RTM_HDRLEN.write(&mut msg, 0);
        ROUTE_RTM_FLAGS.write(&mut msg, RTF_UP.into());
        ROUTE_RTM_PRIORITY.write(&mut msg, RTP_PROPOSAL_STATIC.into());
        let mut sa = vec![0, if v4 { libc::AF_INET } else { libc::AF_INET6 } as u8];
        for ip in ips {
            sa.extend(ip_bytes(*ip));
        }
        sa[0] = sa.len() as u8;
        append(&mut msg, RTA_DNS, &sa);
        let fd = socket(libc::PF_ROUTE, libc::SOCK_RAW)?;
        let n = unsafe { libc::write(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize == msg.len())
    };
    if execute().map_err(|e| Error::io("PF_ROUTE", e))? {
        Ok(())
    } else {
        let mut error = Error::io("PF_ROUTE", errno(libc::EIO));
        error.exit = 8;
        error.code = "outcome_unknown";
        Err(error)
    }
}
pub(crate) fn hint(b: &[u8]) -> Option<u8> {
    if b.len() < 4
        || usize::from(u16::from_ne_bytes([b[0], b[1]])) != b.len()
        || u32::from(b[2]) != RTM_VERSION
    {
        return None;
    }
    match u32::from(b[3]) {
        RTM_DESYNC => None,
        RTM_PROPOSAL => Some(DNS_HINT),
        RTM_NEWADDR | RTM_CHGADDR | RTM_DELADDR => Some(ADDRESS_HINT),
        RTM_IFINFO | RTM_IFINFO2 | RTM_IFANNOUNCE => Some(LINK_HINT),
        RTM_ADD | RTM_CHANGE | RTM_DELETE | RTM_REDIRECT => Some(ROUTE_HINT | NEIGHBOR_HINT),
        _ => Some(0),
    }
}

#[cfg(target_os = "openbsd")]
unsafe extern "C" {
    fn getrtable() -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_route_decoder_replay() {
        let mut msg = header(RTM_GET, 17).unwrap();
        let dst = IpAddr::from([192, 0, 2, 0]);
        append(&mut msg, RTA_DST, &sockaddr(dst, 0, true));
        let mut empty = msg.clone();
        append(&mut empty, RTA_NETMASK, &[]);
        let row = decode(&empty).unwrap().unwrap();
        assert_eq!((row.index, row.prefix, row.dst), (17, 0, octets(dst)));
        let mask = IpAddr::from([255, 0, 255, 0]);
        append(&mut msg, RTA_NETMASK, &sockaddr(mask, 0, true));
        let row = decode(&msg).unwrap().unwrap();
        assert_eq!((row.prefix, row.mask), (255, octets(mask)));
        let replay = |b: &[u8]| {
            if let Ok(Some(row)) = decode(b) {
                assert!(matches!(row.family, 4 | 6));
                assert!(row.prefix == 255 || row.prefix <= if row.family == 4 { 32 } else { 128 });
                assert!(usize::from(row.llen) <= row.ll.len());
            }
            let _ = hint(b);
        };
        for len in 0..msg.len() {
            replay(&msg[..len]);
        }
        let mut seed = 13001u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for n in 0..50000 {
            let mut bytes = msg.clone();
            for _ in 0..=n % 4 {
                let i = random() as usize % bytes.len();
                bytes[i] ^= random() as u8;
            }
            replay(&bytes);
        }
    }
}
