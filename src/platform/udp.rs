#[cfg(not(target_os = "macos"))]
use super::status;
use crate::error::Result;
#[cfg(not(target_os = "macos"))]
use std::ffi::c_void;
use std::{collections::HashMap, net::IpAddr};
type Endpoint = (IpAddr, u16);
type Peer = Option<Endpoint>;
#[derive(Default)]
pub struct Peers {
    endpoints: HashMap<Endpoint, Vec<Peer>>,
    #[cfg(target_os = "macos")]
    pub changed: bool,
}
impl Peers {
    pub fn get(&self, key: Endpoint) -> Option<&Peer> {
        let matches = self.endpoints.get(&key)?;
        let first = matches.first()?;
        matches.iter().all(|v| v == first).then_some(first)
    }
}
fn record(peers: &mut Peers, six: bool, l: &[u8], lp: u16, r: &[u8], rp: u16) {
    let addr = |b: &[u8]| {
        if six {
            let mut v = <[u8; 16]>::try_from(&b[..16]).unwrap();
            if v[0] == 0xfe && v[1] & 0xc0 == 0x80 {
                v[2] = 0;
                v[3] = 0
            }
            IpAddr::from(v)
        } else {
            IpAddr::from(<[u8; 4]>::try_from(&b[..4]).unwrap())
        }
    };
    let remote = addr(r);
    peers
        .endpoints
        .entry((addr(l), lp))
        .or_default()
        .push((!remote.is_unspecified() || rp != 0).then_some((remote, rp)));
}
#[cfg(target_os = "macos")]
pub fn udp_peers(_: bool, _: bool) -> Result<Peers> {
    use super::{abi::*, bsd_sys::dump};
    use crate::error::Error;
    let invalid = || {
        Error::io(
            "UDP PCB sysctl",
            std::io::Error::from_raw_os_error(libc::EPROTO),
        )
    };
    for attempt in 0..4 {
        let buf = dump(|p, n| unsafe {
            libc::sysctlbyname(
                c"net.inet.udp.pcblist64".as_ptr(),
                p,
                n,
                std::ptr::null_mut(),
                0,
            )
        })
        .map_err(|e| Error::io("UDP PCB sysctl", e))?;
        if buf.len() < 2 * GEN_SIZE {
            return Err(invalid());
        }
        let (first, tail) = buf.split_at(GEN_SIZE);
        let (mut rows, last) = tail.split_at(tail.len() - GEN_SIZE);
        if [first, last]
            .iter()
            .any(|h| GEN_XIG_LEN.read(h) != GEN_SIZE as u64)
        {
            return Err(invalid());
        }
        let generation = GEN_XIG_GEN.read(first);
        let changed = generation != GEN_XIG_GEN.read(last);
        if changed && attempt < 3 {
            continue;
        }
        let mut peers = Peers {
            changed,
            ..Peers::default()
        };
        while !rows.is_empty() {
            let header = rows.get(..PCB_SIZE).ok_or_else(invalid)?;
            let n = PCB_XI_LEN.read(header) as usize;
            if n < PCB_SIZE || n > rows.len() {
                return Err(invalid());
            }
            if PCB_INP_GENCNT.read(header) <= generation {
                let six = PCB_INP_VFLAG.read(header) & u64::from(INP_IPV6) != 0;
                let (l, r) = if six {
                    (PCB_IN6P_LADDR, PCB_IN6P_FADDR)
                } else {
                    (PCB_INP_LADDR, PCB_INP_FADDR)
                };
                let port = |f: Field| u16::from_be(f.read(header) as u16);
                record(
                    &mut peers,
                    six,
                    l.bytes(header),
                    port(PCB_INP_LPORT),
                    r.bytes(header),
                    port(PCB_INP_FPORT),
                );
            }
            rows = &rows[n..];
        }
        return Ok(peers);
    }
    unreachable!()
}
#[cfg(not(target_os = "macos"))]
pub fn udp_peers(v4: bool, v6: bool) -> Result<Peers> {
    // The dependency is pinned to netsock 0.9.0. Its native bsd.h exports
    // remote endpoints before SocketInfo discards them for UDP. Share that
    // target-compiled ABI to avoid duplicating the three kernel PCB layouts.
    #[repr(C)]
    struct Row {
        _identity: u64,
        local: [u8; 16],
        remote: [u8; 16],
        lp: u16,
        rp: u16,
        _state: i32,
        v6: u8,
        tcp: u8,
    }
    extern "C" fn visit(ctx: *mut c_void, p: *const Row) {
        let r = unsafe { &*p };
        if r.tcp == 0 {
            record(
                unsafe { &mut *ctx.cast::<Peers>() },
                r.v6 != 0,
                &r.local,
                r.lp,
                &r.remote,
                r.rp,
            )
        }
    }
    let mut peers = Peers::default();
    let ctx = (&mut peers as *mut Peers).cast();
    #[cfg(not(target_os = "openbsd"))]
    {
        unsafe extern "C" {
            fn netsock_pcbs(
                tcp: i32,
                ipv4: i32,
                ipv6: i32,
                ctx: *mut c_void,
                cb: extern "C" fn(*mut c_void, *const Row),
            ) -> i32;
        }
        status("UDP PCB sysctl", unsafe {
            netsock_pcbs(0, v4.into(), v6.into(), ctx, visit)
        })?;
    }
    #[cfg(target_os = "openbsd")]
    {
        let _ = (v4, v6);
        type Visit = extern "C" fn(*mut c_void, *const Row, u32, u32, *const std::ffi::c_char);
        unsafe extern "C" {
            fn netsock_files(owners: i32, ctx: *mut c_void, cb: Visit) -> i32;
        }
        extern "C" fn socket(
            c: *mut c_void,
            r: *const Row,
            _: u32,
            _: u32,
            _: *const std::ffi::c_char,
        ) {
            visit(c, r)
        }
        status("UDP file sysctl", unsafe { netsock_files(0, ctx, socket) })?;
    }
    Ok(peers)
}
