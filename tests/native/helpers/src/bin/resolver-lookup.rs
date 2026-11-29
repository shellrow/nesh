//! Run a private A-record authority and query the configured OS resolver in a new process.
use std::{
    env,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    process::Command,
    time::{Duration, Instant},
};
const ANSWER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 71);

#[cfg(windows)]
fn lookup(name: &str, index: u32) -> bool {
    use windows_sys::Win32::NetworkManagement::Dns::*;
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let req = DNS_QUERY_REQUEST {
        Version: 1,
        QueryName: name.as_ptr(),
        QueryType: 1,
        InterfaceIndex: index,
        QueryOptions: u64::from(DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE),
        ..Default::default()
    };
    let mut res = DNS_QUERY_RESULT {
        Version: 1,
        ..Default::default()
    };
    let status = unsafe { DnsQueryEx(&req, &mut res, std::ptr::null_mut()) };
    assert_eq!((status, res.QueryStatus), (0, 0));
    let mut found = false;
    let mut record = res.pQueryRecords;
    // The synchronous API returns an owned linked list terminated by a null pointer.
    unsafe {
        while let Some(row) = record.as_ref() {
            if row.wType == 1 && row.Data.A.IpAddress.to_ne_bytes() == ANSWER.octets() {
                found = true;
            }
            record = row.pNext;
        }
        DnsFree(res.pQueryRecords.cast(), DnsFreeRecordList);
    }
    found
}

#[cfg(not(windows))]
fn lookup(name: &str, _: u32) -> bool {
    use std::net::ToSocketAddrs;
    (name, 0)
        .to_socket_addrs()
        .expect("System resolver lookup")
        .any(|a| a.ip() == ANSWER)
}

fn main() {
    let argv: Vec<_> = env::args().collect();
    if argv[1] == "query" {
        assert!(lookup(&argv[2], argv[3].parse().unwrap()));
        return;
    }
    let listen: SocketAddr = argv[1].parse().unwrap();
    assert!(listen.ip().is_loopback() || listen.ip() == Ipv4Addr::new(192, 0, 2, 53));
    let name = format!("fixture-{}.nesh.example.net", std::process::id());
    let mut labels = Vec::new();
    for label in name.split('.') {
        labels.push(label.len() as u8);
        labels.extend(label.bytes());
    }
    labels.push(0);
    let socket = UdpSocket::bind(listen).expect("Bind the task-owned DNS address");
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["query", &format!("{name}."), &argv[2]])
        .spawn()
        .unwrap();
    let stop = Instant::now() + Duration::from_secs(12);
    let mut answered = false;
    let mut data = [0u8; 2048];
    let end = 12 + labels.len();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success() && answered,
                "The system resolver did not use the configured authority"
            );
            break;
        }
        if Instant::now() >= stop {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("Private DNS lookup timed out");
        }
        let (n, peer) = match socket.recv_from(&mut data) {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => panic!("DNS receive failed: {e}"),
        };
        if n < end + 4
            || !data[12..end].eq_ignore_ascii_case(&labels)
            || data[end + 2..end + 4] != [0, 1]
        {
            continue;
        }
        let a = data[end..end + 2] == [0, 1];
        let mut response = data[..end + 4].to_vec();
        response[2..12].copy_from_slice(&[0x85, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
        if a {
            response.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
            response.extend(ANSWER.octets());
            answered = true;
        }
        socket.send_to(&response, peer).unwrap();
    }
    println!("Verified a fresh system lookup against the private authority");
}
