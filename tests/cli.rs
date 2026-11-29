use serde_json::Value;
use std::{
    net::{TcpListener, UdpSocket},
    process::{Command, Output},
};

const NESH: &str = env!("CARGO_BIN_EXE_nesh");

fn run(args: &[&str]) -> Output {
    Command::new(NESH)
        .env("PATH", "")
        .args(args)
        .output()
        .unwrap()
}
fn json(args: &[&str]) -> Value {
    let out = run(args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}
#[test]
fn command_contract() {
    assert_eq!(
        run(&["--json", "--version"]).stdout,
        format!("nesh {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
    assert!(run(&[]).status.success());
    for (g, verbs) in [
        ("interface", "list show default set"),
        ("address", "list add delete"),
        ("route", "list get add replace delete"),
        ("neighbor", "list add replace delete"),
        ("socket", "list"),
        ("dns", "show set clear propose"),
        ("stats", "show watch"),
    ] {
        for v in verbs.split_whitespace() {
            let out = run(&["help", g, v]);
            assert!(out.status.success(), "{g} {v}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("Usage:"));
        }
    }
    for a in [
        &["rt", "add", "192.0.2.9/24", "--dev", "unused"][..],
        &["if", "set", "x"],
        &["if", "list", "--table"],
        &[
            "rt",
            "add",
            "192.0.2.0/24",
            "--dev",
            "unused",
            "--via",
            "255.255.255.255",
            "--dry-run",
        ],
        &[
            "addr",
            "add",
            "192.0.2.2/32",
            "--dev",
            "unused",
            "--peer",
            "255.255.255.255",
            "--dry-run",
        ],
        &[
            "neigh",
            "add",
            "192.0.2.2",
            "--dev",
            "unused",
            "--lladdr",
            "02:00:00:00:+0:01",
            "--dry-run",
        ],
        &[
            "dns",
            "set",
            "--dev",
            "unused",
            "--server",
            "255.255.255.255",
            "--dry-run",
        ],
        &["rt", "get", "example.org"],
        &["sock", "--protocol", "udp", "--state", "listen"],
        &["mon", "--topic", "dns", "--topic", "dns"],
        &["stats", "watch", "--interval", "99"],
        &[
            "dns",
            "set",
            "--dev",
            "unused",
            "--search",
            "invalid..example",
        ],
        &["addr", "ls", "-4", "-6"],
        &["route", "list", "--dev", "a", "--dev", "b"],
    ] {
        for pos in [0, a.len()] {
            let mut args = a.to_vec();
            args.insert(pos, "--json");
            let out = run(&args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty());
            let v: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(v["kind"], "error");
            assert_eq!(v["error"]["exit"], 2);
        }
    }
}
#[test]
fn native_read_views() {
    let links = json(&["if", "ls", "--json"]);
    assert_eq!(links["command"], "interface list");
    let rows = links["data"]["items"].as_array().unwrap();
    assert!(!rows.is_empty());
    let dev = rows.iter().find(|r| r["kind"] == "loopback").unwrap()["dev"]
        .as_str()
        .unwrap();
    let show = json(&["if", "show", dev, "--json"]);
    assert_eq!(show["data"]["interface"]["dev"], dev);
    for (g, canonical) in [
        ("addr", "address list"),
        ("rt", "route list"),
        ("neigh", "neighbor list"),
        ("stats", "stats show"),
        ("capabilities", "capabilities"),
    ] {
        let list = json(&[g, "--dev", dev, "--json"]);
        assert_eq!(list["command"], canonical);
        assert!(list["data"]["items"].is_array());
    }
    let out = run(&["if", "show", "name:nesh-nonexistent-interface", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
}
#[test]
fn human_interface_views_and_device_labels() {
    let links = json(&["if", "--json"]);
    let link = links["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["kind"] == "loopback")
        .unwrap();
    let dev = link["dev"].as_str().unwrap();
    let label = format!("{} ({})", link["name"].as_str().unwrap(), link["index"]);
    let human = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let tree = human(&["if", "ls"]);
    let table = human(&["if", "--table"]);
    let detail = human(&["if", "show", dev]);
    let detail_table = human(&["if", "show", dev, "--table"]);
    assert!(tree.starts_with("Interfaces (") && tree.contains(&label));
    for field in ["Type", "Admin", "Oper"] {
        let prefix = format!("├── {field}  ");
        assert!(tree.lines().any(|line| line.contains(&prefix)), "{field}");
    }
    assert!(table.starts_with("INDEX") && table.contains("IPv4") && table.contains("IPv6"));
    assert!(detail.starts_with(&label) && detail.contains("── Traffic"));
    assert!(detail_table.starts_with(&label) && detail_table.contains("FIELD"));
    let show = json(&["if", "show", dev, "--json"]);
    for row in show["data"]["addresses"].as_array().unwrap() {
        let ip = row["local"]["address"].as_str().unwrap();
        for view in [&tree, &table, &detail, &detail_table] {
            assert!(view.contains(ip), "Missing loopback address {ip}");
        }
    }
    assert!(human(&["addr", "--dev", dev]).contains(&label));
    let lookup = json(&["rt", "get", "127.0.0.1", "--json"]);
    if let Some(hop) = lookup["data"]["selected_hop"]["dev"].as_str() {
        let target = &json(&["if", "show", hop, "--json"])["data"]["interface"];
        let device = format!("{} ({})", target["name"].as_str().unwrap(), target["index"]);
        assert!(human(&["rt", "get", "127.0.0.1"]).contains(&device));
    }
    assert!(human(&["stats", "--dev", dev]).contains(&label));
    assert_eq!(
        human(&["stats", "watch", "--dev", dev, "--count", "1"])
            .matches(&label)
            .count(),
        2
    );
    let default = run(&["if", "default", "--json"]);
    if default.status.success() {
        let result: Value = serde_json::from_slice(&default.stdout).unwrap();
        assert_eq!(result["command"], "interface default");
        assert_eq!(result["kind"], "interface");
        let target = result["data"]["interface"]["dev"].as_str().unwrap();
        assert_eq!(
            json(&["if", "show", target, "--json"])["data"]["interface"]["dev"],
            target
        );
        assert!(human(&["if", "default"]).contains("[default]"));
        assert!(human(&["if", "default", "--table"]).contains("FIELD"));
    } else {
        assert_eq!(default.status.code(), Some(3));
    }
}
#[test]
fn endpoint_filters_preserve_bound_ports() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (proto, port) in [
        ("tcp", tcp.local_addr().unwrap().port()),
        ("udp", udp.local_addr().unwrap().port()),
    ] {
        let rows = json(&[
            "sock",
            "ls",
            "-4",
            "--protocol",
            proto,
            "--local-port",
            &port.to_string(),
            "--json",
        ]);
        let items = rows["data"]["items"].as_array().unwrap();
        assert!(
            items
                .iter()
                .any(|v| v["local"]["ip"]["address"] == "127.0.0.1"
                    && v["local"]["port"] == port
                    && v["protocol"] == proto),
            "{items:?}"
        );
    }
}
#[test]
fn stream_count_and_framing() {
    let out = run(&[
        "stats",
        "watch",
        "--count",
        "2",
        "--interval",
        "100",
        "--json",
    ]);
    assert!(out.status.success());
    let lines = String::from_utf8(out.stdout).unwrap();
    let samples = lines
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[0]["data"]["tick"], "1");
    assert!(samples[0]["data"]["elapsed_ms"].is_null());
    assert_eq!(samples[1]["data"]["tick"], "2");
    let out = run(&[
        "mon",
        "--topic",
        "stats",
        "--initial",
        "--count",
        "1",
        "--json",
    ]);
    assert!(out.status.success());
    let lines = String::from_utf8(out.stdout).unwrap();
    let events = lines
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["data"]["action"], "ready");
    assert_eq!(events[1]["data"]["action"], "initial")
}

#[cfg(unix)]
#[test]
fn connected_udp_exports_peer() {
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.connect(b.local_addr().unwrap()).unwrap();
    let left = a.local_addr().unwrap().port();
    let right = b.local_addr().unwrap().port();
    let rows = json(&[
        "sock",
        "-4",
        "--protocol",
        "udp",
        "--local-port",
        &left.to_string(),
        "--remote-port",
        &right.to_string(),
        "--json",
    ]);
    assert!(
        rows["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["remote"]["port"] == right && r["peer_status"] == "known"),
        "{rows}"
    );
}

#[cfg(windows)]
#[test]
fn udp_remote_filter_reports_unavailable_provider_field() {
    let out = run(&[
        "socket",
        "--protocol",
        "udp",
        "--remote-port",
        "53",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(5));
    assert!(out.stdout.is_empty());
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["error"]["code"], "unsupported_field");
}

#[test]
fn established_and_listening_ipv6_sockets() {
    use std::net::TcpStream;
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_accepted, peer) = listener.accept().unwrap();
    let local = client.local_addr().unwrap().port().to_string();
    assert_eq!(peer.port().to_string(), local);
    let rows = json(&[
        "--json",
        "sock",
        "-6",
        "--state",
        "established",
        "--local-port",
        &local,
        "--remote-port",
        &port,
        "--owners",
    ]);
    let items = rows["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let row = &items[0];
    assert_eq!(row["remote"]["ip"]["address"], "::1");
    assert_eq!(row["peer_status"], "known");
    if let Some(owners) = row["owners"].as_array() {
        assert!(owners.iter().any(|o| o["pid"] == std::process::id()));
    } else {
        assert!(
            rows["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["code"] == "visibility_limited")
        );
    }
    let rows = json(&[
        "--json",
        "sock",
        "-6",
        "--state",
        "listen",
        "--local-port",
        &port,
    ]);
    let listener_row = &rows["data"]["items"][0];
    assert_eq!(listener_row["state"], "listen");
    assert_eq!(listener_row["peer_status"], "none");
    assert!(listener_row["remote"].is_null());
}

#[test]
fn dry_run_observes_without_writing() {
    let links = json(&["if", "--json"]);
    let link = links["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["kind"] == "loopback")
        .unwrap();
    let dev = link["dev"].as_str().unwrap();
    let admin = link["admin"].as_str().unwrap();
    let args = ["if", "set", dev, "--state", admin, "--dry-run"];
    let plan = json(&[args.as_slice(), &["--json"]].concat());
    assert_eq!(plan["data"]["status"], "planned");
    assert!(plan["data"]["after"].is_null());
    assert!(plan["data"]["steps"].as_array().unwrap().is_empty());
    assert_eq!(plan["data"]["before"], plan["data"]["intended"]);
    let human = run(&args);
    assert!(human.status.success());
    assert!(human.stdout.starts_with(b"PLANNED"));
    assert_eq!(
        json(&["if", "show", dev, "--json"])["data"]["interface"]["admin"],
        admin
    );
}

#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn loopback_transfer_agrees_with_native_statistics() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::process::Stdio;

    // BSD netstat omits the link address column on loopback. Locate the
    // numeric columns relative to the end, including any trailing counters.
    fn counters(flag: &str, input: &str, output: &str) -> [u64; 2] {
        let cmd = Command::new("netstat")
            .args([flag, "-I", "lo0"])
            .output()
            .unwrap();
        assert!(cmd.status.success());
        let text = String::from_utf8(cmd.stdout).unwrap();
        let mut lines = text.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        let row: Vec<_> = lines
            .find(|l| l.contains("<Link"))
            .unwrap()
            .split_whitespace()
            .collect();
        [input, output].map(|name| {
            let offset = header.iter().rev().position(|&h| h == name).unwrap();
            row[row.len() - 1 - offset].parse().unwrap()
        })
    }
    let oracle = || {
        let bytes = counters("-ibn", "Ibytes", "Obytes");
        let packets = counters("-in", "Ipkts", "Opkts");
        [bytes[0], bytes[1], packets[0], packets[1]]
    };
    let before = oracle();
    let mut watch = Command::new(NESH)
        .args([
            "--json",
            "stats",
            "watch",
            "--dev",
            "lo0",
            "--interval",
            "1000",
            "--count",
            "2",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(watch.stdout.take().unwrap()).lines();
    let mut sample =
        || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap()["data"].clone();
    let first = sample();
    let initial = &first["items"][0];
    assert!(initial["rx_bytes_per_s"].is_null());

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut connection, _) = listener.accept().unwrap();
    const PAYLOAD: usize = 2 * 1024 * 1024;
    let sender = std::thread::spawn(move || client.write_all(&vec![0x3b; PAYLOAD]).unwrap());
    let received = std::io::copy(&mut connection, &mut std::io::sink()).unwrap();
    sender.join().unwrap();
    assert_eq!(received, PAYLOAD as u64);

    let last = sample();
    assert!(watch.wait().unwrap().success());
    let after = oracle();
    let item = &last["items"][0];
    for (i, key) in ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets"]
        .iter()
        .enumerate()
    {
        let value = |row: &Value| {
            row["stats"]["counters"][key]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        let a = value(initial);
        let b = value(item);
        assert!(
            before[i] <= a && a < b && b <= after[i],
            "{key}: {} {a} {b} {}",
            before[i],
            after[i]
        );
        assert_eq!(
            item["delta"][key].as_str().unwrap().parse::<u64>().unwrap(),
            b - a
        );
        if i < 2 {
            assert!(b - a >= received);
            let expected = (b - a) as f64 * 1000.0 / last["elapsed_ms"].as_f64().unwrap();
            let measured = item[format!("{key}_per_s")].as_f64().unwrap();
            assert!((measured - expected).abs() <= expected * 0.01);
        }
    }
}

#[cfg(windows)]
#[test]
fn queries_run_in_a_single_process() {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::*,
        System::{JobObjects::*, Threading::*},
    };
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct Process(Handle);
    impl Drop for Process {
        fn drop(&mut self) {
            unsafe {
                if WaitForSingleObject(self.0.0, 0) == WAIT_TIMEOUT {
                    TerminateProcess(self.0.0, 1);
                    WaitForSingleObject(self.0.0, 5000);
                }
            }
        }
    }
    let executable: Vec<_> = OsStr::new(NESH).encode_wide().chain([0]).collect();
    for group in [
        "interface",
        "address",
        "route",
        "neighbor",
        "socket --owners",
        "dns",
        "stats",
        "capabilities",
    ] {
        let mut argv: Vec<_> = OsStr::new(&format!("nesh --json {group}"))
            .encode_wide()
            .chain([0])
            .collect();
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        unsafe {
            let job = Handle(CreateJobObjectW(ptr::null(), ptr::null()));
            assert!(!job.0.is_null());
            assert_ne!(
                CreateProcessW(
                    executable.as_ptr(),
                    argv.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    CREATE_SUSPENDED | DETACHED_PROCESS,
                    ptr::null(),
                    ptr::null(),
                    &startup,
                    &mut info
                ),
                0
            );
            let process = Process(Handle(info.hProcess));
            let thread = Handle(info.hThread);
            assert_ne!(AssignProcessToJobObject(job.0, process.0.0), 0);
            assert_ne!(ResumeThread(thread.0), u32::MAX);
            assert_eq!(WaitForSingleObject(process.0.0, 15000), WAIT_OBJECT_0);
            let mut exit = 0;
            assert_ne!(GetExitCodeProcess(process.0.0, &mut exit), 0);
            assert_eq!(exit, 0, "{group}");
            let mut counters = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            assert_ne!(
                QueryInformationJobObject(
                    job.0,
                    JobObjectBasicAccountingInformation,
                    (&mut counters as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                counters.TotalProcesses, 1,
                "{group} created a child process"
            );
        }
    }
}

#[test]
fn sampled_socket_replays_exact_initial_add_and_remove_rows() {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Stdio},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let initial_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let initial_port = initial_socket.local_addr().unwrap().port();
    let mut child = ChildGuard(
        Command::new(NESH)
            .args([
                "--json",
                "monitor",
                "--initial",
                "--topic",
                "socket",
                "--interval",
                "100",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pipe = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let record: Value = serde_json::from_str(&line.unwrap()).unwrap();
            if tx.send(record["data"].clone()).is_err() {
                break;
            }
        }
    });
    let ready = rx.recv_timeout(Duration::from_secs(15)).unwrap();
    assert_eq!(ready["action"], "ready");
    let event = |action: &str, port: u16| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let event = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
            let row = &event[if action == "remove" {
                "before"
            } else {
                "after"
            }];
            if event["action"] == action
                && row["protocol"] == "udp"
                && row["local"]["port"] == port
                && row["local"]["ip"]["address"] == "127.0.0.1"
            {
                break event;
            }
        }
    };
    let initial = event("initial", initial_port);
    let later_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let later_port = later_socket.local_addr().unwrap().port();
    let added = event("add", later_port);
    assert_eq!(added["delivery"], "sampled");
    assert!(added["before"].is_null());
    thread::sleep(Duration::from_millis(250));
    drop(later_socket);
    let removed = event("remove", later_port);
    assert_eq!(removed["before"], added["after"]);
    assert_eq!(removed["key"], added["key"]);
    assert!(removed["after"].is_null());
    drop(initial_socket);
    let removed = event("remove", initial_port);
    assert_eq!(removed["before"], initial["after"]);
    assert_eq!(removed["key"], initial["key"]);
    drop(child);
    reader.join().unwrap();
}

#[test]
fn inherited_listener_identifies_visible_owners() {
    #[cfg(windows)]
    use std::os::windows::io::{AsRawSocket, FromRawSocket};
    #[cfg(unix)]
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    use std::{
        io::{BufRead, BufReader, Read},
        process::Stdio,
    };
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        INVALID_SOCKET, WSA_FLAG_OVERLAPPED, WSADuplicateSocketW, WSAPROTOCOL_INFOW, WSASocketW,
    };
    const CHILD: &str = "NESH_TEST_INHERITED_LISTENER";
    if std::env::var_os(CHILD).is_some() {
        #[cfg(windows)]
        let _listener = {
            // Initialize Winsock before importing the parent's shared socket.
            let _init = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut info = std::mem::MaybeUninit::<WSAPROTOCOL_INFOW>::zeroed();
            let bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    info.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of::<WSAPROTOCOL_INFOW>(),
                )
            };
            std::io::stdin().read_exact(bytes).unwrap();
            let socket = unsafe { WSASocketW(-1, -1, -1, info.as_ptr(), 0, WSA_FLAG_OVERLAPPED) };
            assert_ne!(socket, INVALID_SOCKET);
            let listener = unsafe { TcpListener::from_raw_socket(socket as _) };
            assert!(listener.local_addr().is_ok());
            listener
        };
        println!("inherited listener ready");
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    #[cfg(unix)]
    let fd = listener.as_raw_fd();
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "inherited_listener_identifies_visible_owners",
        "--nocapture",
    ])
    .env(CHILD, "1")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped());
    // Change the descriptor flag in the forked child only.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    #[cfg(windows)]
    {
        let mut info = std::mem::MaybeUninit::<WSAPROTOCOL_INFOW>::zeroed();
        assert_eq!(
            unsafe {
                WSADuplicateSocketW(listener.as_raw_socket() as _, child.id(), info.as_mut_ptr())
            },
            0
        );
        let bytes = unsafe {
            std::slice::from_raw_parts(
                info.as_ptr().cast::<u8>(),
                std::mem::size_of::<WSAPROTOCOL_INFOW>(),
            )
        };
        std::io::Write::write_all(&mut stdin, bytes).unwrap();
    }
    let mut output = BufReader::new(child.stdout.take().unwrap());
    assert!(
        (&mut output)
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("inherited listener ready"))
    );
    let rows = json(&[
        "--json",
        "sock",
        "-4",
        "--state",
        "listen",
        "--local-port",
        &listener.local_addr().unwrap().port().to_string(),
        "--owners",
    ]);
    std::io::Write::write_all(&mut stdin, b"x").unwrap();
    assert!(child.wait().unwrap().success());
    let items = rows["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{rows}");
    let owners = items[0]["owners"].as_array().unwrap();
    // IP Helper reports only the owning PID for the endpoint.
    #[cfg(windows)]
    assert!(
        owners.iter().any(|p| p["pid"] == std::process::id()),
        "{rows}"
    );
    #[cfg(unix)]
    for pid in [std::process::id(), child.id()] {
        assert!(owners.iter().any(|p| p["pid"] == pid), "{rows}");
    }
}
