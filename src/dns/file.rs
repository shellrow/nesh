mod metadata;
use super::*;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, FromRawFd},
    },
};
const FILE: &str = "/etc/resolv.conf";
fn failure(e: io::Error) -> Error {
    Error::io("resolv.conf", e)
}
fn managed(s: &str) -> Error {
    Error::new(5, "managed_configuration", s)
}
fn read(file: &File) -> Result<String> {
    if !file.metadata().map_err(failure)?.is_file() {
        return Err(managed("Resolver input is not a regular file"));
    }
    let mut s = String::new();
    file.take(1_048_577)
        .read_to_string(&mut s)
        .map_err(failure)?;
    if s.len() > 1_048_576 {
        return Err(Error::new(
            7,
            "resource_limit",
            "Resolver input exceeds one MiB",
        ));
    }
    Ok(s)
}
fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(['#', ';'])
        .next()
        .unwrap_or("")
        .split_ascii_whitespace()
}
fn parse(s: &str, inv: &Inventory) -> Result<Value> {
    let mut servers = vec![];
    let mut search = vec![];
    for line in s.lines() {
        let mut w = words(line);
        match w.next() {
            Some("nameserver") => {
                let raw = w
                    .next()
                    .ok_or_else(|| Error::invalid("Empty nameserver directive"))?;
                let (ip, z) = cli::scoped_ip(raw)
                    .map_err(|_| Error::invalid("Invalid nameserver address in resolver file"))?;
                let dev = z.and_then(|n| zone(ip, Some(n), None, inv).ok().flatten());
                servers.push(server(ip, dev.map(|l| l.dev.as_str())));
            }
            Some("search") => search = w.map(str::to_owned).collect(),
            Some("domain") => search = w.take(1).map(str::to_owned).collect(),
            _ => {}
        }
    }
    Ok(
        json!({"row":"dns","provider":"file","scope":"global","dev":null,"service":null,"view":"configured","persistence":"unknown","family":null,"servers":servers,"search":search,"routing_domains":null,"automatic":null,"native":[]}),
    )
}
pub fn rows(inv: &Inventory) -> Result<Vec<Value>> {
    // A resolver path may be a symlink to a manager-owned regular file.
    // Open nonblocking so a special file can be rejected before reading it.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(FILE)
        .map_err(failure)?;
    let s = read(&file)?;
    let configured = parse(&s, inv)?;
    let mut active = configured.clone();
    active["view"] = json!("active");
    let rows = vec![configured, active];
    #[cfg(target_os = "openbsd")]
    let rows = {
        let mut rows = rows;
        let mut groups = std::collections::BTreeMap::<(&str, bool), Vec<Value>>::new();
        for line in s.lines() {
            let Some((directive, device)) = line.split_once(" # resolvd: ") else {
                continue;
            };
            if device == "unwind" {
                continue;
            }
            let Some(raw) = directive
                .trim_start_matches('#')
                .strip_prefix("nameserver ")
            else {
                continue;
            };
            let (Ok((ip, _)), Some(link)) = (
                cli::scoped_ip(raw),
                inv.links.values().find(|l| l.name == device),
            ) else {
                continue;
            };
            groups
                .entry((&link.dev, ip.is_ipv4()))
                .or_default()
                .push(server(ip, Some(&link.dev)));
        }
        for ((dev, v4), servers) in groups {
            rows.push(json!({"row":"dns","provider":"resolvd","scope":"interface","dev":dev,
                "service":null,"view":"proposal","persistence":"runtime","family":if v4{"ipv4"}else{"ipv6"},
                "servers":servers,"search":null,"routing_domains":null,"automatic":null,"native":[]}));
        }
        rows
    };
    Ok(rows)
}
fn edit(s: &str, d: &Desired) -> String {
    let mut out = String::new();
    for line in s.split_inclusive('\n') {
        let mut w = words(line);
        let directive = w.next();
        if d.0.is_some() && directive == Some("nameserver")
            || d.1.is_some() && matches!(directive, Some("search" | "domain"))
        {
            if let Some(n) = line.find(['#', ';']) {
                out.push_str(&line[n..])
            }
        } else {
            out.push_str(line)
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n')
    }
    if let Some(ips) = &d.0 {
        for ip in ips {
            out.push_str(&format!("nameserver {ip}\n"))
        }
    }
    if let Some(domains) = &d.1
        && !domains.is_empty()
    {
        out.push_str(&format!("search {}\n", domains.join(" ")))
    }
    out
}
fn safe_file(s: &str, file: &File, directory: &File) -> Result<()> {
    let lower = s.to_ascii_lowercase();
    if lower.lines().any(|l| {
        l.trim_start().starts_with(['#', ';'])
            && [
                "generated",
                "managed by",
                "resolvconf",
                "dhclient",
                "do not edit",
                "resolvd",
                "networkmanager",
                "systemd-resolved",
            ]
            .iter()
            .any(|m| l.contains(m))
    }) {
        return Err(managed(
            "The resolver file identifies a configuration manager",
        ));
    }
    let meta = file.metadata().map_err(failure)?;
    let dir = directory.metadata().map_err(failure)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || dir.uid() != 0
        || dir.mode() & 0o022 != 0
        || meta.dev() != dir.dev()
    {
        return Err(managed(
            "Resolver file ownership, links or mount boundaries preclude atomic replacement",
        ));
    }
    #[cfg(any(target_os = "netbsd", target_os = "freebsd"))]
    for path in [
        "/var/run/resolvconf/interfaces",
        "/run/resolvconf/interfaces",
    ] {
        match fs::read_dir(path) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(managed("resolvconf has active resolver inputs"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failure(e)),
        }
    }
    #[cfg(target_os = "openbsd")]
    {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/dev/resolvd.lock")
        {
            Ok(lock)
                if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 =>
            {
                return Err(managed("OpenBSD resolvd holds the resolver lock"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(managed(
                    "Cannot establish whether resolvd controls the resolver file",
                ));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(failure)?;
        if mounts
            .lines()
            .any(|l| l.split_ascii_whitespace().nth(4) == Some(FILE))
        {
            return Err(managed("Resolver file is a mount point"));
        }
        if Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
            || Path::new("/run/NetworkManager/NetworkManager.pid").exists()
        {
            return Err(managed("An active resolver manager was detected"));
        }
    }
    Ok(())
}
fn preserve_metadata(src: &File, dst: Option<&File>) -> Result<()> {
    metadata::preserve(src, dst).map_err(|e| Error::io("resolver file metadata", e))
}
fn open_in(dir: &File, name: &CStr, flags: i32) -> Result<File> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ELOOP) {
            return Err(managed("Resolver path is a symbolic link"));
        }
        return Err(failure(error));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct Temp<'a> {
    dir: &'a File,
    name: CString,
    published: bool,
}
impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.published {
            unsafe {
                libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}
pub fn change(q: &Query, inv: &Inventory, d: Desired) -> Result<Payload> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open("/etc")
        .map_err(failure)?;
    let f = open_in(&dir, c"resolv.conf", libc::O_RDONLY)?;
    let meta = f.metadata().map_err(failure)?;
    let old = read(&f)?;
    safe_file(&old, &f, &dir)?;
    preserve_metadata(&f, None)?;
    let before = parse(&old, inv)?;
    if d.0.as_ref().is_some_and(|s| s.len() > 3)
        || d.1
            .as_ref()
            .is_some_and(|v| v.len() > 6 || v.join(" ").len() > 255)
    {
        return Err(Error::unsupported(
            "Input exceeds the portable resolver file limits",
        ));
    }
    if d.0.as_ref().is_some_and(|v| {
        v.iter()
            .any(|ip| matches!(ip,IpAddr::V6(a) if a.is_unicast_link_local()))
    }) {
        return Err(Error::unsupported(
            "A scoped resolver requires a per-link provider",
        ));
    }
    let wanted = edit(&old, &d);
    let intended = parse(&wanted, inv)?;
    let same = before["servers"] == intended["servers"] && before["search"] == intended["search"];
    let result = |state: &str, after: Option<Value>| Payload {
        kind: "mutation",
        data: json!({"status":state,"provider":"file","persistence":"persistent","target":FILE,"before":[before],"intended":[intended],"after":after.as_ref().map(|v|vec![v]),"steps":if same{vec![]}else{vec!["Atomically replace the selected resolver directives"]},"effects":["Applications may cache previous resolver settings."],"reversible":"exact_fields","verified":after.is_some()}),
        issues: vec![],
    };
    if q.flag("dry-run") {
        return Ok(result("planned", None));
    }
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Err(Error::conflict(
                "Another writer holds the resolver file lock",
            ));
        }
        return Err(failure(e));
    }
    let confirm_source = || -> Result<()> {
        let current = open_in(&dir, c"resolv.conf", libc::O_RDONLY)?;
        let latest = current.metadata().map_err(failure)?;
        if (latest.dev(), latest.ino()) != (meta.dev(), meta.ino()) {
            return Err(Error::conflict(
                "Resolver file was replaced before publication",
            ));
        }
        if (latest.ctime(), latest.ctime_nsec()) != (meta.ctime(), meta.ctime_nsec()) {
            #[cfg(not(target_os = "freebsd"))]
            return Err(Error::conflict(
                "Resolver file metadata changed before publication",
            ));
            #[cfg(target_os = "freebsd")]
            {
                // On UFS, reading extended attributes can advance ctime. Compare
                // the fields being preserved and repeat the ACL/flag/attribute checks.
                if (
                    latest.mode(),
                    latest.uid(),
                    latest.gid(),
                    latest.nlink(),
                    latest.mtime(),
                    latest.mtime_nsec(),
                ) != (
                    meta.mode(),
                    meta.uid(),
                    meta.gid(),
                    meta.nlink(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                ) {
                    return Err(Error::conflict(
                        "Resolver file metadata changed before publication",
                    ));
                }
                preserve_metadata(&current, None)?;
            }
        }
        safe_file(&old, &current, &dir)?;
        if read(&current)? != old {
            return Err(Error::conflict(
                "Resolver file contents changed before publication",
            ));
        }
        Ok(())
    };
    if same {
        confirm_source()?;
        return Ok(result("unchanged", Some(before.clone())));
    }
    let name = CString::new(format!(
        ".nesh-resolv-{}-{}",
        std::process::id(),
        time::UtcDateTime::now().unix_timestamp_nanos()
    ))
    .unwrap();
    let mut dst = open_in(&dir, &name, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY)?;
    let mut temp = Temp {
        dir: &dir,
        name,
        published: false,
    };
    dst.write_all(wanted.as_bytes()).map_err(failure)?;
    if unsafe { libc::fchown(dst.as_raw_fd(), meta.uid(), meta.gid()) } < 0 {
        return Err(failure(io::Error::last_os_error()));
    }
    dst.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(failure)?;
    preserve_metadata(&f, Some(&dst))?;
    dst.sync_all().map_err(failure)?;
    confirm_source()?;
    crate::stream::interrupt()?;
    if unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            temp.name.as_ptr(),
            dir.as_raw_fd(),
            c"resolv.conf".as_ptr(),
        )
    } != 0
    {
        return Err(failure(io::Error::last_os_error()));
    }
    temp.published = true;
    let check = (|| -> Result<Value> {
        dir.sync_all().map_err(failure)?;
        let current = open_in(&dir, c"resolv.conf", libc::O_RDONLY)?;
        let meta = current.metadata().map_err(failure)?;
        let published = dst.metadata().map_err(failure)?;
        if (meta.ino(), meta.dev()) != (published.ino(), published.dev()) {
            return Err(Error::conflict("Published resolver file was replaced"));
        }
        let contents = read(&current)?;
        if contents != wanted {
            return Err(Error::conflict("Published resolver content changed"));
        }
        parse(&contents, inv)
    })();
    let observed = check.map_err(|mut error| {
        error.exit = 8;
        error.code = "partial_change";
        error.details().target = Some(FILE.into());
        error.details().observed = open_in(&dir, c"resolv.conf", libc::O_RDONLY)
            .and_then(|file| parse(&read(&file)?, inv))
            .ok();
        error.details().hint =
            Some("Inspect the current resolver file before restoring any directives.".into());
        error
    })?;
    Ok(result("applied", Some(observed)))
}
