use super::*;
use futures_lite::future::block_on;
use std::{collections::HashMap, fs, os::unix::fs::MetadataExt};
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy, Variant};
const NM: &str = "org.freedesktop.NetworkManager";
const RES: &str = "org.freedesktop.resolve1";
const RES_MGR: &str = "org.freedesktop.resolve1.Manager";
const RES_PATH: &str = "/org/freedesktop/resolve1";
type Settings = HashMap<String, HashMap<String, OwnedVariant>>;
type DnsEx = Vec<(i32, Vec<u8>, u16, String)>;
type Domains = Vec<(String, bool)>;
fn reply_name(error: &zbus::Error) -> Option<String> {
    use zbus::DBusError;
    match error {
        zbus::Error::MethodError(name, _, _) => Some(name.to_string()),
        zbus::Error::FDO(error) => Some(error.name().to_string()),
        _ => None,
    }
}
fn bus_error(e: zbus::Error) -> Error {
    let name = reply_name(&e).unwrap_or_default();
    let (mut exit, mut code) = (7, "provider_unavailable");
    if name.ends_with("AccessDenied")
        || name.ends_with("NotAuthorized")
        || name.ends_with("PermissionDenied")
    {
        exit = 4;
        code = "permission_denied"
    } else if name == "org.freedesktop.resolve1.NoSuchLink" {
        exit = 3;
        code = "not_found"
    } else if name.ends_with("VersionIdMismatch") {
        exit = 6;
        code = "concurrent_change"
    }
    let mut err = Error::new(exit, code, e.to_string());
    err.provider = Some("D-Bus");
    if let zbus::Error::Connection(io, _) = &e {
        err.native = io.raw_os_error();
        if let Some(code) = err.native {
            err.details().native = Some(json!({"domain":"errno","code":code.to_string()}));
        }
    }
    if !name.is_empty() {
        err.details().native = Some(json!({"domain":"dbus","code":name}));
    }
    err
}
fn write_error(error: zbus::Error) -> Error {
    let uncertain = match reply_name(&error).as_deref() {
        Some(name) => matches!(
            name,
            "org.freedesktop.DBus.Error.NoReply"
                | "org.freedesktop.DBus.Error.Timeout"
                | "org.freedesktop.DBus.Error.TimedOut"
                | "org.freedesktop.DBus.Error.Disconnected"
        ),
        _ => true,
    };
    let mut error = bus_error(error);
    if uncertain {
        error.exit = 8;
        error.code = "outcome_unknown";
    }
    error
}
fn proxy<'a>(
    c: &'a Connection,
    name: &'a str,
    path: &'a str,
    iface: &'static str,
) -> Result<Proxy<'a>> {
    let builder = zbus::proxy::Builder::new(c)
        .destination(name)
        .path(path)
        .interface(iface)
        .cache_properties(zbus::proxy::CacheProperties::No);
    block_on(builder.build()).map_err(bus_error)
}
fn bus() -> Result<Option<Connection>> {
    if !std::path::Path::new("/run/dbus/system_bus_socket").exists() {
        return Ok(None);
    }
    let timeout = std::time::Duration::from_secs(5);
    let builder = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
        .method_timeout(timeout);
    block_on(futures_lite::future::or(
        async { builder.build().await.map(Some).map_err(bus_error) },
        async {
            async_io::Timer::after(timeout).await;
            let mut err = Error::new(7, "timed_out", "Timed out connecting to the system bus");
            err.provider = Some("D-Bus");
            Err(err)
        },
    ))
}
#[derive(PartialEq)]
enum Service {
    Absent,
    Local(String),
    Foreign,
    Unverifiable,
}
fn owner(c: &Connection, name: &str) -> Result<Service> {
    let p = proxy(
        c,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )?;
    // A unique bus name cannot move to a replacement daemon between the
    // namespace check and a read, write or compensation.
    let unique: String = match block_on(p.call("GetNameOwner", &(name,))) {
        Ok(owner) => owner,
        Err(ref err)
            if reply_name(err).as_deref() == Some("org.freedesktop.DBus.Error.NameHasNoOwner") =>
        {
            return Ok(Service::Absent);
        }
        Err(err) => return Err(bus_error(err)),
    };
    let pid: u32 =
        block_on(p.call("GetConnectionUnixProcessID", &(&unique,))).map_err(bus_error)?;
    // /proc/PID/ns/net is ptrace-gated. Linux also creates a distinct
    // proc_net/dev inode for each live network namespace. Compare identities
    // of two open files so namespace teardown cannot recycle the first inode.
    for path in ["ns/net", "net/dev"] {
        let Ok(local) = fs::File::open(format!("/proc/self/{path}")) else {
            continue;
        };
        let Ok(peer) = fs::File::open(format!("/proc/{pid}/{path}")) else {
            continue;
        };
        let a = local
            .metadata()
            .map_err(|e| Error::io("network namespace", e))?;
        let b = peer
            .metadata()
            .map_err(|e| Error::io("network namespace", e))?;
        return Ok(if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
            Service::Local(unique)
        } else {
            Service::Foreign
        });
    }
    Ok(Service::Unverifiable)
}
fn decode(f: i32, b: Vec<u8>) -> Result<IpAddr> {
    match f {
        libc::AF_INET if b.len() == 4 => Ok(IpAddr::from(<[u8; 4]>::try_from(b).unwrap())),
        libc::AF_INET6 if b.len() == 16 => Ok(IpAddr::from(<[u8; 16]>::try_from(b).unwrap())),
        _ => Err(Error::invalid("Resolver returned an invalid DNS address")),
    }
}
fn resolved_link(c: &Connection, owner: &str, l: &Link) -> Result<OwnedObjectPath> {
    block_on(proxy(c, owner, RES_PATH, RES_MGR)?.call("GetLink", &(l.index as i32,)))
        .map_err(bus_error)
}
fn resolved_data(c: &Connection, owner: &str, path: &str) -> Result<(DnsEx, Domains)> {
    let p = proxy(c, owner, path, "org.freedesktop.resolve1.Link")?;
    let ips: DnsEx = block_on(p.get_property("DNSEx")).map_err(bus_error)?;
    let d: Domains = block_on(p.get_property("Domains")).map_err(bus_error)?;
    Ok((ips, d))
}
fn resolved_row(l: &Link, ips: &DnsEx, d: &Domains) -> Result<Value> {
    let mut servers = vec![];
    for (f, b, port, tls) in ips {
        let mut s = server(decode(*f, b.clone())?, Some(&l.dev));
        s["port"] = json!((*port != 0).then_some(port));
        s["tls_name"] = json!((!tls.is_empty()).then_some(tls));
        servers.push(s)
    }
    Ok(
        json!({"row":"dns","provider":"systemd-resolved","view":"active","scope":"interface","dev":l.dev,"service":null,"family":null,"persistence":"runtime","servers":servers,"search":d.iter().filter(|(_,r)|!*r).map(|(d,_)|d).collect::<Vec<_>>(),"routing_domains":d.iter().filter(|(_,r)|*r).map(|(d,_)|d).collect::<Vec<_>>(),"automatic":null,"native":[]}),
    )
}
fn devices(c: &Connection, owner: &str) -> Result<Vec<OwnedObjectPath>> {
    block_on(proxy(c, owner, "/org/freedesktop/NetworkManager", NM)?.call("GetDevices", &()))
        .map_err(bus_error)
}
fn nm_device<'a>(c: &'a Connection, owner: &'a str, path: &'a str) -> Result<Proxy<'a>> {
    proxy(c, owner, path, "org.freedesktop.NetworkManager.Device")
}
fn applied(p: &Proxy) -> Result<(Settings, u64)> {
    block_on(p.call("GetAppliedConnection", &(0u32,))).map_err(bus_error)
}
fn strings(data: &HashMap<String, OwnedVariant>, k: &str) -> Result<Vec<String>> {
    data.get(k)
        .map(|v| {
            v.try_clone()
                .and_then(Vec::<String>::try_from)
                .map_err(|e| Error::invalid(e.to_string()))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}
fn nm_servers(data: &HashMap<String, OwnedVariant>, v6: bool) -> Result<Vec<String>> {
    if data.contains_key("dns-data") {
        return strings(data, "dns-data");
    }
    let Some(v) = data.get("dns") else {
        return Ok(vec![]);
    };
    let v = v.try_clone().map_err(|e| Error::invalid(e.to_string()))?;
    if v6 {
        Vec::<Vec<u8>>::try_from(v)
            .map_err(|e| Error::invalid(e.to_string()))?
            .into_iter()
            .map(|b| decode(libc::AF_INET6, b).map(|ip| ip.to_string()))
            .collect()
    } else {
        Ok(Vec::<u32>::try_from(v)
            .map_err(|e| Error::invalid(e.to_string()))?
            .into_iter()
            .map(|v| std::net::Ipv4Addr::from(v.to_ne_bytes()).to_string())
            .collect())
    }
}
fn nm_server(s: &str, l: &Link) -> Result<Value> {
    let (literal, tls) = s
        .split_once('#')
        .map_or((s, None), |(host, name)| (host, Some(name)));
    let uri = literal
        .strip_prefix("dns+udp://")
        .or_else(|| literal.strip_prefix("dns+tls://"));
    let mut port = None;
    let host = match uri {
        None => literal,
        Some(authority) => {
            if let Ok(sock) = authority.parse::<std::net::SocketAddr>() {
                let mut v = server(sock.ip(), Some(&l.dev));
                v["port"] = json!(sock.port());
                v["tls_name"] = json!(tls);
                return Ok(v);
            }
            if literal.starts_with("dns+tls://") {
                port = Some(853);
            }
            authority
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(authority)
        }
    };
    let (ip, _) = cli::scoped_ip(host)
        .map_err(|_| Error::invalid("Invalid NetworkManager DNS server address"))?;
    let mut v = server(ip, Some(&l.dev));
    v["port"] = json!(port);
    v["tls_name"] = json!(tls);
    Ok(v)
}

fn nm_active(c: &Connection, p: &Proxy, l: &Link, v6: bool) -> Result<Option<Value>> {
    let path: OwnedObjectPath =
        block_on(p.get_property(if v6 { "Ip6Config" } else { "Ip4Config" })).map_err(bus_error)?;
    if path.as_str() == "/" {
        return Ok(None);
    }
    let cfg = proxy(
        c,
        p.destination().as_str(),
        &path,
        if v6 {
            "org.freedesktop.NetworkManager.IP6Config"
        } else {
            "org.freedesktop.NetworkManager.IP4Config"
        },
    )?;
    let servers = if v6 {
        let rows: Vec<Vec<u8>> = block_on(cfg.get_property("Nameservers")).map_err(bus_error)?;
        rows.into_iter()
            .map(|bytes| decode(libc::AF_INET6, bytes).map(|ip| server(ip, Some(&l.dev))))
            .collect::<Result<Vec<_>>>()?
    } else {
        let rows: Vec<HashMap<String, OwnedVariant>> =
            block_on(cfg.get_property("NameserverData")).map_err(bus_error)?;
        rows.iter()
            .map(|r| {
                let value = r
                    .get("uri")
                    .or_else(|| r.get("address"))
                    .and_then(|v| <&str>::try_from(v).ok())
                    .ok_or_else(|| {
                        Error::invalid("NetworkManager returned a DNS server without an address")
                    })?;
                nm_server(value, l)
            })
            .collect::<Result<Vec<_>>>()?
    };
    let searches: Vec<String> = block_on(cfg.get_property("Searches")).map_err(bus_error)?;
    let domains: Vec<String> = block_on(cfg.get_property("Domains")).map_err(bus_error)?;
    let priority: i32 = block_on(cfg.get_property("DnsPriority")).map_err(bus_error)?;
    let mut native = vec![json!({"name":"dns_priority","value":priority.to_string()})];
    for domain in &domains {
        native.push(json!({"name":"domain","value":domain}));
    }
    let routing: std::collections::BTreeSet<_> = searches
        .iter()
        .chain(&domains)
        .filter_map(|s| s.strip_prefix('~'))
        .collect();
    Ok(Some(
        json!({"row":"dns","provider":"NetworkManager","scope":"interface","dev":l.dev,"service":null,
        "view":"active","persistence":"provider_managed","family":if v6{"ipv6"}else{"ipv4"},
        "servers":servers,"search":searches.iter().filter(|s|!s.starts_with('~')).collect::<Vec<_>>(),
        "routing_domains":routing,"automatic":null,"native":native}),
    ))
}
fn nm_rows(l: &Link, settings: &Settings) -> Result<Vec<Value>> {
    let mut rows = vec![];
    for family in ["ipv4", "ipv6"] {
        let Some(d) = settings.get(family) else {
            continue;
        };
        let servers = nm_servers(d, family == "ipv6")?
            .iter()
            .map(|s| nm_server(s, l))
            .collect::<Result<Vec<_>>>()?;
        let domains = strings(d, "dns-search")?;
        let ignore = d
            .get("ignore-auto-dns")
            .and_then(|v| bool::try_from(v).ok())
            .unwrap_or(false);
        rows.push(json!({"row":"dns","dev":l.dev,"provider":"NetworkManager","scope":"interface","view":"configured","persistence":"runtime","service":null,"family":family,"servers":servers,"search":domains.iter().filter(|s|!s.starts_with('~')).collect::<Vec<_>>(),"routing_domains":domains.iter().filter_map(|s|s.strip_prefix('~')).collect::<Vec<_>>(),"automatic":!ignore,"native":[]}));
    }
    Ok(rows)
}
pub fn rows(inv: &Inventory, issues: &mut Vec<Value>) -> Result<Vec<Value>> {
    let c = match bus() {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(vec![]),
        Err(e) if bus_stopped(&e) => {
            issues.push(issue(
                "provider_unavailable",
                "/items",
                "The system bus is offline",
            ));
            return Ok(vec![]);
        }
        Err(e) => return Err(e),
    };
    let mut out = vec![];
    let resolved = owner(&c, RES)?;
    let nm = owner(&c, NM)?;
    for (name, state) in [(RES, &resolved), (NM, &nm)] {
        if matches!(state, Service::Unverifiable | Service::Foreign) {
            let reason = if *state == Service::Foreign {
                "belongs to another network namespace"
            } else {
                "network namespace is not visible to this user"
            };
            issues.push(issue(
                "provider_scope",
                "/items",
                &format!("{name}: {reason}"),
            ));
        }
    }
    if let Service::Local(resolver) = resolved {
        for l in inv.links.values() {
            let path = match resolved_link(&c, &resolver, l) {
                Ok(p) => p,
                Err(e) if e.code == "not_found" => continue,
                Err(e) => return Err(e),
            };
            let (ips, d) = resolved_data(&c, &resolver, &path)?;
            out.push(resolved_row(l, &ips, &d)?);
        }
    }
    if let Service::Local(manager) = nm {
        for path in devices(&c, &manager)? {
            let p = nm_device(&c, &manager, &path)?;
            let state: u32 = block_on(p.get_property("State")).map_err(bus_error)?;
            if state != 100 {
                continue;
            }
            let n: String = block_on(p.get_property("Interface")).map_err(bus_error)?;
            if let Some(l) = inv.links.values().find(|l| l.name == n) {
                out.extend(nm_rows(l, &applied(&p)?.0)?);
                for v6 in [false, true] {
                    out.extend(nm_active(&c, &p, l, v6)?);
                }
            }
        }
    }
    Ok(out)
}
fn insert(d: &mut HashMap<String, OwnedVariant>, key: &str, v: Variant) -> Result<()> {
    d.insert(
        key.into(),
        OwnedVariant::try_from(v).map_err(|e| Error::invalid(e.to_string()))?,
    );
    Ok(())
}
fn nm_change(q: &Query, c: &Connection, l: &Link, p: &Proxy, d: Desired) -> Result<Payload> {
    let (mut config, version) = applied(p)?;
    let before = nm_rows(l, &config)?;
    let active: OwnedObjectPath =
        block_on(p.get_property("ActiveConnection")).map_err(bus_error)?;
    let profile: OwnedObjectPath = block_on(
        proxy(
            c,
            p.destination().as_str(),
            &active,
            "org.freedesktop.NetworkManager.Connection.Active",
        )?
        .get_property("Connection"),
    )
    .map_err(bus_error)?;
    let baseline: Settings = block_on(
        proxy(
            c,
            p.destination().as_str(),
            &profile,
            "org.freedesktop.NetworkManager.Settings.Connection",
        )?
        .call("GetSettings", &()),
    )
    .map_err(bus_error)?;
    for family in ["ipv4", "ipv6"] {
        let Some(s) = config.get_mut(family) else {
            continue;
        };
        let base = baseline.get(family);
        if s.get("method")
            .and_then(|v| <&str>::try_from(v).ok())
            .is_some_and(|m| matches!(m, "disabled" | "ignore"))
        {
            if d.0
                .as_ref()
                .is_some_and(|ips| ips.iter().any(|ip| ip.is_ipv6() == (family == "ipv6")))
            {
                return Err(Error::unsupported("Requested DNS family is disabled"));
            }
            continue;
        }
        let was = s
            .get("ignore-auto-dns")
            .and_then(|v| bool::try_from(v).ok())
            .unwrap_or(false);
        let inherit = base
            .and_then(|b| b.get("ignore-auto-dns"))
            .and_then(|v| bool::try_from(v).ok())
            .unwrap_or(false);
        let ignore = if q.verb == "set" { true } else { inherit };
        let automatic = s
            .get("method")
            .and_then(|v| <&str>::try_from(v).ok())
            .is_some_and(|s| matches!(s, "dhcp" | "auto"));
        if was != ignore && automatic && (d.0.is_none() || d.1.is_none()) {
            return Err(Error::unsupported(
                "NetworkManager couples automatic servers and search domains through ignore-auto-dns. Specify both fields.",
            ));
        }
        s.insert("ignore-auto-dns".into(), OwnedVariant::from(ignore));
        if let Some(ips) = &d.0 {
            s.remove("dns-data");
            s.remove("dns");
            if q.verb == "clear" {
                for k in ["dns", "dns-data"] {
                    if let Some(v) = base.and_then(|b| b.get(k)) {
                        s.insert(
                            k.into(),
                            v.try_clone().map_err(|e| Error::invalid(e.to_string()))?,
                        );
                    }
                }
            } else if family == "ipv4" {
                insert(
                    s,
                    "dns",
                    Variant::from(
                        ips.iter()
                            .filter_map(|ip| {
                                if let IpAddr::V4(v) = ip {
                                    Some(u32::from_ne_bytes(v.octets()))
                                } else {
                                    None
                                }
                            })
                            .collect::<Vec<_>>(),
                    ),
                )?
            } else {
                insert(
                    s,
                    "dns",
                    Variant::from(
                        ips.iter()
                            .filter_map(|ip| {
                                if let IpAddr::V6(v) = ip {
                                    Some(v.octets().to_vec())
                                } else {
                                    None
                                }
                            })
                            .collect::<Vec<_>>(),
                    ),
                )?
            }
        }
        if let Some(domains) = &d.1 {
            let mut kept = strings(s, "dns-search")?
                .into_iter()
                .filter(|v| v.starts_with('~'))
                .collect::<Vec<_>>();
            if q.verb == "clear" {
                if let Some(b) = base {
                    kept.extend(
                        strings(b, "dns-search")?
                            .into_iter()
                            .filter(|v| !v.starts_with('~')),
                    )
                }
            } else {
                kept.extend(domains.clone())
            }
            insert(s, "dns-search", Variant::from(kept))?;
        }
    }
    let mut plan = crate::change::Plan::new(l, "DNS", "NetworkManager");
    plan.before = before;
    plan.intended = nm_rows(l, &config)?;
    if plan.before != plan.intended {
        plan.steps
            .push("Reapply the active connection using its expected version ID".into())
    }
    if q.flag("dry-run") {
        return Ok(plan.result("planned", None));
    }
    let current = || applied(p).and_then(|(s, version)| Ok((nm_rows(l, &s)?, version)));
    if plan.before == plan.intended {
        let (confirmed, latest) = current()?;
        if latest != version || confirmed != plan.before {
            return Err(Error::conflict(
                "Applied connection changed during preparation",
            ));
        }
        return Ok(plan.result("unchanged", Some(confirmed)));
    }
    crate::stream::interrupt()?;
    crate::change::fresh(l)?;
    if let Err(error) = block_on(p.call::<_, _, ()>("Reapply", &(config, version, 0u32))) {
        let error = write_error(error);
        if error.code == "outcome_unknown"
            && let Ok((rows, _)) = current()
            && rows == plan.intended
        {
            return Ok(plan.result("applied", Some(rows)));
        }
        return Err(error);
    }
    let (after, _) = current().map_err(|_| {
        Error::new(
            8,
            "outcome_unknown",
            "Cannot verify the reapplied connection",
        )
    })?;
    if after != plan.intended {
        return Err(Error::new(
            8,
            "partial_change",
            "NetworkManager accepted the change but readback differs",
        ));
    }
    Ok(plan.result("applied", Some(after)))
}
pub fn change(q: &Query, _: &Inventory, l: Option<&Link>, d: Desired) -> Result<Payload> {
    let l = l.ok_or_else(|| Error::unsupported("Linux per-link DNS requires --dev"))?;
    let c = bus()?
        .ok_or_else(|| Error::new(7, "provider_unavailable", "No system bus for per-link DNS"))?;
    let nm = owner(&c, NM)?;
    if nm == Service::Unverifiable {
        return Err(Error::new(
            5,
            "managed_configuration",
            "Cannot establish the network namespace of the active NetworkManager provider",
        ));
    }
    if let Service::Local(manager) = nm {
        for path in devices(&c, &manager)? {
            let p = nm_device(&c, &manager, &path)?;
            let name: String = block_on(p.get_property("Interface")).map_err(bus_error)?;
            if name != l.name {
                continue;
            }
            let managed: bool = block_on(p.get_property("Managed")).map_err(bus_error)?;
            if managed {
                return nm_change(q, &c, l, &p, d);
            }
        }
    }
    let Service::Local(resolver) = owner(&c, RES)? else {
        return Err(Error::new(
            5,
            "managed_configuration",
            "A controlling resolver in this network namespace could not be established",
        ));
    };
    if std::path::Path::new(&format!("/run/systemd/netif/links/{}", l.index)).exists() {
        return Err(Error::new(
            5,
            "managed_configuration",
            "systemd-networkd owns this link's resolver settings",
        ));
    }
    let path = resolved_link(&c, &resolver, l)?;
    let mgr = proxy(&c, &resolver, RES_PATH, RES_MGR)?;
    let (old_ips, old_domains) = resolved_data(&c, &resolver, &path)?;
    let mut ips = old_ips.clone();
    let mut domains = old_domains.clone();
    if let Some(v) = d.0 {
        ips = v
            .into_iter()
            .map(|ip| match ip {
                IpAddr::V4(v) => (libc::AF_INET, v.octets().to_vec(), 0, String::new()),
                IpAddr::V6(v) => (libc::AF_INET6, v.octets().to_vec(), 0, String::new()),
            })
            .collect()
    }
    if let Some(v) = d.1 {
        domains.retain(|(_, r)| *r);
        domains.extend(v.into_iter().map(|s| (s, false)))
    }
    let mut plan = crate::change::Plan::new(l, "DNS", "systemd-resolved");
    plan.before = vec![resolved_row(l, &old_ips, &old_domains)?];
    plan.intended = vec![resolved_row(l, &ips, &domains)?];
    if ips != old_ips {
        plan.steps.push("SetLinkDNSEx".into())
    }
    if domains != old_domains {
        plan.steps.push("SetLinkDomains".into())
    }
    if q.flag("dry-run") {
        return Ok(plan.result("planned", None));
    }
    #[derive(PartialEq)]
    enum Setting {
        Servers(DnsEx),
        Domains(Domains),
    }
    let fields = [
        ("servers", Setting::Servers(old_ips), Setting::Servers(ips)),
        (
            "domains",
            Setting::Domains(old_domains),
            Setting::Domains(domains),
        ),
    ];
    let idx = l.index as i32;
    let values = super::transaction::apply(
        &fields,
        |field| {
            let (servers, domains) = resolved_data(&c, &resolver, &path)?;
            Ok(if field == "servers" {
                Setting::Servers(servers)
            } else {
                Setting::Domains(domains)
            })
        },
        |_, _, desired| {
            crate::change::fresh(l)?;
            match desired {
                Setting::Servers(value) => {
                    block_on(mgr.call::<_, _, ()>("SetLinkDNSEx", &(idx, value)))
                        .map_err(write_error)
                }
                Setting::Domains(value) => {
                    block_on(mgr.call::<_, _, ()>("SetLinkDomains", &(idx, value)))
                        .map_err(write_error)
                }
            }
        },
    )?;
    let [Setting::Servers(servers), Setting::Domains(domains)] = values.as_slice() else {
        return Err(Error::new(
            9,
            "internal_error",
            "Unexpected resolver readback fields",
        ));
    };
    let status = if plan.steps.is_empty() {
        "unchanged"
    } else {
        "applied"
    };
    Ok(plan.result(status, Some(vec![resolved_row(l, servers, domains)?])))
}

// dbus-daemon may leave its socket path behind during shutdown.
fn bus_stopped(error: &Error) -> bool {
    matches!(error.native, Some(libc::ENOENT | libc::ECONNREFUSED))
}

pub(crate) fn subscribe(
    tx: std::sync::mpsc::SyncSender<u8>,
    lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Option<std::thread::JoinHandle<()>>> {
    use futures_lite::{StreamExt, future, stream};
    use std::sync::atomic::Ordering;
    let c = match bus() {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(None),
        Err(e) if bus_stopped(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let matches = |rule: &'static str| {
        future::block_on(zbus::MessageStream::for_match_rule(
            rule,
            &c,
            std::num::NonZeroUsize::new(64),
        ))
        .map_err(bus_error)
    };
    let nm = matches(
        "type='signal',sender='org.freedesktop.NetworkManager',path_namespace='/org/freedesktop/NetworkManager'",
    )?;
    let resolve = matches(
        "type='signal',sender='org.freedesktop.resolve1',path_namespace='/org/freedesktop/resolve1'",
    )?;
    let ownership = matches(
        "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',interface='org.freedesktop.DBus'",
    )?;
    let worker = std::thread::spawn(move || {
        let mut streams = stream::or(stream::or(nm, resolve), ownership);
        future::block_on(async {
            while !stop.load(Ordering::Acquire) {
                let next = future::or(async { Some(streams.next().await) }, async {
                    async_io::Timer::after(std::time::Duration::from_millis(100)).await;
                    None
                })
                .await;
                let Some(result) = next else { continue };
                let Some(Ok(message)) = result else {
                    lost.store(true, Ordering::Release);
                    break;
                };
                if message
                    .header()
                    .member()
                    .is_some_and(|member| member.as_str() == "NameOwnerChanged")
                {
                    if let Ok((name, _, _)) =
                        message.body().deserialize::<(String, String, String)>()
                        && matches!(name.as_str(), NM | RES)
                    {
                        lost.store(true, Ordering::Release);
                    }
                } else if tx.try_send(crate::platform::DNS_HINT).is_err() {
                    lost.store(true, Ordering::Release);
                }
            }
        });
    });
    Ok(Some(worker))
}
