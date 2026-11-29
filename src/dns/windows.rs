use super::*;
use std::{ffi::c_void, io, ptr};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::*, Networking::WinSock::*, System::Registry::*,
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn status(rc: u32) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::io(
            "DNS Client",
            io::Error::from_raw_os_error(rc as i32),
        ))
    }
}
fn reg(key: &str, field: &str) -> Result<Option<String>> {
    let key = wide(key);
    let field = wide(field);
    let mut size = 0;
    let mut ty = 0;
    let get = |buf: *mut c_void, n: &mut u32, t: &mut u32| unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            field.as_ptr(),
            RRF_RT_REG_SZ,
            t,
            buf,
            n,
        )
    };
    let rc = get(ptr::null_mut(), &mut size, &mut ty);
    if rc == 2 || rc == 3 {
        return Ok(None);
    }
    status(rc)?;
    if size > 65536 || size % 2 != 0 {
        return Err(Error::invalid("Invalid DNS string size"));
    }
    let mut buf = vec![0u16; size as usize / 2 + 1];
    status(get(buf.as_mut_ptr().cast(), &mut size, &mut ty))?;
    Ok(Some(String::from_utf16_lossy(
        &buf[..buf.iter().position(|v| *v == 0).unwrap_or(buf.len())],
    )))
}
fn parts(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace())
        .filter(|v| !v.is_empty())
}
fn configured(l: &Link, v6: bool) -> Result<Value> {
    let key = format!(
        "SYSTEM\\CurrentControlSet\\Services\\{}\\Parameters\\Interfaces\\{{{}}}",
        if v6 { "Tcpip6" } else { "Tcpip" },
        &l.dev[5..]
    );
    let addresses = reg(&key, "NameServer")?.filter(|s| !s.is_empty());
    let servers = addresses
        .as_ref()
        .map(|s| {
            parts(s)
                .map(|s| {
                    let (ip, _) = cli::scoped_ip(s)?;
                    Ok(server(ip, Some(&l.dev)))
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let search = reg(&key, "SearchList")?
        .filter(|s| !s.is_empty())
        .map(|s| parts(&s).map(str::to_owned).collect::<Vec<_>>());
    Ok(
        json!({"row":"dns","provider":"DNS Client","scope":"interface","dev":l.dev,"service":null,"view":"configured","persistence":"persistent","family":if v6{"ipv6"}else{"ipv4"},"servers":servers,"search":search,"routing_domains":null,"automatic":null,"native":[]}),
    )
}
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

// IP Helper owns the terminated string until its settings object is freed.
unsafe fn dns_string(ptr: *const u16) -> Result<Option<String>> {
    if ptr.is_null() {
        return Ok(None);
    }
    let len = (0..32768)
        .find(|i| unsafe { *ptr.add(*i) == 0 })
        .ok_or_else(|| Error::invalid("Unterminated DNS Client string"))?;
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(ptr, len) })
        .map_err(|_| Error::invalid("Invalid DNS Client UTF-16"))?;
    Ok((!text.is_empty()).then_some(text))
}

fn global() -> Result<Vec<Value>> {
    let mut settings = DNS_SETTINGS {
        Version: DNS_SETTINGS_VERSION1,
        ..Default::default()
    };
    status(unsafe { GetDnsSettings(&mut settings) })?;
    let search = unsafe { dns_string(settings.SearchList) };
    let domain = unsafe { dns_string(settings.Domain) };
    unsafe { FreeDnsSettings(&mut settings) };
    let native = domain?
        .into_iter()
        .map(|s| json!({"name":"domain","value":s}))
        .collect::<Vec<_>>();
    let mut rows = vec![
        json!({"row":"dns","provider":"DNS Client","scope":"global","dev":null,
        "service":null,"view":"configured","persistence":"provider_managed","family":null,"servers":null,
        "search":search?.map(|s|parts(&s).map(str::to_owned).collect::<Vec<_>>()),"routing_domains":null,"automatic":null,"native":native}),
    ];
    let enforced = reg(POLICY, "NameServer")?;
    let suffixes = reg(POLICY, "SearchList")?;
    if enforced.is_some() || suffixes.is_some() {
        let servers = enforced
            .map(|s| {
                parts(&s)
                    .map(|literal| {
                        let (ip, _) = cli::scoped_ip(literal)
                            .map_err(|_| Error::invalid("Invalid DNS policy server"))?;
                        Ok(server(ip, None))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        rows.push(json!({"row":"dns","provider":"Group Policy","scope":"global","dev":null,"service":null,
            "view":"configured","persistence":"provider_managed","family":null,"servers":servers,
            "search":suffixes.map(|s|parts(&s).map(str::to_owned).collect::<Vec<_>>()),"routing_domains":null,
            "automatic":null,"native":[]}));
    }
    Ok(rows)
}
fn adapter_settings(l: &Link) -> Result<Vec<Value>> {
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    let code = unsafe { GetInterfaceDnsSettings(crate::platform::guid(l)?, &mut settings) };
    // Some pseudo-interfaces have no registered DNS Client configuration.
    if code == 1168 || code == 2 {
        return Ok(vec![]);
    }
    status(code)?;
    let result = (|| {
        let mut attrs = Vec::new();
        for (field, ptr) in [
            ("adapter_domain", settings.Domain),
            ("adapter_search_list", settings.SearchList),
        ] {
            if let Some(s) = unsafe { dns_string(ptr) }? {
                attrs.push(json!({"name":field,"value":s}));
            }
        }
        Ok(attrs)
    })();
    unsafe { FreeInterfaceDnsSettings(&mut settings) };
    result
}
fn active(inv: &Inventory) -> Result<Vec<Value>> {
    let mut size = 16384;
    for _ in 0..4 {
        if size > 16 * 1024 * 1024 {
            return Err(Error::new(
                7,
                "resource_limit",
                "Adapter list exceeds size limit",
            ));
        }
        // u64 backing storage satisfies the ABI alignment for adapter and socket records.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST,
                ptr::null(),
                head,
                &mut size,
            )
        };
        if rc == 111 {
            continue;
        }
        if rc == 232 {
            return Ok(vec![]);
        }
        status(rc)?;
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let within = |p: usize, n: usize| p >= start && p.checked_add(n).is_some_and(|v| v <= end);
        let mut a = head;
        let mut out = vec![];
        let mut count = 0;
        while !a.is_null() {
            count += 1;
            if count > 65536
                || !a.is_aligned()
                || !within(a as usize, std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>())
            {
                return Err(Error::invalid("Invalid adapter list"));
            }
            let r = unsafe { &*a };
            a = r.Next;
            let index = unsafe { r.Anonymous1.Anonymous.IfIndex };
            let Some(l) = inv
                .ip_interfaces
                .get(&(index, true))
                .or_else(|| inv.ip_interfaces.get(&(r.Ipv6IfIndex, false)))
                .and_then(|(index, _)| inv.links.get(index))
            else {
                continue;
            };
            let mut servers = vec![];
            let mut next = r.FirstDnsServerAddress;
            while !next.is_null() {
                if !next.is_aligned()
                    || servers.len() >= 1024
                    || !within(
                        next as usize,
                        std::mem::size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(),
                    )
                {
                    return Err(Error::invalid("Invalid DNS server list"));
                }
                let s = unsafe { &*next };
                next = s.Next;
                let p = s.Address.lpSockaddr;
                let length = usize::try_from(s.Address.iSockaddrLength).unwrap_or(0);
                if !p.is_aligned() || length < 2 || !within(p as usize, length) {
                    return Err(Error::invalid("Truncated DNS address"));
                }
                let ip = unsafe {
                    match (*p).sa_family {
                        AF_INET
                            if p.cast::<SOCKADDR_IN>().is_aligned()
                                && length >= std::mem::size_of::<SOCKADDR_IN>() =>
                        {
                            IpAddr::from(
                                (*p.cast::<SOCKADDR_IN>())
                                    .sin_addr
                                    .S_un
                                    .S_addr
                                    .to_ne_bytes(),
                            )
                        }
                        AF_INET6
                            if p.cast::<SOCKADDR_IN6>().is_aligned()
                                && length >= std::mem::size_of::<SOCKADDR_IN6>() =>
                        {
                            IpAddr::from((*p.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte)
                        }
                        _ => return Err(Error::invalid("Invalid DNS server address")),
                    }
                };
                servers.push(server(ip, Some(&l.dev)));
            }
            let attrs = adapter_settings(l)?;
            out.push(json!({"row":"dns","provider":"GetAdaptersAddresses","scope":"interface","dev":l.dev,"service":null,"view":"active","persistence":"provider_managed","family":null,"servers":servers,"search":null,"routing_domains":null,"automatic":null,"native":attrs}));
        }
        return Ok(out);
    }
    Err(Error::new(
        7,
        "resource_limit",
        "Adapter list kept growing during enumeration",
    ))
}
pub fn rows(inv: &Inventory) -> Result<Vec<Value>> {
    let mut rows = global()?;
    rows.extend(active(inv)?);
    for l in inv.links.values() {
        for v6 in [false, true] {
            if (if v6 { l.index_v6 } else { l.index_v4 }).is_some() {
                rows.push(configured(l, v6)?);
            }
        }
    }
    Ok(rows)
}
fn set(l: &Link, v6: bool, servers: Option<&Value>, search: Option<&Value>) -> Result<()> {
    let encode = |v: &Value, server: bool| {
        wide(
            &v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    if server {
                        r["ip"]["address"].as_str()
                    } else {
                        r.as_str()
                    }
                })
                .collect::<Vec<_>>()
                .join(","),
        )
    };
    let mut ips = servers.map(|v| encode(v, true));
    let mut domains = search.map(|v| encode(v, false));
    let settings = DNS_INTERFACE_SETTINGS {
        Version: 1,
        Flags: u64::from(
            if v6 { DNS_SETTING_IPV6 } else { 0 }
                | if ips.is_some() {
                    DNS_SETTING_NAMESERVER
                } else {
                    0
                }
                | if domains.is_some() {
                    DNS_SETTING_SEARCHLIST
                } else {
                    0
                },
        ),
        NameServer: ips.as_mut().map_or(ptr::null_mut(), |v| v.as_mut_ptr()),
        SearchList: domains.as_mut().map_or(ptr::null_mut(), |v| v.as_mut_ptr()),
        ..Default::default()
    };
    status(unsafe { SetInterfaceDnsSettings(crate::platform::guid(l)?, &settings) })
}
pub fn change(q: &Query, _: &Inventory, l: Option<&Link>, d: Desired) -> Result<Payload> {
    let l = l.ok_or_else(|| Error::unsupported("Windows DNS changes require --dev"))?;
    if let Some(ips) = &d.0
        && ips
            .windows(2)
            .filter(|p| p[0].is_ipv4() != p[1].is_ipv4())
            .count()
            > 1
    {
        return Err(Error::unsupported(
            "Interleaved IP-family order cannot be represented by DNS Client",
        ));
    }
    for (k, requested) in [("NameServer", d.0.is_some()), ("SearchList", d.1.is_some())] {
        if requested && reg(POLICY, k)?.is_some() {
            return Err(Error::new(
                5,
                "managed_configuration",
                "DNS settings are enforced by Group Policy",
            ));
        }
    }
    let mut plan = crate::change::Plan::new(l, "DNS", "DNS Client");
    plan.persistence = "persistent";
    let mut edits = vec![];
    for v6 in [false, true] {
        let ips = d.0.as_ref().map(|ips| {
            ips.iter()
                .filter(|ip| ip.is_ipv6() == v6)
                .map(|ip| server(*ip, Some(&l.dev)))
                .collect::<Vec<_>>()
        });
        if (if v6 { l.index_v6 } else { l.index_v4 }).is_none() {
            if ips.is_some_and(|v| !v.is_empty()) {
                return Err(Error::unsupported(
                    "Requested DNS server family is disabled",
                ));
            }
            continue;
        }
        let before = configured(l, v6)?;
        let mut after = before.clone();
        if let Some(s) = ips {
            after["servers"] = json!((!s.is_empty()).then_some(s))
        }
        if let Some(s) = &d.1 {
            after["search"] = json!((!s.is_empty()).then_some(s))
        }
        if before != after {
            plan.steps
                .push(format!("Set {} manual DNS fields", after["family"]));
        }
        edits.push((
            if v6 { "ipv6" } else { "ipv4" },
            before.clone(),
            after.clone(),
        ));
        plan.before.push(before);
        plan.intended.push(after);
    }
    if q.flag("dry-run") {
        return Ok(plan.result("planned", None));
    }
    let after = super::transaction::apply(
        &edits,
        |family| configured(l, family == "ipv6"),
        |family, before, after| {
            set(
                l,
                family == "ipv6",
                (after["servers"] != before["servers"]).then_some(&after["servers"]),
                (after["search"] != before["search"]).then_some(&after["search"]),
            )
        },
    )?;
    let status = if plan.steps.is_empty() {
        "unchanged"
    } else {
        "applied"
    };
    Ok(plan.result(status, Some(after)))
}
