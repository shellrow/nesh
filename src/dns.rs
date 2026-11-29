use crate::{
    cli::{self, Query},
    error::{Error, Result},
    inspect::zone,
    model::*,
};
use serde_json::{Value, json};
use std::net::IpAddr;
#[cfg(target_os = "macos")]
mod apple;
#[cfg(all(unix, not(target_os = "macos")))]
mod file;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::subscribe as subscribe_linux;
#[cfg(any(test, windows, target_os = "linux"))]
mod transaction;
#[cfg(windows)]
mod windows;
pub fn provider() -> &'static str {
    if cfg!(windows) {
        "DNS Client"
    } else if cfg!(target_os = "macos") {
        "SystemConfiguration"
    } else if cfg!(target_os = "linux") {
        "resolver services / file"
    } else {
        "resolv.conf"
    }
}
pub fn server(ip: IpAddr, dev: Option<&str>) -> Value {
    json!({"ip":ip_value(ip,dev),"port":null,"tls_name":null})
}
pub fn inspect(q: &Query, inv: &Inventory, l: Option<&Link>) -> Result<Payload> {
    #[cfg(target_os = "macos")]
    let mut rows = apple::rows(inv)?;
    #[cfg(windows)]
    let mut rows = windows::rows(inv)?;
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut rows = file::rows(inv)?;
    #[cfg(target_os = "linux")]
    let issues = {
        let mut issues = Vec::new();
        rows.extend(linux::rows(inv, &mut issues)?);
        issues
    };
    if q.string("service").is_some() && !cfg!(target_os = "macos") {
        return Err(Error::unsupported(
            "Network service selectors require macOS",
        ));
    }
    rows.retain(|r| {
        (!q.flag("global") || r["scope"] == "global")
            && l.is_none_or(|l| r["dev"] == l.dev)
            && q.string("service").is_none_or(|s| r["service"] == s)
    });
    let devices: std::collections::HashMap<_, _> = inv
        .links
        .values()
        .map(|l| (l.dev.as_str(), l.index))
        .collect();
    rows.sort_by_cached_key(|r| {
        (
            r["scope"] != "global",
            r["dev"].as_str().and_then(|d| devices.get(d).copied()),
            r["service"].as_str().unwrap_or("").to_owned(),
            r["view"].as_str().unwrap_or("").to_owned(),
            r["family"].as_str().unwrap_or("").to_owned(),
            r["provider"].as_str().unwrap_or("").to_owned(),
        )
    });
    if rows.is_empty() && q.string("service").is_some() {
        return Err(Error::missing("DNS service not found"));
    }
    let payload = Payload::list(rows);
    #[cfg(target_os = "linux")]
    let payload = Payload { issues, ..payload };
    Ok(payload)
}
pub fn desired(q: &Query, inv: &Inventory, l: Option<&Link>) -> Result<Desired> {
    let mut servers = vec![];
    for v in q.values("server") {
        let (ip, z) = cli::scoped_ip(v)?;
        zone(ip, z, l, inv)?;
        servers.push(ip)
    }
    let search = q
        .values("search")
        .into_iter()
        .map(cli::domain)
        .collect::<Result<Vec<_>>>()?;
    let field = q.string("field");
    Ok((
        (!servers.is_empty() || matches!(field, Some("servers" | "both"))).then_some(servers),
        (!search.is_empty() || matches!(field, Some("search" | "both"))).then_some(search),
    ))
}
pub fn change(q: &Query, inv: &Inventory, l: Option<&Link>) -> Result<Payload> {
    if q.verb == "propose" {
        #[cfg(target_os = "openbsd")]
        {
            let l = l.ok_or_else(|| Error::usage("Select an interface"))?;
            let ips = desired(q, inv, Some(l))?.0.unwrap_or_default();
            let data = json!({"status":if q.flag("dry-run"){"planned"}else{"submitted"},"provider":"RTM_PROPOSAL","persistence":"runtime","target":l.dev,"before":null,"after":null,
                "intended":[{"row":"dns","provider":"resolvd","scope":"interface","dev":l.dev,"service":null,"view":"proposal","persistence":"runtime","family":if q.flag("v4"){"ipv4"}else{"ipv6"},"servers":ips.iter().map(|ip|server(*ip,Some(&l.dev))).collect::<Vec<_>>(),"search":null,"routing_domains":null,"automatic":false,"native":[]}],
                "steps":["Submit one family-specific nameserver proposal"],"effects":["resolvd decides how to use the proposal."],"verified":false,"reversible":"none"});
            if !q.flag("dry-run") {
                let fresh = crate::platform::inventory(false)?;
                if !fresh
                    .links
                    .get(&l.index)
                    .is_some_and(|v| v.same_identity(l))
                {
                    return Err(Error::conflict("Interface changed before proposal"));
                }
                crate::stream::interrupt()?;
                crate::platform::propose(l, q.flag("v4"), &ips)?
            }
            return Ok(Payload {
                kind: "mutation",
                data,
                issues: vec![],
            });
        }
        #[cfg(not(target_os = "openbsd"))]
        return Err(Error::new(
            5,
            "unsupported_operation",
            "DNS proposals require OpenBSD resolvd",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let d = desired(q, inv, l)?;
    if q.flag("global") {
        #[cfg(all(unix, not(target_os = "macos")))]
        return file::change(q, inv, d);
        #[cfg(any(target_os = "macos", windows))]
        return Err(Error::new(
            5,
            "managed_configuration",
            "Global DNS is controlled by the native service provider",
        ));
    }
    #[cfg(target_os = "macos")]
    return apple::change(q, inv, l);
    #[cfg(windows)]
    return windows::change(q, inv, l, d);
    #[cfg(target_os = "linux")]
    return linux::change(q, inv, l, d);
    #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
    {
        let _ = d;
        Err(Error::unsupported(
            "Select --global --provider file for administrator-managed resolver files",
        ))
    }
}
pub type Desired = (Option<Vec<IpAddr>>, Option<Vec<String>>);
