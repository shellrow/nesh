use crate::{
    cli::{self, Query},
    error::{Error, Result},
    inspect,
    model::*,
    platform,
};
#[cfg(not(target_os = "linux"))]
use platform as routing;
#[cfg(target_os = "linux")]
use platform::linux as routing;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
pub struct Plan {
    pub provider: &'static str,
    pub target: String,
    pub before: Vec<Value>,
    pub intended: Vec<Value>,
    pub steps: Vec<String>,
    pub effects: Vec<String>,
    pub persistence: &'static str,
    pub reversible: &'static str,
}
impl Plan {
    pub fn new(l: &Link, resource: &str, provider: &'static str) -> Self {
        Self {
            provider,
            target: format!("{} {resource}", l.dev).trim_end().into(),
            before: vec![],
            intended: vec![],
            steps: vec![],
            effects: vec![],
            persistence: "runtime",
            reversible: "exact_fields",
        }
    }
    pub fn result(&self, status: &str, after: Option<Vec<Value>>) -> Payload {
        Payload {
            kind: "mutation",
            data: json!({"status":status,"provider":self.provider,"persistence":self.persistence,"target":self.target,
        "before":self.before,"intended":self.intended,"after":after,"steps":self.steps,"effects":self.effects,"verified":after.is_some(),"reversible":self.reversible}),
            issues: vec![],
        }
    }
}
pub(crate) fn fresh(l: &Link) -> Result<(Inventory, Link)> {
    let inv = platform::inventory(false)?;
    let found = inv
        .links
        .get(&l.index)
        .filter(|v| l.same_identity(v))
        .ok_or_else(|| {
            Error::new(
                6,
                "stale_target",
                format!("Interface {} changed since preparation", l.dev),
            )
        })?
        .clone();
    Ok((inv, found))
}
fn uncertain(message: impl Into<String>, target: &str) -> Error {
    let mut e = Error::new(8, "outcome_unknown", message);
    e.details().target = Some(target.into());
    e.rollback = Some(Box::new(
        json!({"status":"unknown","restored":[],"outstanding":[target],"recovery":format!("Inspect {target} and reconcile its current fields with the before-image.")}),
    ));
    e
}
fn readback<T>(
    mut read: impl FnMut() -> Result<T>,
    matches: impl Fn(&T) -> bool,
    target: &str,
) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut wait = Duration::from_millis(20);
    loop {
        let result = read();
        if let Ok(v) = result
            && matches(&v)
        {
            return Ok(v);
        }
        if Instant::now() >= deadline {
            return Err(uncertain(
                "Readback did not establish the requested state",
                target,
            ));
        }
        std::thread::sleep(wait.min(deadline.saturating_duration_since(Instant::now())));
        wait = (wait * 2).min(Duration::from_millis(500));
    }
}
// A lost ACK does not authorize resubmission. An independent read of the
// exact key may establish that the original request reached its postcondition.
fn reconcile_ack(
    result: Result<()>,
    verify: impl FnOnce() -> Result<()>,
    target: &str,
) -> Result<()> {
    match result {
        Err(mut e) if e.code == "outcome_unknown" => {
            if verify().is_ok() {
                Ok(())
            } else {
                e.rollback = uncertain("Unconfirmed native write", target).rollback;
                Err(e)
            }
        }
        other => other,
    }
}
fn field(l: &Link, key: &str) -> Option<u32> {
    match key {
        "mtu" => l.mtu,
        "mtu_v4" => l.mtu_v4,
        "mtu_v6" => l.mtu_v6,
        "admin" => match l.admin.as_str() {
            "up" => Some(1),
            "down" => Some(0),
            _ => None,
        },
        _ => None,
    }
}
fn link_set(q: &Query, inv: &Inventory, l: &Link) -> Result<Payload> {
    let mut plan = Plan::new(
        l,
        "",
        if cfg!(windows) {
            "IP Helper"
        } else if cfg!(target_os = "linux") {
            "rtnetlink"
        } else {
            "interface ioctl"
        },
    );
    let mut requested = vec![];
    let mut wanted = json!(l);
    if let Some(mtu) = q.num("mtu") {
        if mtu > i32::MAX as u32 && !cfg!(windows) {
            return Err(Error::usage("MTU exceeds the signed native range"));
        }
        if mtu < 1280 && (l.mtu_v6.is_some() || inv.addresses_for(l).any(|a| a.ip.is_ipv6())) {
            return Err(Error::new(
                6,
                "unsafe_side_effect",
                "MTU below 1280 would disrupt IPv6",
            ));
        }
        let fields: &[&str] = if cfg!(windows) {
            &["mtu_v4", "mtu_v6"]
        } else {
            &["mtu"]
        };
        for &k in fields {
            if cfg!(windows) && field(l, k).is_none() {
                continue;
            }
            let old =
                field(l, k).ok_or_else(|| Error::unsupported("Cannot read the existing MTU"))?;
            requested.push((k, old, mtu));
            wanted[k] = json!(mtu);
        }
        if cfg!(windows) && l.mtu_v4.is_none() && l.mtu_v6.is_none() {
            return Err(Error::unsupported("No enabled IP family to set MTU"));
        }
        if requested.iter().any(|(_, old, new)| old != new) {
            plan.effects
                .push("MTU changes may disrupt existing traffic.".into())
        }
    }
    if let Some(state) = q.string("state") {
        let new = (state == "up") as u32;
        let old = field(l, "admin")
            .ok_or_else(|| Error::unsupported("Cannot read administrative state"))?;
        requested.push(("admin", old, new));
        if new != old {
            wanted["admin"] = json!(state);
            if new == 0 {
                plan.effects
                    .push("Bringing the interface down can disconnect active sessions.".into());
            }
        }
    }
    plan.steps = requested
        .iter()
        .filter(|(_, old, new)| old != new)
        .map(|(k, o, n)| format!("Set {k} from {o} to {n}"))
        .collect();
    plan.before = vec![json!(l)];
    plan.intended = vec![wanted];
    if q.flag("dry-run") {
        return Ok(plan.result("planned", None));
    }
    let (_, current) = fresh(l)?;
    if requested
        .iter()
        .any(|(k, o, _)| field(&current, k) != Some(*o))
    {
        return Err(Error::conflict(
            "Interface fields changed during preparation",
        ));
    }
    if plan.steps.is_empty() {
        return Ok(plan.result("unchanged", Some(vec![json!(current)])));
    }
    let after = change_fields(
        &requested,
        &l.dev,
        || fresh(l).map(|(_, link)| link),
        platform::set_field,
    )?;
    Ok(plan.result("applied", Some(vec![json!(after)])))
}

// Each read resolves the saved interface identity again. A compensation may only
// reverse a value this transaction wrote and can still identify independently.
fn change_fields(
    requested: &[(&str, u32, u32)],
    target: &str,
    read: impl Fn() -> Result<Link>,
    write: impl Fn(&Link, &str, u32) -> Result<()>,
) -> Result<Link> {
    let mut done = vec![];
    let mut unconfirmed = None;
    let verify = |key, value| readback(&read, |v| field(v, key) == Some(value), target);
    let result = (|| {
        for &(key, old, new) in requested {
            let row = read()?;
            if field(&row, key) != Some(old) {
                return Err(Error::conflict(
                    "A requested interface field changed before submission",
                ));
            }
            if old == new {
                continue;
            }
            crate::stream::interrupt()?;
            let submitted = write(&row, key, new);
            if submitted
                .as_ref()
                .is_err_and(|e| e.code == "outcome_unknown")
            {
                unconfirmed = Some(key);
            }
            reconcile_ack(submitted, || verify(key, new).map(|_| ()), target)?;
            unconfirmed = None;
            done.push((key, old, new));
            verify(key, new)?;
        }
        readback(
            &read,
            |v| requested.iter().all(|(k, _, n)| field(v, k) == Some(*n)),
            target,
        )
    })();
    let Err(mut error) = result else {
        return result;
    };
    if done.is_empty() && unconfirmed.is_none() {
        return Err(error);
    }
    let mut restored = vec![];
    // Seeing the old value after a lost acknowledgement cannot rule out a late write.
    let mut outstanding: Vec<_> = unconfirmed.into_iter().collect();
    for (key, before, after) in done.into_iter().rev() {
        let undo = read().and_then(|row| {
            if field(&row, key) == Some(before) {
                return Ok(());
            }
            if field(&row, key) != Some(after) {
                return Err(Error::conflict("A third party changed the interface field"));
            }
            reconcile_ack(
                write(&row, key, before),
                || verify(key, before).map(|_| ()),
                target,
            )?;
            verify(key, before).map(|_| ())
        });
        if undo.is_ok() {
            restored.push(key);
        } else {
            outstanding.push(key);
        }
    }
    let status = if unconfirmed.is_some() {
        "unknown"
    } else if outstanding.is_empty() {
        "restored"
    } else {
        error.exit = 8;
        error.code = "partial_change";
        "partial"
    };
    error.rollback = Some(Box::new(json!({
        "status":status,
        "restored":restored, "outstanding":outstanding,
        "recovery":format!("Inspect interface show {target} before retrying."),
    })));
    Err(error)
}
fn address(q: &Query, inv: &Inventory, l: &Link) -> Result<Payload> {
    let (net, z) = cli::prefix(q.string("value").unwrap(), false)?;
    inspect::zone(net.addr(), z, Some(l), inv)?;
    let peer = q.string("peer").map(cli::scoped_ip).transpose()?;
    if let Some((ip, z)) = peer {
        inspect::zone(ip, z, Some(l), inv)?;
        if cfg!(windows) || l.kind != "point_to_point" {
            return Err(Error::unsupported(
                "An explicit peer requires a point-to-point interface with native peer support",
            ));
        }
    }
    let peer = peer.map(|x| x.0);
    let add = q.verb == "add";
    let observed = |i: &Inventory| {
        i.addresses_for(l)
            .filter(|a| a.ip == net.addr())
            .cloned()
            .collect::<Vec<_>>()
    };
    let before = observed(inv);
    if before.len() > 1 {
        return Err(Error::new(
            6,
            "ambiguous_target",
            "Multiple assignments use the same local address",
        ));
    }
    let exact = |a: &Assignment| {
        a.prefix == Some(net.prefix_len()) && (peer.is_none() && !add || a.peer == peer)
    };
    let mut p = Plan::new(
        l,
        &net.to_string(),
        if cfg!(windows) {
            "IP Helper"
        } else if cfg!(target_os = "linux") {
            "rtnetlink"
        } else {
            "address ioctl"
        },
    );
    p.before = before.iter().map(|a| a.row(&l.dev)).collect();
    if let Some(a) = before.first() {
        if !exact(a) {
            return Err(if add {
                Error::new(
                    6,
                    "already_exists",
                    "Address exists with a different prefix or peer",
                )
            } else {
                Error::missing("No assignment matches the requested prefix and peer")
            });
        }
        if add
            && (matches!(
                a.origin,
                "dhcp" | "kernel" | "router_advertisement" | "link_local"
            ) || a.temporary == Some(true))
        {
            return Err(Error::new(
                6,
                "already_exists",
                "Existing assignment is managed",
            ));
        }
        if add && a.state == "duplicate" {
            return Err(Error::new(
                6,
                "duplicate_address",
                "Duplicate address detection failed",
            ));
        }
    } else if !add {
        return Err(Error::missing("Address assignment was not found"));
    }
    if add {
        p.intended = if before.is_empty() {
            vec![
                Assignment {
                    index: l.index,
                    ip: net.addr(),
                    prefix: Some(net.prefix_len()),
                    peer,
                    origin: "manual",
                    state: "unknown",
                    temporary: Some(false),
                    preferred: Some("infinite".into()),
                    valid: Some("infinite".into()),
                }
                .row(&l.dev),
            ]
        } else {
            p.before.clone()
        }
    }
    if !add || before.is_empty() {
        p.steps.push(format!(
            "{} exact assignment",
            if add { "Create" } else { "Delete" }
        ));
        p.effects
            .push("Connected routes may change when an address changes.".into());
    }
    #[cfg(target_os = "linux")]
    let peer = peer.or_else(|| before.first().and_then(|a| a.peer));
    #[cfg(target_os = "linux")]
    let check_siblings = |inventory: &Inventory| -> Result<()> {
        if add || net.addr().is_ipv6() {
            return Ok(());
        }
        // Linux groups IPv4 secondaries by IFA_ADDRESS, which is the peer on a
        // point-to-point assignment. IFA_LOCAL still identifies the target.
        let subnet = ipnet::IpNet::new_assert(peer.unwrap_or(net.addr()), net.prefix_len());
        if inventory.addresses_for(l).any(|a| {
            a.ip != net.addr()
                && a.prefix == Some(net.prefix_len())
                && subnet.contains(&a.peer.unwrap_or(a.ip))
        }) && !platform::linux::safe_alias_delete(l, net)?
        {
            return Err(Error::new(
                6,
                "unsafe_side_effect",
                "Deleting the primary may also delete secondary addresses",
            ));
        }
        Ok(())
    };
    if q.flag("dry-run") {
        #[cfg(target_os = "linux")]
        check_siblings(inv)?;
        return Ok(p.result("planned", None));
    }
    // Darwin can accept two simultaneous SIOCAIFADDR requests for the same alias.
    #[cfg(target_os = "macos")]
    let _writer = if unsafe { libc::geteuid() } == 0 {
        Some(platform::address_writer(l.index)?)
    } else {
        None
    };
    let (i, current) = fresh(l)?;
    let check = observed(&i);
    if check.len() != before.len()
        || check
            .iter()
            .zip(&before)
            .any(|(a, b)| a.peer != b.peer || a.prefix != b.prefix || a.origin != b.origin)
    {
        return Err(Error::conflict("Address changed during preparation"));
    }
    if add && !before.is_empty() {
        if check[0].state == "duplicate" {
            return Err(Error::new(
                6,
                "duplicate_address",
                "Duplicate address detection failed",
            ));
        }
        return Ok(p.result(
            "unchanged",
            Some(check.iter().map(|a| a.row(&l.dev)).collect()),
        ));
    }
    let verify = || {
        readback(
            || fresh(l).map(|(i, _)| observed(&i)),
            |v| {
                if add {
                    v.len() == 1 && exact(&v[0])
                } else {
                    v.is_empty()
                }
            },
            &p.target,
        )
    };
    crate::stream::interrupt()?;
    #[cfg(target_os = "linux")]
    check_siblings(&i)?;
    let submitted = platform::address_edit(&current, net, peer, add);
    #[cfg(unix)]
    let submitted = submitted.map_err(|mut error| {
        if !add && error.native == Some(libc::EADDRNOTAVAIL) {
            error.exit = 3;
            error.code = "not_found";
        }
        error
    });
    reconcile_ack(submitted, || verify().map(|_| ()), &p.target)?;
    let after = verify()?;
    if after.iter().any(|a| a.state == "duplicate") {
        return Err(Error::new(
            6,
            "duplicate_address",
            "Address was installed but failed duplicate address detection",
        ));
    }
    Ok(p.result(
        "applied",
        Some(after.iter().map(|a| a.row(&l.dev)).collect()),
    ))
}
fn conflict() -> Error {
    Error::new(
        6,
        "ambiguous_target",
        "Multiple objects match the requested target",
    )
}
fn neighbor(q: &Query, inv: &Inventory, l: &Link) -> Result<Payload> {
    let (ip, z) = cli::scoped_ip(q.string("value").unwrap())?;
    inspect::zone(ip, z, Some(l), inv)?;
    if inv.addresses_for(l).any(|a|a.ip==ip||matches!((a.ip,a.prefix,ip),(IpAddr::V4(addr),Some(p),IpAddr::V4(dst)) if p<31&&ipnet::Ipv4Net::new(addr,p).is_ok_and(|n|n.broadcast()==dst))){return Err(Error::new(6,"unsafe_side_effect","Local and broadcast neighbors cannot be changed"))}
    let mac = q.string("lladdr").map(str::to_ascii_lowercase);
    if let Some(s) = &mac {
        let own = l
            .link_address
            .as_deref()
            .ok_or_else(|| Error::unsupported("Interface lacks a link-layer address"))?;
        if s.len() != own.len() {
            return Err(Error::usage(
                "Link address length does not match the interface",
            ));
        }
    }
    let observe = |inv: &Inventory| -> Result<Vec<Value>> {
        Ok(inspect::neighbors(inv)?
            .into_iter()
            .filter(|r| r["dev"] == l.dev && r["ip"]["address"] == ip.to_string())
            .collect())
    };
    let current = observe(inv)?;
    if current.len() > 1 {
        return Err(conflict());
    }
    let delete = q.verb == "delete";
    if delete && current.is_empty() {
        return Err(Error::missing("Neighbor was not found"));
    }
    if current.iter().any(|r| {
        r["state"] == "noarp"
            || r["native"].as_array().is_some_and(|a| {
                a.iter().any(|v| {
                    ((v["name"] == "local" || v["name"] == "proxy") && v["value"] == "true")
                        || (cfg!(target_os = "linux")
                            && v["name"] == "flags"
                            && v["value"]
                                .as_str()
                                .and_then(|v| v.parse::<u32>().ok())
                                .is_some_and(|f| f & 8 != 0))
                })
            })
    }) {
        return Err(Error::new(
            6,
            "unsafe_side_effect",
            "Protected neighbor entry",
        ));
    }
    let matches =
        |r: &Value| r["permanent"] == true && r["link_address"].as_str() == mac.as_deref();
    let same = !delete && current.first().is_some_and(matches);
    if q.verb == "add" && !same && !current.is_empty() {
        return Err(Error::new(
            6,
            "already_exists",
            "A different neighbor already exists",
        ));
    }
    let mut p = Plan::new(l, &ip.to_string(), ROUTING);
    p.before = current.clone();
    if !delete {
        p.intended = vec![
            json!({"row":"neighbor","dev":l.dev,"ip":ip_value(ip,Some(&l.dev)),"link_address":mac,"permanent":true,"state":"permanent","router":false,"native":[]}),
        ]
    }
    if !same {
        p.steps.push(format!("{} neighbor", q.verb));
        p.effects.push(
            "Learned entries can be relearned and their expiry history cannot be restored.".into(),
        );
        p.reversible = "best_effort"
    }
    if q.flag("dry-run") {
        return Ok(p.result("planned", None));
    }
    let (i, link) = fresh(l)?;
    let re = observe(&i)?;
    if current != re {
        return Err(Error::conflict("Neighbor changed during preparation"));
    }
    if same {
        return Ok(p.result("unchanged", Some(re)));
    }
    let bytes = mac.as_ref().map(|s| {
        s.split(':')
            .map(|s| u8::from_str_radix(s, 16).unwrap())
            .collect()
    });
    let removed = |v: &[Value]| {
        v.is_empty()
            || (cfg!(windows)
                && current
                    .first()
                    .is_some_and(|r| r["link_address"].is_string())
                && v.len() == 1
                && v[0]["permanent"] == false
                && v[0]["link_address"].is_null()
                && (v[0]["state"] == "failed" || v[0]["state"] == "incomplete"))
    };
    let apply = |mac, verb| {
        reconcile_ack(
            routing::neighbor_edit(ip, &link, mac, verb),
            || {
                readback(
                    || fresh(l).and_then(|(i, _)| observe(&i)),
                    |rows| {
                        if verb == "delete" {
                            removed(rows)
                        } else {
                            rows.len() == 1 && matches(&rows[0])
                        }
                    },
                    &p.target,
                )
                .map(|_| ())
            },
            &p.target,
        )
    };
    crate::stream::interrupt()?;
    let mut verb = if current.is_empty() { "add" } else { &q.verb };
    if verb == "replace" && cfg!(target_os = "freebsd") && ip.is_ipv4() {
        verb = "add";
    }
    let recreate = verb == "replace"
        && (cfg!(target_os = "netbsd") || cfg!(target_os = "freebsd") && ip.is_ipv6())
        && current[0]["permanent"] == true;
    if recreate {
        apply(None, "delete")?;
        readback(
            || fresh(l).and_then(|(i, _)| observe(&i)),
            Vec::is_empty,
            &p.target,
        )?;
        verb = "add";
    } else if verb == "replace" && cfg!(target_os = "netbsd") {
        verb = "add";
    }
    if let Err(mut e) = apply(bytes, verb) {
        if recreate && e.code != "outcome_unknown" {
            let prior = current[0]["link_address"].as_str().and_then(|s| {
                s.split(':')
                    .map(|octet| u8::from_str_radix(octet, 16).ok())
                    .collect::<Option<Vec<_>>>()
            });
            if !fresh(l)
                .and_then(|(i, _)| observe(&i))
                .is_ok_and(|v| v.is_empty())
                || prior.is_none()
                || routing::neighbor_edit(ip, &link, prior, "add").is_err()
                || readback(
                    || fresh(l).and_then(|(i, _)| observe(&i)),
                    |v| v == &current,
                    &p.target,
                )
                .is_err()
            {
                return Err(uncertain(
                    "Unable to restore the original permanent neighbor",
                    &p.target,
                ));
            }
            e.rollback = Some(Box::new(
                json!({"status":"restored","restored":[p.target],"outstanding":[],"recovery":"Inspect the restored neighbor before retrying."}),
            ));
        }
        return Err(e);
    }
    let after = readback(
        || fresh(l).and_then(|(i, _)| observe(&i)),
        |v| {
            if delete {
                removed(v)
            } else {
                v.len() == 1 && matches(&v[0])
            }
        },
        &p.target,
    )?;
    if delete && !after.is_empty() {
        p.effects.push("The link-layer mapping was removed. Windows still reports an unresolved cache entry at this address.".into());
    }
    Ok(p.result("applied", Some(after)))
}
const ROUTING: &str = if cfg!(windows) {
    "IP Helper"
} else if cfg!(target_os = "linux") {
    "rtnetlink"
} else {
    "PF_ROUTE"
};
fn route(q: &Query, inv: &Inventory, l: &Link) -> Result<Payload> {
    let (net, z) = cli::prefix(q.string("value").unwrap(), true)?;
    inspect::zone(net.addr(), z, Some(l), inv)?;
    let via = q.string("via").map(cli::scoped_ip).transpose()?;
    if let Some((ip, z)) = via {
        inspect::zone(ip, z, Some(l), inv)?;
    }
    let via = via.map(|v| v.0);
    let table = q.num("table").or(if cfg!(target_os = "linux") {
        Some(254)
    } else {
        None
    });
    let metric = q.num("metric");
    let delete = q.verb == "delete";
    if !cfg!(any(
        target_os = "linux",
        target_os = "openbsd",
        target_os = "freebsd"
    )) && table.is_some()
    {
        return Err(Error::unsupported(
            "Explicit route table selection is unavailable",
        ));
    }
    if !cfg!(any(target_os = "linux", windows, target_os = "openbsd")) && metric.is_some() {
        return Err(Error::unsupported(
            "This provider has no writable route metric",
        ));
    }
    let observe = |i: &Inventory| -> Result<Vec<Value>> {
        Ok(inspect::routes(i, table)?
            .into_iter()
            .filter(|r| {
                r["destination"]["address"] == net.addr().to_string()
                    && r["prefix_len"] == net.prefix_len()
                    && table.is_none_or(|t| r["table"] == t)
            })
            .collect())
    };
    let all = observe(inv)?;
    let route_metric = |r: &Value| {
        // Linux omits RTA_PRIORITY for IPv4 routes with metric zero.
        r["metric"]
            .as_u64()
            .map(|n| n as u32)
            .or((cfg!(target_os = "linux") && net.addr().is_ipv4()).then_some(0))
    };
    let gateway = |r: &Value| {
        r["hops"][0]["via"]["address"]
            .as_str()
            .and_then(|v| v.parse::<IpAddr>().ok())
    };
    let candidates: Vec<_> = all
        .iter()
        .filter(|r| {
            r["hops"]
                .as_array()
                .is_some_and(|a| a.iter().any(|h| h["dev"] == l.dev))
                && (!delete
                    || (via.is_none() || gateway(r) == via)
                        && metric.is_none_or(|m| route_metric(r) == Some(m)))
        })
        .cloned()
        .collect();
    if candidates.len() > 1 {
        return Err(conflict());
    }
    let old = candidates.first();
    if delete && old.is_none() {
        return Err(Error::missing("No exact static route was found"));
    }
    if let Some(r) = old
        && (!(r["protocol"] == "static" || r["protocol"] == "netmgmt")
            || r["type"] != "unicast"
            || !r["source_prefix"].is_null()
            || r["hops"].as_array().is_none_or(|v| v.len() != 1)
            || !r["hops"][0]["weight"].is_null()
            || r["native"].as_array().is_some_and(|a| {
                a.iter().any(|v| {
                    v["name"] == "nexthop_id"
                        || v["name"] == "attribute"
                        || v["name"] == "route_flags"
                        || (cfg!(target_os = "linux")
                            && v["name"] == "scope"
                            && v["value"]
                                != if gateway(r).is_some() || net.addr().is_ipv6() {
                                    "Universe"
                                } else {
                                    "Link"
                                })
                        || (v["name"] == "tos" && v["value"] != "0")
                })
            }))
    {
        return Err(Error::new(
            6,
            "unsafe_side_effect",
            "Refusing to change a managed, multipath or policy route",
        ));
    }
    #[cfg(target_os = "linux")]
    let preferred_source = old
        .and_then(|row| row["native"].as_array())
        .and_then(|attrs| attrs.iter().find(|a| a["name"] == "preferred_source"))
        .and_then(|a| a["value"].as_str())
        .map(str::parse)
        .transpose()
        .map_err(|_| Error::invalid("Invalid preferred route source"))?;
    let old_via = old.and_then(gateway);
    let old_metric = old.and_then(route_metric);
    #[cfg(windows)]
    let previous = old
        .map(|_| {
            routing::existing_route(
                net,
                l,
                old_via,
                old_metric,
                q.verb == "replace"
                    && (via != old_via || metric.is_some_and(|m| Some(m) != old_metric)),
            )
        })
        .transpose()?;
    let desired_metric = metric.or(old_metric).or_else(|| {
        (cfg!(target_os = "linux") && net.addr().is_ipv6() && old.is_none() && !delete)
            .then_some(1024)
    });
    let same = !delete
        && old.is_some_and(|r| {
            gateway(r) == via && metric.is_none_or(|m| old_metric.unwrap_or(0) == m)
        });
    if q.verb == "add" && !same && old.is_some() {
        return Err(Error::new(
            6,
            "already_exists",
            "A different static route already exists",
        ));
    }
    // Darwin keys an interface-scoped entry separately from the unscoped
    // route and from entries scoped to other interfaces.
    #[cfg(target_os = "macos")]
    let scoped_key = old.is_some_and(routing::is_scoped);
    #[cfg(not(target_os = "macos"))]
    let scoped_key = false;
    if q.verb == "replace"
        && !same
        && !scoped_key
        && all.iter().any(|r| {
            !candidates.contains(r)
                && r["metric"].as_u64().unwrap_or(0) == u64::from(desired_metric.unwrap_or(0))
        })
    {
        return Err(Error::new(
            6,
            "unsafe_side_effect",
            "Replacement could displace a sibling route",
        ));
    }
    let mut p = Plan::new(l, &net.to_string(), ROUTING);
    p.before = candidates.clone();
    if !delete {
        let next_hop = via.map(|ip| ip_value(ip, Some(&l.dev)));
        let intended = if let Some(row) = old {
            let mut row = row.clone();
            row["metric"] = json!(desired_metric);
            row["hops"][0]["via"] = json!(next_hop);
            if via != old_via
                && let Some(attrs) = row["native"].as_array_mut()
            {
                attrs.retain_mut(|attr| {
                    if attr["name"] == "scope" && cfg!(target_os = "linux") {
                        attr["value"] = json!(if via.is_some() || net.addr().is_ipv6() {
                            "Universe"
                        } else {
                            "Link"
                        });
                    }
                    attr["name"] != "flag" && attr["name"] != "flags"
                });
            }
            row
        } else {
            #[cfg(windows)]
            let context = platform::compartment();
            #[cfg(target_os = "linux")]
            let context = "current";
            #[cfg(all(unix, not(target_os = "linux")))]
            let (table, context) = {
                let table = match table {
                    Some(id) => Some(id),
                    None => platform::process_route_table()?,
                };
                (table, platform::route_context(table))
            };
            let metric_kind = if cfg!(windows) {
                Some("route_offset")
            } else if cfg!(any(target_os = "linux", target_os = "openbsd")) {
                Some("priority")
            } else {
                None
            };
            json!({"row":"route","family":family(net.addr()),"destination":ip_value(net.addr(),Some(&l.dev)),
                "prefix_len":net.prefix_len(),"source_prefix":null,"table":table,"context":context,
                "type":"unicast","protocol":if cfg!(windows) { "netmgmt" } else { "static" },
                "metric":desired_metric.or(cfg!(windows).then_some(0)),"metric_kind":metric_kind,
                "hops":[{"dev":l.dev,"via":next_hop,"weight":null,"native":[]}],"native":[]})
        };
        p.intended.push(intended);
    }
    if !same {
        p.steps.push(format!("{} static route", q.verb));
        p.effects
            .push("Traffic matching this prefix may take a different path.".into())
    }
    if q.flag("dry-run") {
        return Ok(p.result("planned", None));
    }
    let (i, link) = fresh(l)?;
    if observe(&i)? != all {
        return Err(Error::conflict(
            "A route or sibling changed during preparation",
        ));
    }
    if same {
        return Ok(p.result("unchanged", Some(candidates)));
    }
    let submit = |next: Option<IpAddr>, cost: Option<u32>, verb: &str| {
        #[cfg(target_os = "linux")]
        {
            routing::route_edit(
                net,
                &link,
                next,
                table.unwrap_or(254),
                cost,
                preferred_source,
                verb,
            )
        }
        #[cfg(windows)]
        {
            routing::route_edit(net, &link, next, cost, verb, previous.as_ref())
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            routing::route_edit(
                net,
                &link,
                next,
                table,
                cost,
                verb,
                old.is_some_and(routing::is_scoped),
            )
        }
    };
    let matches_route = |r: &Value, gw: Option<IpAddr>, m: Option<u32>| {
        r["hops"][0]["dev"] == l.dev
            && gateway(r) == gw
            && m.is_none_or(|m| r["metric"].as_u64().unwrap_or(0) == u64::from(m))
    };
    let verify = |rows: &[Value], gw, metric| rows.iter().any(|r| matches_route(r, gw, metric));
    let apply = |gw, metric, verb| {
        reconcile_ack(
            submit(gw, metric, verb),
            || {
                readback(
                    || fresh(l).and_then(|(i, _)| observe(&i)),
                    |rows| verify(rows, gw, metric) != (verb == "delete"),
                    &p.target,
                )
                .map(|_| ())
            },
            &p.target,
        )
    };
    crate::stream::interrupt()?;
    let rekey = q.verb == "replace"
        && old.is_some()
        && (cfg!(windows) && via != old_via
            || cfg!(target_os = "linux") && desired_metric != old_metric);
    if rekey {
        apply(old_via, old_metric, "delete")?;
        let cleared = readback(
            || fresh(l).and_then(|(i, _)| observe(&i)),
            |v| !verify(v, old_via, old_metric),
            &p.target,
        )?;
        if cleared.iter().any(|r| r["hops"][0]["dev"] == l.dev) {
            return Err(uncertain(
                "Another route appeared during replacement",
                &p.target,
            ));
        }
        if let Err(mut e) = apply(via, desired_metric, "add") {
            if e.code == "outcome_unknown" {
                return Err(e);
            }
            let stable = fresh(l)
                .and_then(|(i, _)| observe(&i))
                .is_ok_and(|v| v == cleared);
            if stable
                && apply(old_via, old_metric, "add").is_ok()
                && readback(
                    || fresh(l).and_then(|(i, _)| observe(&i)),
                    |v| verify(v, old_via, old_metric),
                    &p.target,
                )
                .is_ok()
            {
                e.rollback = Some(Box::new(
                    json!({"status":"restored","restored":[p.target],"outstanding":[],"recovery":"Inspect the restored route before retrying."}),
                ));
                return Err(e);
            }
            return Err(uncertain(
                "Failed to restore the previous static route",
                &p.target,
            ));
        }
    } else {
        apply(
            if delete { old_via } else { via },
            desired_metric,
            if old.is_none() { "add" } else { &q.verb },
        )?
    }
    let after = readback(
        || fresh(l).and_then(|(i, _)| observe(&i)),
        |v| {
            if delete {
                !verify(v, old_via, old_metric)
            } else {
                verify(v, via, desired_metric)
            }
        },
        &p.target,
    )?;
    Ok(p.result(
        "applied",
        Some(if delete {
            vec![]
        } else {
            after
                .into_iter()
                .filter(|r| matches_route(r, via, desired_metric))
                .collect()
        }),
    ))
}
pub fn run(q: &Query) -> Result<Payload> {
    let inv = platform::inventory(false)?;
    let l = inspect::select(q, &inv)?;
    let result = if q.group == "dns" {
        crate::dns::change(q, &inv, l)
    } else {
        let l = l.ok_or_else(|| Error::usage("A target interface is required"))?;
        match q.group.as_str() {
            "interface" => link_set(q, &inv, l),
            "address" => address(q, &inv, l),
            "neighbor" => neighbor(q, &inv, l),
            "route" => route(q, &inv, l),
            _ => Err(Error::usage("Unknown mutation")),
        }
    };
    result.map_err(|mut e| {
        let target = match (l, q.string("value")) {
            (Some(link), Some(value)) => format!("{} {value}", link.dev),
            (Some(link), None) => link.dev.clone(),
            _ => q.string("service").unwrap_or("global").to_owned(),
        };
        let target = e.details().target.get_or_insert(target).clone();
        if e.exit == 8 && e.rollback.is_none() {
            e.rollback = Some(Box::new(json!({
                "status": if e.code == "outcome_unknown" { "unknown" } else { "partial" },
                "restored": [], "outstanding": [target],
                "recovery": format!("Inspect {} settings for {target} and compare the observed fields with the before-image before retrying.", q.group)
            })));
        }
        if e.exit == 4 {
            e.details().hint = Some("Inspect the selected provider's authorization and the invoking identity's network configuration rights.".into());
        }
        e
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the disposable adapter provisioned by windows-roundtrip.ps1"]
    fn windows_native_family_compensation() {
        let dev = std::env::var("NESH_TEST_LOOPBACK_GUID").unwrap();
        let inv = platform::inventory(false).unwrap();
        let adapter = inv.resolve(dev.as_ref(), None).unwrap();
        assert_eq!(adapter.dev, dev);
        assert_eq!((adapter.mtu_v4, adapter.mtu_v6), (Some(1470), Some(1480)));
        for failed in ["mtu_v6", "admin"] {
            let error = change_fields(
                &[
                    ("mtu_v4", 1470, 1400),
                    ("mtu_v6", 1480, 1400),
                    ("admin", 1, 0),
                ],
                &dev,
                || fresh(adapter).map(|(_, link)| link),
                |link, key, value| {
                    if key == failed {
                        return Err(Error::new(4, "permission_denied", "Injected denial"));
                    }
                    platform::set_field(link, key, value)
                },
            )
            .unwrap_err();
            let rollback = error.rollback.unwrap();
            assert_eq!(error.exit, 4);
            assert_eq!(rollback["status"], "restored");
            assert_eq!(
                rollback["restored"],
                if failed == "admin" {
                    json!(["mtu_v6", "mtu_v4"])
                } else {
                    json!(["mtu_v4"])
                }
            );
            let restored = fresh(adapter).unwrap().1;
            assert_eq!((restored.mtu_v4, restored.mtu_v6), (Some(1470), Some(1480)));
        }
    }

    fn test_link() -> Link {
        Link {
            raw_name: "lab".into(),
            row: "interface",
            dev: "index:7".into(),
            index: 7,
            index_v4: Some(7),
            index_v6: Some(7),
            name: "lab".into(),
            description: None,
            kind: "ethernet".into(),
            admin: "up".into(),
            oper: "up".into(),
            mtu: None,
            mtu_v4: Some(1500),
            mtu_v6: Some(1490),
            link_address: None,
            flags: vec![],
        }
    }

    #[test]
    fn verify_requested_fields_that_were_unchanged_in_the_plan() {
        let row = std::cell::RefCell::new(test_link());
        let failure = change_fields(
            &[("mtu_v4", 1500, 1400), ("mtu_v6", 1490, 1490)],
            "index:7",
            || Ok(row.borrow().clone()),
            |_, key, value| {
                assert_eq!(key, "mtu_v4");
                let mut link = row.borrow_mut();
                link.mtu_v4 = Some(value);
                // A second writer changes the previously matching family.
                link.mtu_v6 = Some(1450);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(failure.exit, 6);
        assert_eq!(failure.rollback.unwrap()["status"], "restored");
        let link = row.borrow();
        assert_eq!((link.mtu_v4, link.mtu_v6), (Some(1500), Some(1450)));
    }

    #[test]
    fn compensate_each_family_without_overwriting_concurrent_changes() {
        use std::cell::RefCell;
        for concurrent in [false, true] {
            let row = RefCell::new(test_link());
            let calls = RefCell::new(Vec::new());
            let error = change_fields(
                &[
                    ("mtu_v4", 1500, 1400),
                    ("mtu_v6", 1490, 1400),
                    ("admin", 1, 0),
                ],
                "index:7",
                || Ok(row.borrow().clone()),
                |_, key, value| {
                    calls.borrow_mut().push((key.to_owned(), value));
                    let mut row = row.borrow_mut();
                    match key {
                        "mtu_v4" => row.mtu_v4 = Some(value),
                        "mtu_v6" => row.mtu_v6 = Some(value),
                        _ => {
                            if concurrent {
                                row.mtu_v6 = Some(1450);
                            }
                            return Err(Error::new(4, "permission_denied", "Native denial"));
                        }
                    }
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(row.borrow().mtu_v4, Some(1500));
            assert_eq!(
                row.borrow().mtu_v6,
                Some(if concurrent { 1450 } else { 1490 })
            );
            assert_eq!(error.exit, if concurrent { 8 } else { 4 });
            let rollback = error.rollback.unwrap();
            assert_eq!(
                rollback["outstanding"],
                if concurrent {
                    json!(["mtu_v6"])
                } else {
                    json!([])
                }
            );
            let values: Vec<_> = calls
                .into_inner()
                .into_iter()
                .map(|(_, value)| value)
                .collect();
            if concurrent {
                assert_eq!(values, [1400, 1400, 0, 1500]);
            } else {
                assert_eq!(values, [1400, 1400, 0, 1490, 1500]);
            }
        }
    }

    #[test]
    fn unconfirmed_interface_write_remains_outstanding() {
        let calls = std::cell::Cell::new(0);
        let error = change_fields(
            &[("mtu_v4", 1500, 1400)],
            "index:7",
            || Ok(test_link()),
            |_, _, _| {
                calls.set(calls.get() + 1);
                Err(uncertain("Missing acknowledgement", "index:7"))
            },
        )
        .unwrap_err();
        assert_eq!(calls.get(), 1);
        assert_eq!((error.exit, error.code), (8, "outcome_unknown"));
        let rollback = error.rollback.unwrap();
        assert_eq!(rollback["status"], "unknown");
        assert_eq!(rollback["outstanding"], json!(["mtu_v4"]));
    }

    #[test]
    fn lost_ack_is_read_back_without_repeating_the_write() {
        let target = "index:7";
        let lost = || Err(uncertain("Missing acknowledgement", target));
        assert!(reconcile_ack(lost(), || Ok(()), target).is_ok());
        let failure =
            reconcile_ack(lost(), || Err(Error::conflict("External edit")), target).unwrap_err();
        assert_eq!((failure.exit, failure.code), (8, "outcome_unknown"));
        assert_eq!(failure.rollback.unwrap()["outstanding"], json!([target]));
        let denied = Error::new(4, "permission_denied", "Operation denied");
        let failure =
            reconcile_ack(Err(denied), || panic!("No write was submitted"), target).unwrap_err();
        assert_eq!(failure.exit, 4);
        assert!(
            reconcile_ack(
                Ok(()),
                || panic!("The caller verifies acknowledged writes"),
                target
            )
            .is_ok()
        );
    }
}
