use super::{device_label, safe, table};
use crate::{
    cli::Query,
    error::{Error, Result},
    model::{Assignment, Inventory, Link, Payload, Stats},
};
use std::net::IpAddr;
use termtree::Tree;

fn scoped(ip: IpAddr, link: &Link) -> String {
    if matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
        format!("{ip}%{}", safe(&link.name))
    } else {
        ip.to_string()
    }
}

fn address(a: &Assignment, link: &Link, detail: bool) -> String {
    let mut line = scoped(a.ip, link);
    if let Some(prefix) = a.prefix {
        line.push_str(&format!("/{prefix}"));
    }
    if detail {
        if let Some(peer) = a.peer {
            line.push_str(&format!("  peer {}", scoped(peer, link)));
        }
        for value in [a.origin, a.state].into_iter().filter(|v| *v != "unknown") {
            line.push_str(&format!("  {value}"));
        }
        if a.temporary == Some(true) {
            line.push_str("  temporary");
        }
    }
    line
}

fn title(link: &Link, meta: Option<&netdev::Interface>) -> String {
    let mut title = device_label(link);
    if meta.is_some_and(|m| m.default) {
        title.push_str(" [default]");
    }
    title
}

fn link_fields(link: &Link, meta: Option<&netdev::Interface>) -> Vec<(&'static str, String)> {
    let mut fields = vec![("Device ID", safe(&link.dev))];
    if let Some(desc) = &link.description {
        fields.push(("Description", safe(desc)));
    }
    fields.push(("Type", link_type(link, meta)));
    fields.push(("Admin", safe(&link.admin)));
    fields.push(("Oper", safe(&link.oper)));
    for (label, value) in [
        ("MTU", link.mtu),
        ("IPv4 MTU", link.mtu_v4),
        ("IPv6 MTU", link.mtu_v6),
        ("IPv4 index", link.index_v4),
        ("IPv6 index", link.index_v6),
    ] {
        if let Some(value) = value {
            fields.push((label, value.to_string()));
        }
    }
    if let Some(mac) = &link.link_address {
        fields.push(("Link address", safe(mac)));
    }
    if !link.flags.is_empty() {
        fields.push(("Flags", safe(&link.flags.join(", "))));
    }
    if let Some(m) = meta {
        for (label, speed) in [
            ("TX speed", m.transmit_speed),
            ("RX speed", m.receive_speed),
        ] {
            if let Some(speed) = speed {
                fields.push((label, format!("{speed} bit/s")));
            }
        }
        if let Some(gw) = &m.gateway {
            let gateways = gw
                .ipv4
                .iter()
                .copied()
                .map(IpAddr::from)
                .chain(gw.ipv6.iter().copied().map(IpAddr::from))
                .map(|ip| scoped(ip, link))
                .collect::<Vec<_>>();
            if !gateways.is_empty() {
                fields.push(("Gateway", gateways.join(", ")));
            }
        }
        if !m.dns_servers.is_empty() {
            fields.push((
                "DNS servers",
                m.dns_servers
                    .iter()
                    .map(|ip| scoped(*ip, link))
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
    }
    fields
}

fn link_type(link: &Link, meta: Option<&netdev::Interface>) -> String {
    meta.filter(|m| m.if_type != netdev::prelude::InterfaceType::Unknown)
        .map(|m| m.if_type.name())
        .unwrap_or_else(|| safe(&link.kind))
}

fn traffic(stats: &Stats) -> Vec<(&'static str, String)> {
    ["RX", "TX"]
        .into_iter()
        .enumerate()
        .map(|(i, label)| {
            let values = ["bytes", "packets", "errors", "drops"]
                .into_iter()
                .enumerate()
                .map(|(n, unit)| {
                    let value =
                        stats.values[2 * n + i].map_or_else(|| "-".into(), |v| v.to_string());
                    format!("{value} {unit}")
                })
                .collect::<Vec<_>>();
            (label, values.join(", "))
        })
        .collect()
}

fn branch(label: &str, leaves: Vec<String>) -> Tree<String> {
    if leaves.is_empty() {
        Tree::new(format!("{label}  -"))
    } else {
        Tree::new(label.to_owned()).with_leaves(leaves)
    }
}

fn interface_tree(inv: &Inventory, link: &Link, detail: bool) -> Tree<String> {
    let meta = inv.metadata.get(&link.index);
    let mut tree = Tree::new(title(link, meta));
    if detail {
        tree.push(branch(
            "Link",
            link_fields(link, meta)
                .into_iter()
                .map(|(k, v)| format!("{k}  {v}"))
                .collect(),
        ));
    } else {
        tree.push(format!("Type  {}", link_type(link, meta)));
        tree.push(format!("Admin  {}", safe(&link.admin)));
        tree.push(format!("Oper  {}", safe(&link.oper)));
        if let Some(mtu) = link.mtu {
            tree.push(format!("MTU  {mtu}"));
        }
        if let Some(mac) = &link.link_address {
            tree.push(format!("Link address  {}", safe(mac)));
        }
    }
    let rows = inv.addresses_for(link);
    for (label, v4) in [("IPv4", true), ("IPv6", false)] {
        tree.push(branch(
            label,
            rows.clone()
                .filter(|a| a.ip.is_ipv4() == v4)
                .map(|a| address(a, link, detail))
                .collect(),
        ));
    }
    if detail && let Some(stats) = inv.stats.get(&link.index) {
        tree.push(branch(
            "Traffic",
            traffic(stats)
                .into_iter()
                .map(|(k, v)| format!("{k}  {v}"))
                .collect(),
        ));
    }
    tree
}

fn interface_table(inv: &Inventory) -> String {
    let mut rows = vec![];
    for link in inv.links.values() {
        let addresses = inv.addresses_for(link);
        let mut v4 = addresses.clone().filter(|a| a.ip.is_ipv4());
        let mut v6 = addresses.filter(|a| a.ip.is_ipv6());
        let default = inv.metadata.get(&link.index).is_some_and(|m| m.default);
        let name = safe(&link.name);
        let mut identity = vec![
            link.index.to_string(),
            if default {
                format!("{name} [default]")
            } else {
                name
            },
            safe(&link.admin),
            safe(&link.oper),
            link.mtu.map_or_else(|| "-".into(), |m| m.to_string()),
            link.link_address
                .as_deref()
                .map_or_else(|| "-".into(), safe),
        ];
        for n in 0.. {
            let (left, right) = (v4.next(), v6.next());
            if n > 0 && left.is_none() && right.is_none() {
                break;
            }
            let mut row = if n == 0 {
                std::mem::take(&mut identity)
            } else {
                vec![String::new(); 6]
            };
            let absent = if n == 0 { "-" } else { "" };
            for a in [left, right] {
                row.push(a.map_or_else(|| absent.into(), |a| address(a, link, false)));
            }
            rows.push(row);
        }
    }
    table(
        &[
            "INDEX",
            "NAME",
            "ADMIN",
            "OPER",
            "MTU",
            "LINK-ADDRESS",
            "IPv4",
            "IPv6",
        ],
        rows,
    )
}

pub(super) fn render(q: &Query, p: &Payload, inv: &Inventory) -> Result<String> {
    if p.kind == "list" {
        return Ok(if q.flag("table") {
            interface_table(inv)
        } else {
            Tree::new(format!("Interfaces ({})", inv.links.len()))
                .with_leaves(
                    inv.links
                        .values()
                        .map(|link| interface_tree(inv, link, false)),
                )
                .to_string()
        });
    }
    let link = p.data["interface"]["index"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .and_then(|index| inv.links.get(&index))
        .ok_or_else(|| Error::new(9, "internal_error", "Missing selected interface"))?;
    if !q.flag("table") {
        return Ok(interface_tree(inv, link, true).to_string());
    }
    let meta = inv.metadata.get(&link.index);
    let mut rows = link_fields(link, meta);
    for a in inv.addresses_for(link) {
        rows.push((
            if a.ip.is_ipv4() { "IPv4" } else { "IPv6" },
            address(a, link, true),
        ));
    }
    if let Some(stats) = inv.stats.get(&link.index) {
        rows.extend(traffic(stats));
    }
    Ok(format!(
        "{}\n{}",
        title(link, meta),
        table(
            &["FIELD", "VALUE"],
            rows.into_iter().map(|(k, v)| vec![k.into(), v]).collect()
        )
    ))
}
