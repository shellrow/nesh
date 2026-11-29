use crate::{
    cli::Query,
    error::{Error, Result},
    model::*,
};
mod interface;

use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, Write};
use unicode_width::UnicodeWidthStr;
pub fn safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}
fn text(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => safe(s),
        Value::Array(v) => {
            if v.is_empty() {
                "[]".into()
            } else {
                v.iter().map(text).collect::<Vec<_>>().join(", ")
            }
        }
        Value::Object(_) if v.get("address").is_some() => format!(
            "{}{}",
            text(&v["address"]),
            v["zone"]
                .as_str()
                .map(|s| format!("%{}", safe(s)))
                .unwrap_or_default()
        ),
        Value::Object(_) if v.get("ip").is_some() && v.get("port").is_some() => {
            let ip = text(&v["ip"]);
            let endpoint = if v["port"].is_null() {
                ip
            } else if v["ip"]["family"] == "ipv6" {
                format!("[{ip}]:{}", v["port"])
            } else {
                format!("{ip}:{}", v["port"])
            };
            match v["tls_name"].as_str() {
                Some(name) => format!("{endpoint}#{}", safe(name)),
                None => endpoint,
            }
        }
        _ => v.to_string(),
    }
}
fn table(headers: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut widths = headers.iter().map(|h| h.len()).collect::<Vec<_>>();
    for row in &rows {
        for (i, s) in row.iter().enumerate() {
            widths[i] = widths[i].max(s.width())
        }
    }
    let mut out = String::new();
    for row in std::iter::once(headers.iter().map(|s| s.to_string()).collect()).chain(rows) {
        for (i, s) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ")
            }
            let padding = std::iter::repeat_n(' ', widths[i] - s.width());
            if s.bytes().all(|c| c.is_ascii_digit()) {
                out.extend(padding);
                out.push_str(s);
            } else {
                out.push_str(s);
                if i + 1 < row.len() {
                    out.extend(padding);
                }
            }
        }
        out.push('\n')
    }
    out
}
#[derive(Default)]
struct Devices<'a>(HashMap<&'a str, &'a Link>);

impl Devices<'_> {
    fn ip(&self, ip: &Value) -> String {
        if let Some(link) = ip["zone"].as_str().and_then(|zone| self.0.get(zone)) {
            format!("{}%{}", text(&ip["address"]), safe(&link.name))
        } else {
            text(ip)
        }
    }

    fn hop(&self, hop: &Value) -> String {
        if hop.is_null() {
            return text(hop);
        }
        let via = if hop["via"].is_null() {
            "on-link".into()
        } else {
            self.ip(&hop["via"])
        };
        let mut label = format!("{via} dev {}", self.label(&hop["dev"]));
        if !hop["weight"].is_null() {
            label.push_str(&format!(" (weight {})", text(&hop["weight"])));
        }
        label
    }

    fn label(&self, dev: &Value) -> String {
        match dev.as_str().and_then(|id| self.0.get(id)) {
            Some(link) => device_label(link),
            None => text(dev),
        }
    }
}

fn device_label(link: &Link) -> String {
    format!("{} ({})", safe(&link.name), link.index)
}

fn list(group: &str, rows: &[Value], owners: bool, devices: &Devices) -> String {
    let (headers, keys): (&[&str], &[&str]) = match group {
        "capabilities" => (
            &[
                "OPERATION",
                "SCOPE",
                "PROVIDER",
                "SUPPORT",
                "DELIVERY",
                "PERSISTENCE",
                "LIMIT",
            ],
            &[
                "operation",
                "scope",
                "provider",
                "support",
                "delivery",
                "persistence",
                "limits",
            ],
        ),
        "address" => (
            &["DEV", "FAMILY", "LOCAL/PREFIX", "PEER", "ORIGIN", "STATE"],
            &["dev", "/local/family", "cidr", "peer", "origin", "state"],
        ),
        "route" => (
            &[
                "TABLE",
                "FAMILY",
                "DESTINATION",
                "TYPE",
                "VIA",
                "DEV",
                "METRIC",
            ],
            &[
                "table", "family", "cidr", "type", "via", "hop_dev", "metric",
            ],
        ),
        "neighbor" => (
            &["DEV", "FAMILY", "IP", "LINK-ADDRESS", "STATE", "PERMANENT"],
            &[
                "dev",
                "/ip/family",
                "ip",
                "link_address",
                "state",
                "permanent",
            ],
        ),
        "socket" if owners => (
            &["PROTO", "LOCAL", "REMOTE", "STATE", "OWNERS"],
            &["protocol", "local", "remote", "state", "owners"],
        ),
        "socket" => (
            &["PROTO", "LOCAL", "REMOTE", "STATE"],
            &["protocol", "local", "remote", "state"],
        ),
        "dns" => {
            if rows.is_empty() {
                return "DNS scopes  []\n".into();
            }
            return rows.iter().map(|r| format!(
                "{} {} ({})\n  Provider  {}\n  Device  {}\n  Service  {}\n  Persistence  {}\n  Servers  {}\n  Search  {}\n  Routing domains  {}\n",
                text(&r["scope"]), text(&r["view"]), text(&r["family"]), text(&r["provider"]), devices.label(&r["dev"]), text(&r["service"]), text(&r["persistence"]), text(&r["servers"]), text(&r["search"]), text(&r["routing_domains"])
            )).collect::<Vec<_>>().join("\n");
        }
        "stats" => (
            &[
                "DEV", "RX-B", "TX-B", "RX-PKT", "TX-PKT", "RX-ERR", "TX-ERR", "RX-DROP", "TX-DROP",
            ],
            &[
                "dev",
                "/counters/rx_bytes",
                "/counters/tx_bytes",
                "/counters/rx_packets",
                "/counters/tx_packets",
                "/counters/rx_errors",
                "/counters/tx_errors",
                "/counters/rx_drops",
                "/counters/tx_drops",
            ],
        ),
        _ => return String::new(),
    };
    let mut data = vec![];
    for r in rows {
        let hops = r["hops"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        for n in 0..hops.len().max(1) {
            let h = hops.get(n).unwrap_or(&Value::Null);
            data.push(
                keys.iter()
                    .map(|k| match *k {
                        "table" | "family" | "cidr" | "type" | "metric"
                            if group == "route" && n > 0 =>
                        {
                            String::new()
                        }
                        "cidr" => format!(
                            "{}/{}",
                            devices.ip(&r[if group == "address" {
                                "local"
                            } else {
                                "destination"
                            }]),
                            text(&r["prefix_len"])
                        ),
                        "via" => {
                            let v = devices.ip(&h["via"]);
                            if h["weight"].is_null() {
                                v
                            } else {
                                format!("{v} (weight {})", h["weight"])
                            }
                        }
                        "ip" | "peer" => devices.ip(&r[*k]),
                        "dev" => devices.label(&r["dev"]),
                        "hop_dev" => devices.label(&h["dev"]),
                        "owners" => match r["owners"].as_array() {
                            None => "-".into(),
                            Some(a) if a.is_empty() => "[]".into(),
                            Some(a) => a
                                .iter()
                                .map(|o| format!("{}/{}", text(&o["pid"]), text(&o["name"])))
                                .collect::<Vec<_>>()
                                .join(", "),
                        },
                        k if k.starts_with('/') => text(r.pointer(k).unwrap_or(&Value::Null)),
                        k => text(&r[k]),
                    })
                    .collect(),
            )
        }
    }
    table(headers, data)
}
fn changed_fields(before: &Value, after: &Value) -> String {
    let rows = |value: &Value| match value {
        Value::Array(rows) => rows.clone(),
        Value::Null => vec![],
        value => vec![value.clone()],
    };
    let before = rows(before);
    let after = rows(after);
    let mut lines = vec![];
    for i in 0..before.len().max(after.len()) {
        let a = before.get(i).unwrap_or(&Value::Null);
        let b = after.get(i).unwrap_or(&Value::Null);
        let mut keys = std::collections::BTreeSet::new();
        for row in [a, b].into_iter().filter_map(Value::as_object) {
            keys.extend(row.keys());
        }
        for k in keys {
            if k != "row" && a[k] != b[k] {
                lines.push(format!("  {}  {} -> {}", safe(k), text(&a[k]), text(&b[k])));
            }
        }
    }
    if lines.is_empty() {
        "  No field changes".to_owned()
    } else {
        lines.join("\n")
    }
}
fn json_line<T: serde::Serialize>(
    q: &Query,
    kind: &str,
    data: &T,
    issues: &[Value],
    time: String,
) -> Result<String> {
    #[derive(serde::Serialize)]
    struct Envelope<'a, T> {
        schema_version: u8,
        command: String,
        kind: &'a str,
        platform: &'static str,
        time: String,
        data: &'a T,
        issues: &'a [Value],
    }
    let mut line = serde_json::to_string(&Envelope {
        schema_version: 1,
        command: q.path(),
        kind,
        platform: std::env::consts::OS,
        time,
        data,
        issues,
    })
    .map_err(|e| Error::new(9, "internal_error", e.to_string()))?;
    line.push('\n');
    Ok(line)
}
struct EncodedRoute {
    key: crate::inspect::RouteOrder,
    row: Box<serde_json::value::RawValue>,
}
#[derive(serde::Serialize)]
struct RouteData {
    items: Vec<Box<serde_json::value::RawValue>>,
}
impl EncodedRoute {
    fn encode(row: Value) -> serde_json::Result<Self> {
        Ok(Self {
            key: (&row).into(),
            row: serde_json::value::to_raw_value(&row)?,
        })
    }
}
fn ordered_json(mut rows: Vec<EncodedRoute>) -> Vec<Box<serde_json::value::RawValue>> {
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    rows.into_iter().map(|entry| entry.row).collect()
}
pub fn render(q: &Query, p: &Payload, machine: bool, inv: Option<&Inventory>) -> Result<String> {
    let time = now();
    let data = &p.data;
    let line = if machine {
        json_line(q, p.kind, data, &p.issues, time)?
    } else {
        if q.group == "interface" && matches!(p.kind, "interface" | "list") {
            let inv =
                inv.ok_or_else(|| Error::new(9, "internal_error", "Missing interface inventory"))?;
            return interface::render(q, p, inv);
        }
        let devices = Devices(
            inv.into_iter()
                .flat_map(|inv| inv.links.values())
                .map(|l| (l.dev.as_str(), l))
                .collect(),
        );
        match p.kind {
            "list" => list(
                &q.group,
                data["items"].as_array().unwrap(),
                q.flag("owners"),
                &devices,
            ),
            "lookup" => format!(
                "{}Source  {}\nSelected hop  {}\n",
                list(
                    "route",
                    std::slice::from_ref(&data["route"]),
                    false,
                    &devices
                ),
                devices.ip(&data["source"]),
                devices.hop(&data["selected_hop"])
            ),
            "sample" => {
                let mut s = format!(
                    "{}  tick {}  elapsed {} ms\n",
                    time,
                    text(&data["tick"]),
                    text(&data["elapsed_ms"])
                );
                let rows = data["items"].as_array().unwrap();
                s += &list(
                    "stats",
                    &rows.iter().map(|i| i["stats"].clone()).collect::<Vec<_>>(),
                    false,
                    &devices,
                );
                s += &table(
                    &["DEV", "RX-B/s", "TX-B/s"],
                    rows.iter()
                        .map(|i| {
                            vec![
                                devices.label(&i["stats"]["dev"]),
                                text(&i["rx_bytes_per_s"]),
                                text(&i["tx_bytes_per_s"]),
                            ]
                        })
                        .collect(),
                );
                s
            }
            "mutation" => format!(
                "{}  {}  {}\nProvider  {}\nPersistence  {}\n{}\nSteps  {}\nEffects  {}\nVerified  {}  Reversibility  {}\n",
                text(&data["status"]).to_uppercase(),
                q.path(),
                text(&data["target"]),
                text(&data["provider"]),
                text(&data["persistence"]),
                changed_fields(&data["before"], &data["intended"]),
                text(&data["steps"]),
                text(&data["effects"]),
                text(&data["verified"]),
                text(&data["reversible"])
            ),
            "event" if data["topic"].is_null() => format!(
                "{time}  {}  {}  {}  generation {}  topics {}  {}\n",
                text(&data["seq"]),
                text(&data["action"]),
                text(&data["delivery"]),
                text(&data["generation"]),
                text(&data["topics"]),
                text(&data["reason"])
            ),
            "event" => format!(
                "{time}  {}  {}  {}  {}  {}\n{}\n",
                text(&data["seq"]),
                text(&data["topic"]),
                text(&data["action"]),
                text(&data["delivery"]),
                text(&data["key"]),
                changed_fields(&data["before"], &data["after"])
            ),
            _ => return Err(Error::new(9, "internal_error", "Unexpected payload kind")),
        }
    };
    Ok(line)
}
pub fn emit(q: &Query, mut p: Payload, machine: bool, inv: Option<&Inventory>) -> Result<()> {
    if machine && q.group == "route" && p.kind == "list" {
        // Encode each independently owned row while its fields are contiguous
        // in the native traversal, then reorder compact handles for output.
        let input = std::mem::take(p.data["items"].as_array_mut().unwrap());
        let rows = input
            .into_iter()
            .map(EncodedRoute::encode)
            .collect::<serde_json::Result<Vec<_>>>()
            .map_err(|e| Error::new(9, "internal_error", e.to_string()))?;
        let data = RouteData {
            items: ordered_json(rows),
        };
        return write(&json_line(q, p.kind, &data, &p.issues, now())?, p.kind);
    }
    write(&render(q, &p, machine, inv)?, p.kind).map_err(|mut error| {
        if p.kind == "mutation" {
            error.details().target = p.data["target"].as_str().map(str::to_owned);
            error.details().observed = p.data["after"].as_array().and_then(|r| r.first()).cloned();
        }
        error
    })
}

#[cfg(test)]
mod tests;
pub fn write(line: &str, kind: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    let result = out.write_all(line.as_bytes()).and_then(|_| out.flush());
    result.map_err(|e| {
        if e.kind() == io::ErrorKind::BrokenPipe && kind != "mutation" {
            Error::new(0, "closed_pipe", "Output pipe closed")
        } else {
            let mut error = Error::io("stdout", e);
            error.exit = 7;
            error.code = "io_error";
            error
        }
    })
}
