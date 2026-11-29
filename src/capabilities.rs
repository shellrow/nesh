use crate::{cli::GROUPS, model::*};
use serde_json::json;
pub fn list(l: Option<&Link>) -> Payload {
    let mut rows = vec![];
    for (group, verbs) in GROUPS
        .iter()
        .map(|(g, _, vs)| (*g, *vs))
        .chain([("capabilities", &[""][..]), ("monitor", &[""][..])])
    {
        for verb in verbs {
            let write = matches!(
                *verb,
                "add" | "replace" | "set" | "clear" | "delete" | "propose"
            );
            let mut limits = vec![];
            let mut support = if write { "conditional" } else { "supported" };
            let provider = match group {
                "interface" if *verb == "default" => "netdev",
                "interface" | "address" | "stats" => {
                    if cfg!(windows) {
                        "IP Helper"
                    } else if cfg!(target_os = "linux") {
                        "rtnetlink"
                    } else {
                        "getifaddrs/ioctl"
                    }
                }
                "route" => {
                    if *verb == "list" && cfg!(windows) {
                        "netroute"
                    } else if *verb == "list" && !cfg!(target_os = "linux") {
                        "routing sysctl"
                    } else if cfg!(windows) {
                        "IP Helper"
                    } else if cfg!(target_os = "linux") {
                        "rtnetlink"
                    } else {
                        "PF_ROUTE"
                    }
                }
                "neighbor" => {
                    if cfg!(windows) {
                        "IP Helper"
                    } else if cfg!(target_os = "linux") {
                        "rtnetlink"
                    } else {
                        "PF_ROUTE"
                    }
                }
                "dns" if *verb == "propose" => {
                    if !cfg!(target_os = "openbsd") {
                        support = "unsupported";
                        limits.push("Requires OpenBSD resolvd")
                    }
                    "RTM_PROPOSAL"
                }
                "dns" => crate::dns::provider(),
                "socket" => {
                    limits.push("Ownership is limited to visible processes");
                    if cfg!(windows) {
                        limits.push(
                            "UDP peer addresses are unavailable from the Windows endpoint table",
                        );
                    }
                    "netsock"
                }
                "monitor" if cfg!(windows) => "IP Helper notifications",
                "monitor" if cfg!(target_os = "linux") => "rtnetlink multicast",
                "monitor" if cfg!(target_os = "macos") => "PF_ROUTE / SCDynamicStore",
                "monitor" => "PF_ROUTE",
                _ => "nesh",
            };
            if group == "monitor" {
                if cfg!(any(windows, target_os = "netbsd")) {
                    limits.push("Adapter fields without native notifications are reconciled on the sampling interval");
                }
                limits.push("Native interface, address and route notifications; socket and stats changes are sampled");
                limits.push(if cfg!(windows) {
                    "Neighbor and DNS changes are sampled"
                } else if cfg!(target_os = "macos") {
                    "DNS uses SCDynamicStore notifications"
                } else if cfg!(target_os = "linux") {
                    "DNS service changes use D-Bus signals; resolver file changes are sampled"
                } else if cfg!(target_os = "openbsd") {
                    "Routing proposals invalidate DNS and the resolver file is sampled"
                } else {
                    "DNS is sampled at the requested interval"
                });
            }
            if group == "route" {
                if !cfg!(any(
                    target_os = "linux",
                    target_os = "openbsd",
                    target_os = "freebsd"
                )) {
                    limits.push("Only the current routing context is accessible");
                }
                if write && !cfg!(any(target_os = "linux", target_os = "openbsd", windows)) {
                    limits.push("The native API does not set route metrics");
                }
            }
            if group == "address"
                && write
                && (cfg!(windows) || l.is_some_and(|l| l.kind != "point_to_point"))
            {
                limits.push("An explicit peer is unavailable on this target");
            }
            if group == "neighbor"
                && matches!(*verb, "add" | "replace")
                && l.is_some_and(|l| {
                    l.link_address.is_none()
                        || matches!(l.kind.as_str(), "loopback" | "point_to_point")
                })
            {
                support = "unsupported";
                limits.push("This link has no usable peer link-layer address");
            }
            if group == "stats" {
                limits.push("Counter availability and native widths depend on the driver");
            }
            if group == "dns" && write && *verb != "propose" {
                limits.push(if cfg!(target_os = "linux") { "Per-link owner arbitration; file writes require an administrator-managed global file" } else if cfg!(target_os = "macos") { "Select one current network service" } else if cfg!(windows) { "Per-adapter, per-family overrides subject to DNS Client policy" } else { "Global administrator-managed resolver file only" });
            }
            rows.push(json!({"row":"capability","operation":format!("{group} {verb}").trim_end(),"scope":"current","dev":l.map(|l|&l.dev),
                "provider":provider,"support":support,"delivery":if *verb=="propose"{"submission"}else if group=="monitor"{"native"}else if *verb=="watch"{"sampled"}else{"snapshot"},
                "persistence":if write{Some(if group=="dns"{"provider_managed"}else{"runtime"})}else{None},"limits":limits,"privilege":if group=="dns" && write && *verb!="propose"{"provider_policy"}else if write{"network_admin"}else if group=="socket"{"visibility_limited"}else{"user"}}));
            if group == "monitor" {
                let base = rows.last().unwrap().clone();
                for topic in [
                    "interface",
                    "address",
                    "route",
                    "neighbor",
                    "dns",
                    "socket",
                    "stats",
                ] {
                    let mut row = base.clone();
                    row["scope"] = json!(format!("topic:{topic}"));
                    let native = crate::platform::native_topic(topic);
                    row["delivery"] = json!(if native { "native" } else { "sampled" });
                    row["provider"] =
                        json!(if native && topic == "dns" && cfg!(target_os = "linux") {
                            "system bus / resolver file"
                        } else if native && topic == "dns" && cfg!(target_os = "macos") {
                            "SCDynamicStore"
                        } else if native {
                            provider
                        } else if topic == "dns" {
                            crate::dns::provider()
                        } else if topic == "socket" {
                            "netsock"
                        } else {
                            "snapshot"
                        });
                    row["limits"] = json!(if native {
                        vec![
                            "Notifications trigger a fresh snapshot. Periodic reconciliation covers fields without notifications.",
                        ]
                    } else {
                        vec!["States shorter than the sampling interval may be missed."]
                    });
                    rows.push(row);
                }
            }
        }
    }
    Payload::list(rows)
}
