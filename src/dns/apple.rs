use super::*;
use plist::Value as Plist;
mod configuration;
use configuration::entries;
fn field<'a>(p: &'a Plist, k: &str) -> Option<&'a str> {
    p.as_dictionary()?.get(k)?.as_string()
}
fn row(p: &Plist, inv: &Inventory) -> Result<Value> {
    let d = p
        .as_dictionary()
        .ok_or_else(|| Error::invalid("Expected a DNS entity"))?;
    let cfg = d.get("config").and_then(Plist::as_dictionary);
    let link = field(p, "device").and_then(|n| inv.links.values().find(|l| l.name == n));
    let dev = link.map(|l| l.dev.as_str());
    let list = |key: &str| -> Result<Option<Vec<String>>> {
        cfg.and_then(|d| d.get(key))
            .map(|v| {
                v.as_array()
                    .ok_or_else(|| Error::invalid("Expected DNS list"))?
                    .iter()
                    .map(|v| {
                        v.as_string()
                            .map(String::from)
                            .ok_or_else(|| Error::invalid("Expected DNS string"))
                    })
                    .collect()
            })
            .transpose()
    };
    let servers = list("ServerAddresses")?
        .map(|items| {
            items
                .into_iter()
                .map(|s| {
                    let (ip, z) = cli::scoped_ip(&s)
                        .map_err(|_| Error::invalid("Invalid system DNS address"))?;
                    let scope = if z.is_some() {
                        zone(ip, z, link, inv)?.map(|l| l.dev.as_str())
                    } else {
                        dev
                    };
                    let mut entry = server(ip, scope);
                    if let Some(port) = cfg
                        .and_then(|c| c.get("ServerPort"))
                        .and_then(Plist::as_unsigned_integer)
                    {
                        entry["port"] = json!(
                            u16::try_from(port)
                                .map_err(|_| Error::invalid("Invalid DNS server port"))?
                        );
                    }
                    Ok(entry)
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    Ok(
        json!({"row":"dns","provider":"SystemConfiguration","scope":if field(p,"service").is_some(){"service"}else{"global"},"dev":dev,"service":field(p,"service"),"view":field(p,"view"),
        "persistence":if field(p,"view")==Some("configured"){"persistent"}else{"provider_managed"},"family":null,"servers":servers,"search":list("SearchDomains")?,"routing_domains":list("SupplementalMatchDomains")?,"automatic":null,"native":[]}),
    )
}
pub fn rows(inv: &Inventory) -> Result<Vec<Value>> {
    entries()?.iter().map(|p| row(p, inv)).collect()
}
pub fn change(q: &Query, inv: &Inventory, l: Option<&Link>) -> Result<Payload> {
    let mut candidates = entries()?
        .into_iter()
        .filter(|p| {
            field(p, "view") == Some("configured")
                && q.string("service")
                    .is_none_or(|id| field(p, "service") == Some(id))
                && l.is_none_or(|l| field(p, "device") == Some(&l.name))
        })
        .collect::<Vec<_>>();
    if candidates.len() > 1 {
        let mut e = Error::new(
            6,
            "ambiguous_target",
            "Multiple services match. Select --service.",
        );
        e.candidates = candidates
            .iter()
            .filter_map(|p| field(p, "service").map(str::to_owned))
            .collect();
        return Err(e);
    }
    let p = candidates
        .pop()
        .ok_or_else(|| Error::missing("No matching network service"))?;
    let id = field(&p, "service").ok_or_else(|| Error::invalid("Missing service ID"))?;
    let service_link = field(&p, "device").and_then(|n| inv.links.values().find(|l| l.name == n));
    let desired = desired(q, inv, service_link)?;
    if service_link.is_none() && q.values("server").iter().any(|s| s.contains('%')) {
        return Err(Error::usage(
            "Cannot match the DNS server zone to a service interface",
        ));
    }
    let before = row(&p, inv)?;
    let prev = p.as_dictionary().and_then(|d| d.get("config"));
    let mut dict = prev
        .and_then(Plist::as_dictionary)
        .cloned()
        .unwrap_or_default();
    for (k, list) in [
        (
            "ServerAddresses",
            desired
                .0
                .map(|ips| ips.into_iter().map(|i| i.to_string()).collect()),
        ),
        ("SearchDomains", desired.1),
    ] {
        if let Some(list) = list {
            if list.is_empty() {
                dict.remove(k);
            } else {
                dict.insert(
                    k.into(),
                    Plist::Array(list.into_iter().map(Plist::String).collect()),
                );
            }
        }
    }
    let mut wanted = p.clone();
    wanted
        .as_dictionary_mut()
        .unwrap()
        .insert("config".into(), Plist::Dictionary(dict.clone()));
    let intended = row(&wanted, inv)?;
    let same = before == intended;
    let result = |status: &str, after: Option<Value>| Payload {
        kind: "mutation",
        data: json!({"status":status,"provider":"SCPreferences","persistence":"persistent","target":id,"before":[before],"intended":[intended],"after":after.clone().map(|v|vec![v]),"steps":if same{vec![]}else{vec!["Lock service preferences, compare, commit and apply DNS fields"]},"effects":["Active resolver inputs may differ by service and VPN scope."],"reversible":"exact_fields","verified":after.is_some()}),
        issues: vec![],
    };
    if q.flag("dry-run") {
        return Ok(result("planned", None));
    }
    if same {
        let confirmed = entries()?
            .into_iter()
            .find(|r| field(r, "service") == Some(id) && field(r, "view") == Some("configured"));
        if confirmed.as_ref() != Some(&p) {
            return Err(Error::conflict("Service changed during preparation"));
        }
        return Ok(result("unchanged", Some(before.clone())));
    }
    crate::stream::interrupt()?;
    if let Err(configuration::Failure {
        errno: rc,
        status: sc_status,
        rollback,
    }) = configuration::apply(id, field(&p, "device"), prev, &Plist::Dictionary(dict))
    {
        let mut e = if rc == libc::EBUSY {
            Error::conflict("Service preferences changed before commit")
        } else {
            Error::io("SCPreferences", std::io::Error::from_raw_os_error(rc))
        };
        e.provider = Some("SCPreferences");
        e.details().target = Some(id.to_owned());
        if sc_status != 0 {
            e.details().native =
                Some(json!({"domain":"SystemConfiguration","code":sc_status.to_string()}));
        }
        if rollback != 0 {
            let restored = rollback == 1;
            if !restored {
                e.exit = 8;
                e.code = "partial_change";
            }
            e.rollback = Some(Box::new(
                json!({"status":if restored {"restored"} else {"partial"},
                "restored":if restored {vec![id]} else {vec![]}, "outstanding":if restored {vec![]} else {vec![id]},
                "recovery":"Inspect the configured and active service DNS settings before retrying."}),
            ));
        }
        return Err(e);
    }
    let after = rows(inv)
        .map_err(|_| {
            Error::new(
                8,
                "outcome_unknown",
                "Cannot verify committed service preferences",
            )
        })?
        .into_iter()
        .find(|r| r["service"] == id && r["view"] == "configured");
    if after.as_ref() != Some(&intended) {
        return Err(Error::new(
            8,
            "partial_change",
            "Service DNS readback differs from intended fields",
        ));
    }
    Ok(result("applied", after))
}
