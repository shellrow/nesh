use super::*;
use serde_json::json;

#[test]
fn human_views_preserve_columns_and_distinguish_absent_values() {
    for (group, owners, expected) in [
        (
            "address",
            false,
            "DEV  FAMILY  LOCAL/PREFIX  PEER  ORIGIN  STATE",
        ),
        (
            "route",
            false,
            "TABLE  FAMILY  DESTINATION  TYPE  VIA  DEV  METRIC",
        ),
        (
            "neighbor",
            false,
            "DEV  FAMILY  IP  LINK-ADDRESS  STATE  PERMANENT",
        ),
        ("socket", false, "PROTO  LOCAL  REMOTE  STATE"),
        ("socket", true, "PROTO  LOCAL  REMOTE  STATE  OWNERS"),
        (
            "stats",
            false,
            "DEV  RX-B  TX-B  RX-PKT  TX-PKT  RX-ERR  TX-ERR  RX-DROP  TX-DROP",
        ),
        (
            "capabilities",
            false,
            "OPERATION  SCOPE  PROVIDER  SUPPORT  DELIVERY  PERSISTENCE  LIMIT",
        ),
        ("dns", false, "DNS scopes  []"),
    ] {
        assert_eq!(
            list(group, &[], owners, &Devices::default()),
            format!("{expected}\n")
        );
    }
    let endpoint = json!({"ip":{"address":"fe80::1","family":"ipv6","zone":"index:7"},"port":0});
    assert_eq!(text(&endpoint), "[fe80::1%index:7]:0");
    assert_eq!(text(&json!(null)), "-");
    assert_eq!(text(&json!([])), "[]");
    assert_eq!(safe("\u{6c34}\n\x1b"), "\u{6c34}\\n\\u{1b}");
    assert_eq!(safe("a\u{202e}b"), "a\\u{202e}b");
    let sock = json!({"protocol":"udp","local":endpoint,"remote":null,"state":null,"owners":[]});
    assert!(
        list("socket", &[sock], true, &Devices::default())
            .lines()
            .nth(1)
            .unwrap()
            .ends_with("  []")
    );
    let dns = json!({"scope":"global","view":"configured","family":null,"provider":"file",
                     "persistence":"file","servers":[],"search":["a.test","b.test"]});
    assert_eq!(
        list("dns", &[dns], false, &Devices::default()),
        "global configured (-)\n  Provider  file\n  Device  -\n  Service  -\n  Persistence  file\n  Servers  []\n  Search  a.test, b.test\n  Routing domains  -\n"
    );
}

#[test]
fn table_aligns_wide_interface_names() {
    let rows = vec![
        vec!["x".into(), "up".into()],
        vec!["\u{6709}\u{7dda}".into(), "up".into()],
    ];
    assert_eq!(
        table(&["DEV", "OPER"], rows),
        "DEV   OPER\nx     up\n\u{6709}\u{7dda}  up\n"
    );
}

#[test]
fn missing_default_interface_returns_not_found() {
    let mut q = Query::unfiltered("interface");
    q.verb = "default".into();
    let result = crate::inspect::snapshot_with_inventory(&q, true, &Inventory::default());
    assert_eq!(result.err().unwrap().code, "not_found");
}
