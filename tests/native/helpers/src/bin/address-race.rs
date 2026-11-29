use std::process::{Command, Stdio};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [binary, verb, prefix, device] = args.as_slice() else {
        panic!(
            "Supply the nesh executable, add or delete, an address prefix and the disposable interface"
        );
    };
    assert!(matches!(verb.as_str(), "add" | "delete"));
    let clients: Vec<_> = (0..2)
        .map(|_| {
            Command::new(binary)
                .args(["--json", "addr", verb, prefix, "--dev", device])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut applied = false;
    for child in clients {
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            assert!(out.stderr.is_empty());
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(v["data"]["verified"], true);
            match v["data"]["status"].as_str() {
                Some("applied") => applied = true,
                Some("unchanged") if verb == "add" => (),
                status => panic!("Unexpected result: {status:?}"),
            }
        } else {
            assert!(out.stdout.is_empty());
            let v: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
            assert!(matches!(out.status.code(), Some(3 | 6)), "{v}");
            assert!(
                matches!(
                    v["error"]["code"].as_str(),
                    Some("already_exists" | "concurrent_change" | "not_found")
                ),
                "{v}"
            );
        }
    }
    assert!(applied, "Neither client applied the change");
    println!("Verified concurrent address {verb} responses");
}
