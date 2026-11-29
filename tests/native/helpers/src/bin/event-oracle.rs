//! Replay a native monitor transcript and wait for one independently identified fixture change.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [file, topic, action, device, selector] = args.as_slice() else {
        panic!(
            "Supply the NDJSON file, topic, action, canonical device and expected address or service"
        );
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut input = BufReader::new(File::open(file).unwrap());
    let mut line = String::new();
    let mut seq = 0;
    let mut rows = BTreeMap::new();
    loop {
        assert!(
            Instant::now() < deadline,
            "Missing {topic} {action} for {selector}"
        );
        if input.read_line(&mut line).unwrap() == 0 || !line.ends_with('\n') {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        let record: Value = serde_json::from_str(&line).unwrap();
        line.clear();
        let e = &record["data"];
        seq += 1;
        assert_eq!(e["seq"].as_str().unwrap().parse::<u64>().unwrap(), seq);
        let Some(key) = e["key"].as_str() else {
            if e["action"] == "ready" && action == "ready" {
                return;
            }
            continue;
        };
        let key = (e["topic"].as_str().unwrap().to_owned(), key.to_owned());
        match e["action"].as_str().unwrap() {
            "initial" | "add" => {
                assert!(e["before"].is_null());
                assert!(
                    rows.insert(key, e["after"].clone()).is_none(),
                    "Repeated row insertion"
                );
            }
            "remove" => {
                assert_eq!(
                    rows.remove(&key).as_ref(),
                    Some(&e["before"]),
                    "Removal before-image"
                );
                assert!(e["after"].is_null());
            }
            "change" => {
                assert_eq!(
                    rows.insert(key, e["after"].clone()).as_ref(),
                    Some(&e["before"]),
                    "Change before-image"
                );
            }
            other => panic!("Unexpected row action {other}"),
        }
        if e["topic"] != *topic || e["action"] != *action {
            continue;
        }
        let r = &e[if action == "remove" {
            "before"
        } else {
            "after"
        }];
        let matches = match topic.as_str() {
            "address" => r["dev"] == *device && r["local"]["address"] == *selector,
            "neighbor" => r["dev"] == *device && r["ip"]["address"] == *selector,
            "route" => {
                r["destination"]["address"] == *selector
                    && r["hops"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|h| h["dev"] == *device)
            }
            "dns" => {
                (r["dev"] == *device
                    || r["service"] == *device
                    || (device == "global" && r["scope"] == "global" && r["dev"].is_null()))
                    && r["servers"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|s| s["ip"]["address"] == *selector))
            }
            other => panic!("Unsupported oracle topic {other}"),
        };
        if matches {
            assert!(matches!(
                e["delivery"].as_str(),
                Some("native" | "sampled" | "resync")
            ));
            return;
        }
    }
}
