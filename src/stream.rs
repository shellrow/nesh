use crate::{
    cli::Query,
    error::{Error, Result},
    inspect,
    model::*,
    output,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
pub fn interrupt() -> Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        Err(Error::new(130, "interrupted", "Interrupted"))
    } else {
        Ok(())
    }
}
#[cfg(unix)]
extern "C" fn on_interrupt(_: i32) {
    INTERRUPTED.store(true, Ordering::Relaxed)
}
#[cfg(windows)]
unsafe extern "system" fn on_interrupt(t: u32) -> i32 {
    if t < 2 {
        INTERRUPTED.store(true, Ordering::Relaxed);
        1
    } else {
        0
    }
}
pub fn install_interrupt_handler() {
    #[cfg(unix)]
    unsafe {
        libc::signal(
            libc::SIGINT,
            on_interrupt as *const () as libc::sighandler_t,
        );
    }
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_interrupt), 1);
    }
}
struct Writer {
    records: mpsc::SyncSender<String>,
    completion: mpsc::Receiver<Result<()>>,
}
impl Writer {
    fn start() -> Self {
        let (records, incoming) = mpsc::sync_channel::<String>(64);
        let (done, completion) = mpsc::channel();
        std::thread::spawn(move || {
            let result = incoming
                .iter()
                .try_for_each(|line| output::write(&line, "stream"));
            let _ = done.send(result);
        });
        Self {
            records,
            completion,
        }
    }
    fn active(&self) -> Result<()> {
        interrupt()?;
        match self.completion.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => Ok(()),
            Err(_) => Err(Error::new(7, "io_error", "Stream writer stopped")),
        }
    }
    fn emit(
        &self,
        q: &Query,
        payload: Payload,
        machine: bool,
        inv: Option<&Inventory>,
    ) -> Result<()> {
        let mut line = output::render(q, &payload, machine, inv)?;
        loop {
            self.active()?;
            match self.records.try_send(line) {
                Ok(()) => return Ok(()),
                Err(mpsc::TrySendError::Full(record)) => {
                    line = record;
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return self.completion.recv().unwrap_or_else(|_| {
                        Err(Error::new(7, "io_error", "Stream writer stopped"))
                    });
                }
            }
        }
    }
    fn finish(self) -> Result<()> {
        drop(self.records);
        loop {
            interrupt()?;
            match self.completion.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Ok(()), // active() already returned the writer's error
            }
        }
    }
}
pub fn run(q: &Query, json: bool) -> Result<()> {
    let interval = Duration::from_millis(q.num("interval").unwrap_or(1000).into());
    let writer = Writer::start();
    let result = if q.group == "stats" {
        watch(q, json, interval, &writer)
    } else {
        monitor(q, json, interval, &writer)
    };
    let flushed = writer.finish();
    result.and(flushed)
}
fn watch(q: &Query, machine: bool, interval: Duration, writer: &Writer) -> Result<()> {
    let mut previous = None;
    let mut baseline: BTreeMap<String, (Stats, String)> = BTreeMap::new();
    let mut selected = None;
    for tick in 1u64.. {
        interrupt()?;
        let now = Instant::now();
        let inv = crate::platform::stats_inventory()?;
        let link = inspect::select(q, &inv).map_err(|e| {
            if tick > 1 && e.exit == 3 {
                Error::new(6, "stale_target", "Selected interface disappeared")
            } else {
                e
            }
        })?;
        if let Some(l) = link {
            if selected
                .as_ref()
                .is_some_and(|s: &Link| !s.same_identity(l))
            {
                return Err(Error::new(
                    6,
                    "stale_target",
                    "Selected interface was replaced",
                ));
            }
            selected = Some(l.clone())
        }
        let elapsed = previous.map(|p| now.saturating_duration_since(p));
        let mut next = BTreeMap::new();
        let mut items = vec![];
        let mut issues = vec![];
        let t = crate::model::now();
        for l in inv
            .links
            .values()
            .filter(|l| link.is_none_or(|v| v.index == l.index))
        {
            let stats = inv.stats.get(&l.index).ok_or_else(|| {
                Error::new(7, "native_failure", "Interface statistics disappeared")
            })?;
            let row = stats.row(&l.dev, &t);
            let identity = format!("{:?}/{:?}/{}", l.raw_name, l.link_address, l.kind);
            let (delta, rates, reason) =
                counter_deltas(stats, &identity, baseline.get(&l.dev), elapsed);
            if stats.values.contains(&None) {
                issues.push(issue(
                    "counter_unavailable",
                    &format!("/items/{}/stats/counters", items.len()),
                    "The provider does not export every counter",
                ))
            }
            next.insert(l.dev.clone(), (stats.clone(), identity));
            items.push(json!({"stats":row,"delta":delta,"rx_bytes_per_s":rates[0],"tx_bytes_per_s":rates[1],"discontinuity":reason}))
        }
        writer.emit(
            q,
            Payload {
                kind: "sample",
                data: json!({"tick":tick.to_string(),"elapsed_ms":elapsed.map(|d|u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),"items":items}),
                issues,
            },
            machine,
            Some(&inv),
        )?;
        if q.num("count").is_some_and(|n| tick >= u64::from(n)) {
            break;
        }
        previous = Some(now);
        baseline = next;
        let deadline = now + interval;
        while Instant::now() < deadline {
            writer.active()?;
            std::thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50)),
            );
        }
    }
    Ok(())
}
fn counter_deltas(
    current: &Stats,
    identity: &str,
    previous: Option<&(Stats, String)>,
    elapsed: Option<Duration>,
) -> (Value, [Option<f64>; 2], Option<&'static str>) {
    let mut rates = [None, None];
    let mut delta = json!({});
    let mut reason = None;
    for (i, key) in COUNTERS.iter().enumerate() {
        let difference = match (previous, elapsed, current.values[i]) {
            (None, Some(_), _) => Err("new_interface"),
            (Some((base, id)), Some(dt), Some(value)) => {
                if id != identity
                    || base.source != current.source
                    || base.widths[i] != current.widths[i]
                {
                    Err("source_changed")
                } else if dt.is_zero() {
                    Err("clock_discontinuity")
                } else if current.widths[i] == 32 {
                    // Without a verified maximum rate, even an increasing 32-bit
                    // reading cannot exclude a complete wrap between samples.
                    Err("ambiguous_wrap")
                } else {
                    base.values[i]
                        .map(|old| value.checked_sub(old).ok_or("counter_decreased"))
                        .transpose()
                }
            }
            _ => Ok(None),
        };
        let value = difference.unwrap_or_else(|cause| {
            reason.get_or_insert(cause);
            None
        });
        if i < 2 {
            rates[i] = value
                .zip(elapsed)
                .map(|(n, dt)| n as f64 / dt.as_secs_f64());
        }
        delta[*key] = json!(value.map(|n| n.to_string()));
    }
    (delta, rates, reason)
}

#[cfg(test)]
mod counter_tests {
    use super::*;
    #[test]
    fn counter_reset_wrap_source_and_replacement() {
        let base = Stats {
            values: [Some(100); 8],
            widths: [64; 8],
            source: "fixture",
        };
        let old = (base.clone(), "fixture-link".to_owned());
        let mut cur = base.clone();
        cur.values[0] = Some(150);
        cur.values[7] = None;
        let sample = |cur: &Stats, id, dt| counter_deltas(cur, id, Some(&old), Some(dt));
        let dt = Duration::from_millis(250);
        let (d, rates, reason) = sample(&cur, "fixture-link", dt);
        assert_eq!(d["rx_bytes"], "50");
        assert!(d["tx_drops"].is_null());
        assert_eq!((rates[0], reason), (Some(200.0), None));
        assert_eq!(sample(&cur, "new-link", dt).2, Some("source_changed"));
        assert_eq!(
            sample(&cur, "fixture-link", Duration::ZERO).2,
            Some("clock_discontinuity")
        );
        cur.values[0] = Some(9);
        let (d, rates, reason) = sample(&cur, "fixture-link", dt);
        assert!(d["rx_bytes"].is_null() && rates[0].is_none());
        assert_eq!(reason, Some("counter_decreased"));
        cur.widths[0] = 32;
        assert_eq!(sample(&cur, "fixture-link", dt).2, Some("source_changed"));
        let mut wrapped = cur.clone();
        wrapped.values[0] = Some(u64::from(u32::MAX) - 4);
        let (d, _, reason) =
            counter_deltas(&cur, "fixture-link", Some(&(wrapped, old.1)), Some(dt));
        assert!(d["rx_bytes"].is_null());
        assert_eq!(reason, Some("ambiguous_wrap"));
        assert_eq!(
            counter_deltas(&cur, "new", None, Some(dt)).2,
            Some("new_interface")
        );
        assert_eq!(counter_deltas(&cur, "new", None, None).1, [None, None]);
    }
}

type Cache = BTreeMap<String, Value>;
fn key(t: &str, r: &Value) -> String {
    let values = match t {
        "interface" => vec![&r["dev"], &r["name"], &r["link_address"]],
        "stats" => vec![&r["dev"]],
        "address" => vec![&r["dev"], &r["local"], &r["prefix_len"], &r["peer"]],
        "neighbor" => vec![&r["dev"], &r["ip"]],
        "route" => vec![
            &r["table"],
            &r["context"],
            &r["destination"],
            &r["prefix_len"],
            &r["source_prefix"],
            &r["type"],
            &r["metric"],
            &r["hops"],
        ],
        "socket" => vec![&r["protocol"], &r["local"], &r["remote"], &r["native_id"]],
        _ => vec![
            &r["provider"],
            &r["scope"],
            &r["dev"],
            &r["service"],
            &r["view"],
            &r["family"],
        ],
    };
    json!(values).to_string()
}
fn collect(topic: &str) -> Result<Cache> {
    collect_with_inventory(topic, None)
}
fn collect_with_inventory(topic: &str, inv: Option<&Inventory>) -> Result<Cache> {
    let q = Query::unfiltered(topic);
    let mut p = match inv {
        Some(inv) => inspect::snapshot_with_inventory(&q, false, inv)?,
        None => inspect::snapshot(&q)?,
    };
    let mut cache = BTreeMap::new();
    let mut occurrences = BTreeMap::new();
    for row in std::mem::take(p.data["items"].as_array_mut().unwrap()) {
        let base = key(topic, &row);
        let n = occurrences.entry(base.clone()).or_insert(0usize);
        cache.insert(format!("{base}/{n}"), row);
        *n += 1;
    }
    Ok(cache)
}
fn equal(topic: &str, a: &Value, b: &Value, elapsed: Duration) -> bool {
    match topic {
        "stats" => {
            a["counters"] == b["counters"]
                && a["widths"] == b["widths"]
                && a["source"] == b["source"]
        }
        "address" => {
            let mut a = a.clone();
            let mut b = b.clone();
            for k in ["preferred_lifetime_s", "valid_lifetime_s"] {
                if let (Some(old), Some(new)) = (
                    a[k].as_str().and_then(|s| s.parse::<u64>().ok()),
                    b[k].as_str().and_then(|s| s.parse::<u64>().ok()),
                ) && new <= old
                    && old - new <= elapsed.as_secs().saturating_add(1)
                {
                    a[k] = Value::Null;
                    b[k] = Value::Null
                }
            }
            a == b
        }
        _ => a == b,
    }
}
struct Sink<'a> {
    writer: &'a Writer,
    q: &'a Query,
    machine: bool,
    seq: u64,
    generation: u64,
    left: Option<u32>,
    topics: Vec<&'a str>,
}
impl Sink<'_> {
    fn event(
        &mut self,
        action: &str,
        t: Option<&str>,
        delivery: &str,
        key: Option<&str>,
        before: Option<&Value>,
        after: Option<&Value>,
    ) -> Result<bool> {
        interrupt()?;
        self.seq += 1;
        self.writer.emit(
            self.q,
            Payload {
                kind: "event",
                data: json!({"seq":self.seq.to_string(),"generation":self.generation.to_string(),"action":action,
            "topic":t,"topics":if t.is_some(){vec![]}else{self.topics.clone()},"delivery":delivery,"key":key,"before":before,"after":after,"reason":if action=="gap"{Some("Native notification loss or queue overflow")}else{None}}),
                issues: vec![],
            },
            self.machine,
            None,
        )?;
        if t.is_some()
            && let Some(n) = &mut self.left
        {
            *n -= 1;
            return Ok(*n == 0);
        }
        Ok(false)
    }
}
fn baseline<'a>(
    topics: &[&'a str],
    rx: &mpsc::Receiver<u8>,
    lost: &AtomicBool,
) -> Result<BTreeMap<&'a str, Cache>> {
    for _ in 0..3 {
        interrupt()?;
        // Hints received before the snapshot are already covered by the dump.
        for _ in 0..4096 {
            if rx.try_recv().is_err() {
                break;
            }
        }
        lost.store(false, Ordering::Release);
        let mut views = BTreeMap::new();
        for &topic in topics {
            views.insert(topic, collect(topic)?);
        }
        let pending = rx.try_iter().take(4096).fold(0, |mask, hint| mask | hint);
        for &topic in topics {
            if pending & crate::platform::topic_mask(topic) != 0 {
                views.insert(topic, collect(topic)?);
            }
        }
        if !lost.swap(false, Ordering::AcqRel) {
            return Ok(views);
        }
    }
    Err(Error::new(
        7,
        "notification_loss",
        "Notification loss prevented three consecutive monitor snapshots",
    ))
}
fn monitor(q: &Query, machine: bool, interval: Duration, writer: &Writer) -> Result<()> {
    let mut topics = q.values("topic");
    if topics.is_empty() {
        topics = vec!["interface", "address", "route", "neighbor", "dns"]
    }
    let native = topics.iter().any(|t| crate::platform::native_topic(t));
    let (tx, rx) = mpsc::sync_channel(4096);
    let lost = Arc::new(AtomicBool::new(false));
    let subscription = if native {
        Some(crate::platform::subscribe(
            tx.clone(),
            lost.clone(),
            &topics,
        )?)
    } else {
        None
    };
    #[cfg(unix)]
    let mut subscription = subscription;
    let backed = |topic: &str, _subscription: Option<&crate::platform::Subscription>| {
        #[cfg(target_os = "linux")]
        if topic == "dns" {
            return _subscription.is_some_and(|s| s.has_resolver());
        }
        crate::platform::native_topic(topic)
    };
    let mut address_sample = Instant::now();
    let mut views = baseline(&topics, &rx, &lost)?;
    let mut observed_addresses = views.get("address").cloned().unwrap_or_default();
    let mut sink = Sink {
        writer,
        q,
        machine,
        seq: 0,
        generation: 1,
        left: q.num("count"),
        topics: topics.clone(),
    };
    let delivery = |native_topics: usize| {
        if native_topics == topics.len() {
            "native"
        } else if native_topics > 0 {
            "mixed"
        } else {
            "sampled"
        }
    };
    sink.event(
        "ready",
        None,
        delivery(
            topics
                .iter()
                .filter(|t| backed(t, subscription.as_ref()))
                .count(),
        ),
        None,
        None,
        None,
    )?;
    if q.flag("initial") {
        for &t in &topics {
            for (k, r) in &views[t] {
                if sink.event("initial", Some(t), "snapshot", Some(k), None, Some(r))? {
                    return Ok(());
                }
            }
        }
    }
    // Native subscriptions keep invalidating their own topics while a slow
    // resolver or socket inventory is sampled. The coordinator is the sole
    // writer of consumer-visible views. It rejects a sample superseded by a
    // newer native read or a resync.
    let (jobs, incoming) = mpsc::channel::<Vec<(String, u64)>>();
    let (completed, samples) = mpsc::channel();
    std::thread::spawn(move || {
        for batch in incoming {
            let stats = batch.iter().any(|(t, _)| t == "stats");
            let mut inventory = None;
            for (topic, revision) in batch {
                let view = if topic == "socket" {
                    collect(&topic)
                } else {
                    (|| {
                        if inventory.is_none() {
                            inventory = Some(crate::platform::inventory(stats)?);
                        }
                        collect_with_inventory(&topic, inventory.as_ref())
                    })()
                };
                if completed.send((topic, revision, view)).is_err() {
                    return;
                }
            }
        }
    });
    let mut versions: BTreeMap<_, u64> = topics.iter().map(|&t| (t, 0)).collect();
    let mut pending = 0usize;
    let mut deadline = Instant::now() + interval;
    let mut reconcile = Instant::now() + Duration::from_secs(30);
    loop {
        writer.active()?;
        let hint = rx
            .recv_timeout(
                deadline
                    .min(reconcile)
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(if pending > 0 { 10 } else { 100 })),
            )
            .unwrap_or(0);
        let hinted = rx
            .try_iter()
            .take(4096)
            .fold(hint, |mask, next| mask | next);

        let tick = Instant::now() >= deadline;
        let heal = Instant::now() >= reconcile;
        #[cfg(unix)]
        if subscription
            .as_ref()
            .is_some_and(|s| s.needs_reconnect(heal && topics.contains(&"dns")))
        {
            #[cfg(target_os = "linux")]
            let had_resolver = subscription.as_ref().is_some_and(|s| s.has_resolver());
            drop(subscription.take());
            subscription = Some(crate::platform::subscribe(
                tx.clone(),
                lost.clone(),
                &topics,
            )?);
            #[cfg(target_os = "linux")]
            if !had_resolver && subscription.as_ref().is_some_and(|s| s.has_resolver()) {
                lost.store(true, Ordering::Release);
            }
        }
        let gap = lost.swap(false, Ordering::AcqRel);
        let mut ready = BTreeMap::new();
        while let Ok((topic, revision, result)) = samples.try_recv() {
            pending -= 1;
            if versions.get(topic.as_str()) == Some(&revision) {
                ready.insert(topic, result);
            }
        }
        if !tick && !heal && hinted == 0 && !gap && ready.is_empty() {
            continue;
        }
        if gap {
            sink.event(
                "gap",
                None,
                delivery(
                    topics
                        .iter()
                        .filter(|t| backed(t, subscription.as_ref()))
                        .count(),
                ),
                None,
                None,
                None,
            )?;
            sink.generation += 1;
            sink.event("resync_begin", None, "resync", None, None, None)?;
        }
        let mut recovered = if gap {
            Some(baseline(&topics, &rx, &lost)?)
        } else {
            None
        };
        let mut batch = vec![];
        for &t in &topics {
            let backed = backed(t, subscription.as_ref());
            let signal = backed && (hinted & crate::platform::topic_mask(t) != 0);
            // NetBSD sends IFINFO for administrative transitions but not every
            // SIOCSIFMTU. Windows IP-interface callbacks also cover only part
            // of the adapter row. Reconcile these fields on the sampling clock.
            let sampled = !backed
                || (cfg!(any(target_os = "linux", target_os = "openbsd")) && t == "dns")
                || (cfg!(all(unix, not(target_os = "linux"))) && t == "neighbor")
                || (cfg!(any(windows, target_os = "netbsd")) && t == "interface");
            let mut next = if let Some(views) = recovered.as_mut() {
                *versions.get_mut(t).unwrap() += 1;
                views.remove(t).unwrap()
            } else if signal {
                *versions.get_mut(t).unwrap() += 1;
                collect(t)?
            } else {
                if pending == 0 && ((tick && sampled) || (heal && backed)) {
                    batch.push((t.to_owned(), versions[t]));
                }
                let Some(view) = ready.remove(t) else {
                    continue;
                };
                view?
            };
            let elapsed = if t == "address" {
                let now = Instant::now();
                now.duration_since(std::mem::replace(&mut address_sample, now))
            } else {
                Duration::ZERO
            };
            let prior_addresses = if t == "address" {
                Some(std::mem::replace(&mut observed_addresses, next.clone()))
            } else {
                None
            };
            let mut old = views.remove(t).unwrap();
            let mode = if gap {
                "resync"
            } else if signal {
                "native"
            } else {
                "sampled"
            };
            for (k, a) in &old {
                if !next.contains_key(k)
                    && sink.event("remove", Some(t), mode, Some(k), Some(a), None)?
                {
                    return Ok(());
                }
            }
            for (k, b) in &mut next {
                let previous_sample = prior_addresses.as_ref().unwrap_or(&old).get(k);
                if previous_sample.is_some_and(|a| equal(t, a, b, elapsed))
                    && let Some(delivered) = old.remove(k)
                {
                    // Keep the exact consumer-visible before-image when a
                    // sample only advances timestamps or lifetime countdowns.
                    *b = delivered;
                    continue;
                }
                let a = old.get(k);
                if sink.event(
                    if a.is_some() { "change" } else { "add" },
                    Some(t),
                    mode,
                    Some(k),
                    a,
                    Some(b),
                )? {
                    return Ok(());
                }
            }
            views.insert(t, next);
        }
        if !batch.is_empty() {
            pending = batch.len();
            jobs.send(batch)
                .map_err(|_| Error::new(7, "io_error", "Monitor sampling worker stopped"))?;
        }
        if gap {
            sink.event("resync_end", None, "resync", None, None, None)?;
        }
        if heal {
            reconcile = Instant::now() + Duration::from_secs(30);
        }
        if tick {
            deadline = Instant::now() + interval
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_lifetimes_distinguish_elapsed_time_from_reconfiguration() {
        let addr =
            |lifetime| json!({"valid_lifetime_s":lifetime,"preferred_lifetime_s":"infinite"});
        for (old, new, elapsed, same) in [
            ("30", "29", 0, true),
            ("30", "24", 5, true),
            ("30", "10", 5, false),
            ("30", "31", 1, false),
            ("30", "infinite", 5, false),
            ("0", "0", 0, true),
        ] {
            assert_eq!(
                equal(
                    "address",
                    &addr(old),
                    &addr(new),
                    Duration::from_secs(elapsed)
                ),
                same
            );
        }
    }
}
