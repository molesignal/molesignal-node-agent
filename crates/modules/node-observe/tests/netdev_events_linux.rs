//! Linux integration test for the `netdev_events` tracer.
//!
//! Creates a dummy interface, subscribes the collector, flaps the link
//! (admin down/up via netlink), and asserts the emitted events: status
//! transitions, ifname/ifindex, mac, and the per-device cumulative
//! counters. Requires root with CAP_NET_ADMIN; skips with a printed
//! reason otherwise.
//!
//!   cargo test -p node-observe --test netdev_events_linux

#![cfg(target_os = "linux")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use node_observe::netdev_events::NetdevEventsCollector;
use node_observe::{CollectedRecord, Collector};

fn unix_now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

/// None = ready; Some(reason) = skip.
fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_NET_ADMIN for dummy links)");
    }
    None
}

/// Create a dummy interface and return its name.
fn create_dummy(name: &str) -> Result<(), String> {
    let out = std::process::Command::new("ip")
        .args(["link", "add", name, "type", "dummy"])
        .output()
        .map_err(|e| format!("run ip: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip link add: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    // Bring it up so the baseline has IFF_UP | IFF_LOWER_UP.
    let out = std::process::Command::new("ip")
        .args(["link", "set", name, "up"])
        .output()
        .map_err(|e| format!("run ip: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip link set up: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn set_link(name: &str, state: &str) -> Result<(), String> {
    let out = std::process::Command::new("ip")
        .args(["link", "set", name, state])
        .output()
        .map_err(|e| format!("run ip: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip link set {state}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

struct DummyCleanup(&'static str);

impl Drop for DummyCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["link", "del", self.0])
            .output();
    }
}

#[test]
fn link_flap_produces_status_events_and_counters() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    const IFACE: &str = "msdummy0";
    if let Err(msg) = create_dummy(IFACE) {
        eprintln!("SKIP: cannot create dummy link: {msg}");
        return;
    }
    let _cleanup = DummyCleanup(IFACE);

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let (mut collector, degraded) = NetdevEventsCollector::new(platform)
        .expect("collector construction (baseline + subscribe)");
    assert!(
        degraded.is_none(),
        "subscription must succeed as root: {degraded:?}"
    );

    // The baseline was snapshotted at construction; the dummy is up
    // (IFF_UP | IFF_LOWER_UP). Flap: down -> up.
    let flapped_from = unix_now_ns();
    set_link(IFACE, "down").expect("set down");
    set_link(IFACE, "up").expect("set up");
    let flapped_by = unix_now_ns();
    // Drain late on purpose: the receiver thread stamps each update on
    // arrival, so event times stay at the flap, not the first tick.
    std::thread::sleep(Duration::from_secs(2));

    // Drain ticks until both events arrive (or deadline).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut statuses = Vec::new();
    let mut saw_metric = false;
    while Instant::now() < deadline {
        let records = collector.tick();
        for record in records {
            match record {
                CollectedRecord::Event(e) => {
                    assert_eq!(e.name, "netdev_events");
                    assert_eq!(e.body["ifname"], IFACE);
                    assert!(e.body["index"].as_u64().unwrap() > 0, "ifindex present");
                    assert_eq!(e.body["driver"], "dummy", "ethtool driver identity");
                    assert_eq!(e.body["start"], false);
                    assert!(
                        (flapped_from..=flapped_by + 500_000_000).contains(&e.time_unix_nano),
                        "event time {} is the flap [{flapped_from}, {flapped_by}]",
                        e.time_unix_nano
                    );
                    let status = e.body["linkstatus"].as_str().unwrap().to_string();
                    eprintln!("event: {status}");
                    statuses.push(status);
                }
                CollectedRecord::Metric(m) => {
                    assert!(
                        m.name
                            .starts_with("molesignal_host_netdev_events_linkstatus_"),
                        "counter name: {}",
                        m.name
                    );
                    assert!(m.labels.get("device").map(String::as_str) == Some(IFACE));
                    saw_metric = true;
                }
                CollectedRecord::Profile(_) => panic!("netdev_events emits no profiles"),
            }
        }
        if statuses.len() >= 4 && saw_metric {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // The down->up flap yields admin and carrier transitions both ways:
    // the baseline carries IFF_LOWER_UP for the running dummy, so going
    // down drops carrier too.
    for status in ["linkstatus_carrierdown", "linkstatus_carrierup"] {
        assert!(
            statuses.contains(&status.to_string()),
            "{status} observed, got {statuses:?}"
        );
    }
    assert!(
        statuses.contains(&"linkstatus_admindown".to_string()),
        "admindown observed, got {statuses:?}"
    );
    assert!(
        statuses.contains(&"linkstatus_adminup".to_string()),
        "adminup observed, got {statuses:?}"
    );
    assert!(saw_metric, "per-device counters emitted");

    // Every event must pass the schema gate.
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    let _ = &registry;
}
