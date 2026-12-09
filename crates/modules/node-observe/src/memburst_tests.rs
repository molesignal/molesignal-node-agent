use std::sync::Arc;

use super::*;
use crate::test_platform::FakePlatform;
use node_platform::{MemInfoEntry, ProcessRss};

const TICK: Duration = Duration::from_secs(15);
const MIB: u64 = 1024 * 1024;

fn meminfo(total: u64, active: u64, inactive: u64) -> Option<Vec<MemInfoEntry>> {
    Some(vec![
        MemInfoEntry {
            key: "MemTotal".into(),
            value_bytes: total,
        },
        MemInfoEntry {
            key: "Active(anon)".into(),
            value_bytes: active,
        },
        MemInfoEntry {
            key: "Inactive(anon)".into(),
            value_bytes: inactive,
        },
    ])
}

fn platform() -> Arc<FakePlatform> {
    let mut p = FakePlatform::new();
    p.processes = vec![
        ProcessRss {
            pid: 1,
            name: "systemd".into(),
            rss_bytes: 10 * MIB,
        },
        ProcessRss {
            pid: 4242,
            name: "java".into(),
            rss_bytes: 600 * MIB,
        },
        ProcessRss {
            pid: 77,
            name: "mysqld".into(),
            rss_bytes: 50 * MIB,
        },
    ];
    Arc::new(p)
}

/// 60 s window = 4 samples at 15 s; 100 % growth, 70 % floor.
fn config() -> MemburstConfig {
    MemburstConfig {
        window: Duration::from_secs(60),
        top_processes: 2,
        ..MemburstConfig::default()
    }
}

fn collector(p: &Arc<FakePlatform>, state: Option<PathBuf>) -> MemburstCollector {
    MemburstCollector::new(p.clone(), config(), TICK, state).unwrap()
}

/// Feed anon values (MiB, MemTotal 1000 MiB) one per tick; returns events.
fn feed(
    c: &mut MemburstCollector,
    p: &FakePlatform,
    start_tick: u64,
    anon_mib: &[u64],
) -> Vec<HostEvent> {
    let mut events = Vec::new();
    for (i, anon) in anon_mib.iter().enumerate() {
        *p.meminfo.lock().unwrap() = meminfo(1000 * MIB, anon * MIB, 0);
        let n = start_tick + i as u64;
        for record in c.tick_at(TICK * n as u32, SystemTime::now()) {
            if let CollectedRecord::Event(e) = record {
                events.push(e);
            }
        }
    }
    events
}

#[test]
fn burst_reports_the_top_processes() {
    let p = platform();
    let mut c = collector(&p, None);
    let events = feed(&mut c, &p, 0, &[300, 300, 300, 700]);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.name, "memburst");
    assert_eq!(e.domain, EventDomain::HostAutotracing);
    let top = e.body["top_memory_usage"].as_array().unwrap();
    assert_eq!(top.len(), 2, "DumpProcessMaxNum");
    assert_eq!(top[0]["PID"], 4242);
    assert_eq!(top[0]["ProcessName"], "java");
    assert_eq!(top[0]["MemSize"], 600 * MIB);
    assert_eq!(top[1]["ProcessName"], "mysqld");
    assert_eq!(e.body["anon_bytes"], 700 * MIB);
    assert_eq!(e.body["anon_window_oldest_bytes"], 300 * MIB);
    assert_eq!(e.body["window_seconds"], 60);
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(e).expect("schema-valid");
    e.validate().expect("valid event");
}

#[test]
fn no_event_until_the_window_is_full() {
    let p = platform();
    let mut c = collector(&p, None);
    assert!(
        feed(&mut c, &p, 0, &[100, 100, 900]).is_empty(),
        "3 of 4 samples"
    );
}

#[test]
fn growth_and_floor_are_both_required() {
    let p = platform();
    let mut c = collector(&p, None);
    // Doubled but below 70 % of MemTotal.
    assert!(feed(&mut c, &p, 0, &[300, 300, 300, 650]).is_empty());
    // Above the floor but not doubled over the window (oldest is 400).
    let mut c = collector(&p, None);
    assert!(feed(&mut c, &p, 0, &[400, 300, 300, 790]).is_empty());
}

#[test]
fn cooldown_suppresses_repeated_bursts() {
    let p = platform();
    let mut c = collector(&p, None);
    assert_eq!(feed(&mut c, &p, 0, &[300, 300, 300, 700]).len(), 1);
    // Still bursting relative to the window, inside the 1800 s cooldown.
    assert!(feed(&mut c, &p, 4, &[300, 300, 300, 700]).is_empty());
    // After the cooldown (tick 3 triggered at 45 s; 1845 s = tick 123).
    assert_eq!(feed(&mut c, &p, 120, &[300, 300, 300, 700]).len(), 1);
}

#[test]
fn cooldown_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("memburst.cooldown.json");
    let p = platform();
    let mut first = collector(&p, Some(state.clone()));
    assert_eq!(feed(&mut first, &p, 0, &[300, 300, 300, 700]).len(), 1);
    assert!(state.exists(), "cooldown persisted");

    // A restarted agent sees the same burst right away: still cooling.
    let mut restarted = collector(&p, Some(state));
    assert!(feed(&mut restarted, &p, 0, &[300, 300, 300, 700]).is_empty());
    assert_eq!(restarted.error_count(), 0);
}

#[test]
fn missing_meminfo_keys_count_errors() {
    let p = platform();
    let mut c = collector(&p, None);
    *p.meminfo.lock().unwrap() = Some(vec![MemInfoEntry {
        key: "MemTotal".into(),
        value_bytes: 1,
    }]);
    assert!(c.tick_at(Duration::ZERO, SystemTime::now()).is_empty());
    assert_eq!(c.error_count(), 1);
}

#[test]
fn config_validation() {
    let ok = MemburstConfig::default();
    assert!(ok.validate(TICK).is_ok());
    assert_eq!(ok.window_samples(TICK), 40, "10 min at a 15 s tick");
    for bad in [
        MemburstConfig {
            growth_percent: 0,
            ..ok.clone()
        },
        MemburstConfig {
            anon_floor_percent: 101,
            ..ok.clone()
        },
        MemburstConfig {
            top_processes: 0,
            ..ok.clone()
        },
        MemburstConfig {
            cooldown: Duration::ZERO,
            ..ok.clone()
        },
        MemburstConfig {
            window: Duration::from_secs(20),
            ..ok.clone()
        },
    ] {
        assert!(bad.validate(TICK).is_err(), "{bad:?}");
    }
}
