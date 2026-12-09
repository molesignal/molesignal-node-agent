use std::sync::Mutex;

use node_platform::DiskstatsEntry;

use super::super::tests::{FakeResolver, FakeSource, FakeSymbolizer, fixture_records, stall};
use super::*;
use crate::test_platform::FakePlatform;

fn disk(device: &str, major: u32, step: u64, util_ms: u64, await_ms: u64) -> DiskstatsEntry {
    // `step` intervals of activity: 100 IOs per interval each way.
    DiskstatsEntry {
        major,
        minor: 0,
        device: device.into(),
        reads: 100 * step,
        read_sectors: 2_000_000 * step,
        read_ticks: 100 * await_ms * step,
        writes: 100 * step,
        write_sectors: 1_000_000 * step,
        write_ticks: 100 * await_ms * step,
        in_progress: 0,
        io_ticks: util_ms * step,
        weighted_io_ticks: 30_000 * step,
    }
}

#[test]
fn iostat_figures_from_diskstats_deltas() {
    let prev = disk("sda", 8, 1, 14_000, 3);
    let cur = disk("sda", 8, 2, 14_000, 3);
    let m = disk_metric(&prev, &cur, 15);
    assert_eq!(m.io_util, 93, "14 s busy of 15 s");
    assert_eq!(m.queue_size, 2);
    assert_eq!(m.read_bps, 2_000_000 * 512 / 15);
    assert_eq!(m.write_iops, 6);
    assert_eq!((m.read_await, m.write_await), (3, 3));
    assert_eq!(
        disk_metric(&cur, &prev, 15),
        DiskStatus::default(),
        "counter reset"
    );
}

#[test]
fn thresholds_need_two_samples_and_nvme_needs_bandwidth() {
    let config = IotracingRuleConfig::default();
    let busy = DiskStatus {
        io_util: 95,
        ..DiskStatus::default()
    };
    let idle = DiskStatus::default();
    assert_eq!(
        threshold_reason(&busy, &busy, &config, false),
        Some("ioutil")
    );
    assert_eq!(
        threshold_reason(&idle, &busy, &config, false),
        None,
        "one sample is not enough"
    );
    assert_eq!(
        threshold_reason(&busy, &busy, &config, true),
        None,
        "NVMe: util alone is meaningless"
    );
    let fast = DiskStatus {
        io_util: 95,
        write_bps: 1600 << 20,
        ..DiskStatus::default()
    };
    assert_eq!(
        threshold_reason(&fast, &fast, &config, true),
        Some("write_bps")
    );
    let slow = DiskStatus {
        read_await: 150,
        ..DiskStatus::default()
    };
    assert_eq!(
        threshold_reason(&slow, &slow, &config, true),
        Some("read_await")
    );
    assert_eq!(
        summary("ioutil", "sda(8:0)", &busy, &config),
        "ioutil=95% (threshold=90%) on sda(8:0), aqu-sz=0, r_await=0ms w_await=0ms"
    );
    assert_eq!(
        summary("read_await", "nvme0n1(259:0)", &slow, &config),
        "r_await=150ms (threshold=100ms) on nvme0n1(259:0), aqu-sz=0"
    );
}

#[test]
fn config_is_validated() {
    assert!(IotracingRuleConfig::default().validate().is_ok());
    assert!(
        IotracingRuleConfig {
            util_threshold: 0,
            ..IotracingRuleConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        IotracingRuleConfig {
            run_duration: Duration::ZERO,
            ..IotracingRuleConfig::default()
        }
        .validate()
        .is_err()
    );
}

fn collector(
    platform: Arc<FakePlatform>,
    attached: Arc<Mutex<u32>>,
    cooldown: Duration,
) -> IotracingCollector {
    let factory: ProbeFactory = Arc::new(move |options: &IotracingOptions| {
        assert_eq!(options.duration, Duration::from_secs(1));
        *attached.lock().unwrap() += 1;
        Ok(Box::new(FakeSource {
            stalls: vec![stall(100, 250)],
            records: fixture_records(),
            finished: Arc::new(Mutex::new(false)),
        }) as Box<dyn IotracingSource>)
    });
    IotracingCollector::new(
        platform,
        IotracingRuleConfig {
            run_duration: Duration::from_secs(1),
            cooldown,
            ..IotracingRuleConfig::default()
        },
        Duration::from_secs(15),
        factory,
        Arc::new(FakeResolver),
        Arc::new(FakeSymbolizer),
        None,
    )
    .unwrap()
}

fn set_disks(platform: &FakePlatform, step: u64) {
    *platform.diskstats.lock().unwrap() = Some(vec![
        disk("sda", 8, step, 14_000, 3),
        disk("md0", 9, step, 15_000, 500),
        disk("sdb", 8, step, 100, 1),
    ]);
}

/// Tick until the background window delivers its event.
fn wait_event(c: &mut IotracingCollector, now: Duration) -> Vec<CollectedRecord> {
    for _ in 0..60 {
        let records = c.tick_at(now, SystemTime::now());
        if !records.is_empty() {
            return records;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("no iotracing event");
}

#[test]
fn busy_disk_triggers_one_window_and_the_cooldown_holds() {
    let platform = Arc::new(FakePlatform::new());
    let attached = Arc::new(Mutex::new(0));
    let mut c = collector(platform.clone(), attached.clone(), Duration::from_secs(300));
    let s = |n| Duration::from_secs(n);
    for (step, now) in [(1, 0), (2, 15)] {
        set_disks(&platform, step);
        assert!(c.tick_at(s(now), SystemTime::now()).is_empty());
    }
    assert!(!c.tracing(), "the first figures have no predecessor yet");
    set_disks(&platform, 3);
    assert!(c.tick_at(s(30), SystemTime::now()).is_empty());
    assert!(c.tracing(), "util > 90 % in two consecutive samples");

    set_disks(&platform, 4);
    let records = wait_event(&mut c, s(45));
    assert_eq!(*attached.lock().unwrap(), 1);
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("event")
    };
    assert_eq!(event.name, "iotracing");
    assert_eq!(event.domain, EventDomain::HostAutotracing);
    let reason = &event.body["reason_snapshot"];
    assert_eq!(reason["type"], "ioutil");
    assert_eq!(reason["device"], "sda", "md devices are skipped");
    assert_eq!(reason["iostatus"]["io_util"], 93);
    assert!(
        reason["summary"]
            .as_str()
            .unwrap()
            .starts_with("ioutil=93% (threshold=90%) on sda(8:0)")
    );
    assert_eq!(event.body["process_file_io_stats"][0]["pid"], 100);
    assert_eq!(
        event.body["io_schedule_timeout_stacks"][0]["schedule_latency_us"],
        250_000
    );
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(event)
        .unwrap();

    // Still busy, but inside the cooldown: no second window.
    for (step, now) in [(5, 60), (6, 75), (7, 90)] {
        set_disks(&platform, step);
        assert!(c.tick_at(s(now), SystemTime::now()).is_empty());
    }
    assert_eq!(*attached.lock().unwrap(), 1);
    // After the cooldown it traces again.
    set_disks(&platform, 8);
    c.tick_at(s(331), SystemTime::now());
    assert!(c.tracing(), "after the cooldown it traces again");
    wait_event(&mut c, s(346));
    assert_eq!(*attached.lock().unwrap(), 2);
}

#[test]
fn attach_failure_counts_an_error_and_no_event() {
    let platform = Arc::new(FakePlatform::new());
    let factory: ProbeFactory = Arc::new(|_: &IotracingOptions| Err("no BTF".to_string()));
    let mut c = IotracingCollector::new(
        platform.clone(),
        IotracingRuleConfig {
            run_duration: Duration::from_secs(1),
            ..IotracingRuleConfig::default()
        },
        Duration::from_secs(15),
        factory,
        Arc::new(FakeResolver),
        Arc::new(FakeSymbolizer),
        None,
    )
    .unwrap();
    for (step, now) in [(1, 0), (2, 15), (3, 30)] {
        set_disks(&platform, step);
        c.tick_at(Duration::from_secs(now), SystemTime::now());
    }
    for _ in 0..40 {
        if c.tick_at(Duration::from_secs(45), SystemTime::now())
            .is_empty()
            && !c.tracing()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(!c.tracing());
    assert_eq!(c.error_count(), 1);
}

#[test]
fn the_sampler_thread_samples_on_its_own_and_ticks_hand_over_the_window() {
    // Counters keep growing (a busy disk) while only the sampler thread
    // samples: it opens the window by itself, a plain tick hands it over.
    let platform = Arc::new(FakePlatform::new());
    let attached = Arc::new(Mutex::new(0));
    let busy = Arc::new(AtomicBool::new(true));
    let feeder = {
        let (platform, busy) = (platform.clone(), busy.clone());
        std::thread::spawn(move || {
            let started = Instant::now();
            while busy.load(Ordering::Relaxed) {
                set_disks(&platform, 1 + started.elapsed().as_millis() as u64 / 100);
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };
    let mut c = collector(platform, attached.clone(), Duration::from_secs(300))
        .start_sampling(Duration::from_secs(1));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut event = None;
    while event.is_none() && Instant::now() < deadline {
        if let Some(CollectedRecord::Event(e)) = c.tick().into_iter().next() {
            event = Some(e);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    busy.store(false, Ordering::Relaxed);
    feeder.join().unwrap();
    let event = event.expect("the sampler thread opened a window");
    assert_eq!(event.name, "iotracing");
    assert_eq!(event.body["reason_snapshot"]["device"], "sda");
    assert_eq!(
        *attached.lock().unwrap(),
        1,
        "one window, then the cooldown"
    );
    drop(c); // stops and joins the sampler thread
}
