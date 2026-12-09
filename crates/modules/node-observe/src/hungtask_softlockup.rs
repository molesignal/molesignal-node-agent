//! `hungtask` and `softlockup` event tracers: kernel hung-task
//! detection and soft-lockup taints.
//!
//! Semantics:
//! - every event increments a cumulative `*_total` counter, but events are
//!   only *emitted* outside the userspace backoff window (10 min initial,
//!   no jitter, 1h decay: the window doubles per emitted event up to 3h and
//!   halves per idle decay window);
//! - each emitted event captures kernel stacks via SysRq (`l` = all-CPU
//!   backtraces; hungtask additionally `w` = blocked-process stacks); a
//!   capture failure embeds the error text, never drops the event;
//! - hungtask reports the kernel hung-task timeout in seconds as the BPF
//!   program read it at the event (`sysctl_hung_task_timeout_secs`), so a
//!   timeout changed before the drain cannot leak in; when the probe could
//!   not resolve the variable it falls back to
//!   `/proc/sys/kernel/hung_task_timeout_secs` (-1 when unsupported).

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::metric::{MetricRecord, MetricValue, Temporality};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{HungtaskEvent, SchedProbeStats, SoftlockupEvent};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Cloudflare/backoff semantics (see `event_gate`): the suppression window
/// after the nth emitted event is `initial * 2^n` capped at `max`; the
/// exponent resets after `last window + decay` of idle time.
#[derive(Debug, Clone, Copy)]
pub struct EventBackoff {
    /// Suppression window after the first emitted event.
    pub initial_ms: u64,
    /// Ceiling for the doubled window.
    pub max_ms: u64,
    /// Idle time after which the window halves (per elapsed window).
    pub decay_ms: u64,
}

/// hungtask/softlockup backoff: 10 min initial, 3h cap, 1h decay.
pub const DEFAULT_SCHED_BACKOFF: EventBackoff = EventBackoff {
    initial_ms: 10 * 60 * 1000,
    max_ms: 3 * 60 * 60 * 1000,
    decay_ms: 60 * 60 * 1000,
};

impl EventBackoff {
    /// Window after the nth consecutive emitted event.
    fn window(&self, n: u64) -> u64 {
        let factor = 1u64.checked_shl(n.min(62) as u32).unwrap_or(1 << 62);
        self.initial_ms.saturating_mul(factor).min(self.max_ms)
    }
}

/// Backoff state machine (monotonic-ms driven, testable).
#[derive(Debug, Default, Clone)]
pub struct BackoffState {
    n: u64,
    last_window_ms: u64,
    last_event_ms: u64,
}

impl BackoffState {
    /// True when an event at `now_ms` should be emitted; advances the
    /// backoff when it is.
    pub fn admit(&mut self, policy: &EventBackoff, now_ms: u64) -> bool {
        // Decay: idle longer than last window + decay resets the exponent.
        if self.n > 0
            && now_ms.saturating_sub(self.last_event_ms)
                > self.last_window_ms.saturating_add(policy.decay_ms)
        {
            self.n = 0;
        }
        if self.n > 0 {
            let since = now_ms.saturating_sub(self.last_event_ms);
            if since < self.last_window_ms {
                return false;
            }
        }
        let window = policy.window(self.n);
        self.n = self.n.saturating_add(1);
        self.last_window_ms = window;
        self.last_event_ms = now_ms;
        true
    }
}

/// Narrow BPF port for the hungtask probe.
pub trait HungtaskSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<HungtaskEvent>;
    fn stats(&self) -> SchedProbeStats;
}

#[cfg(target_os = "linux")]
impl HungtaskSource for node_ebpf::linux::HungtaskProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<HungtaskEvent> {
        node_ebpf::linux::HungtaskProbe::take_events(self)
    }
    fn stats(&self) -> SchedProbeStats {
        node_ebpf::linux::HungtaskProbe::stats(self)
    }
}

/// Narrow BPF port for the softlockup probe.
pub trait SoftlockupSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<SoftlockupEvent>;
    fn stats(&self) -> SchedProbeStats;
}

#[cfg(target_os = "linux")]
impl SoftlockupSource for node_ebpf::linux::SoftlockupProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<SoftlockupEvent> {
        node_ebpf::linux::SoftlockupProbe::take_events(self)
    }
    fn stats(&self) -> SchedProbeStats {
        node_ebpf::linux::SoftlockupProbe::stats(self)
    }
}

/// Kernel-stack capture port (SysRq-backed in production; injectable in
/// tests). On failure the error text is returned, so the event is kept
/// with the failure message in the body.
pub trait StackCapture: Send + Sync {
    /// All-CPU backtraces (SysRq-l).
    fn all_cpus(&self) -> String;
    /// Blocked-process stacks (SysRq-w).
    fn blocked(&self) -> String;
}

/// Production capture: /dev/kmsg SysRq (Linux-only, root).
pub struct SysrqStackCapture;

impl StackCapture for SysrqStackCapture {
    fn all_cpus(&self) -> String {
        #[cfg(target_os = "linux")]
        {
            node_platform::kmsg::all_cpus_backtrace().unwrap_or_else(|e| e.to_string())
        }
        #[cfg(not(target_os = "linux"))]
        {
            String::new()
        }
    }

    fn blocked(&self) -> String {
        #[cfg(target_os = "linux")]
        {
            node_platform::kmsg::blocked_processes_backtrace().unwrap_or_else(|e| e.to_string())
        }
        #[cfg(not(target_os = "linux"))]
        {
            String::new()
        }
    }
}

/// hungtask tracer.
pub struct HungtaskCollector {
    id: CollectorId,
    probe: Box<dyn HungtaskSource>,
    platform: Arc<dyn node_platform::Platform>,
    stacks: Box<dyn StackCapture>,
    backoff: BackoffState,
    policy: EventBackoff,
    count: u64,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for HungtaskCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HungtaskCollector")
            .field("id", &self.id)
            .field("count", &self.count)
            .finish()
    }
}

impl HungtaskCollector {
    pub fn new(probe: Box<dyn HungtaskSource>, platform: Arc<dyn node_platform::Platform>) -> Self {
        Self::with_stack_capture(probe, platform, Box::new(SysrqStackCapture))
    }

    pub fn with_stack_capture(
        probe: Box<dyn HungtaskSource>,
        platform: Arc<dyn node_platform::Platform>,
        stacks: Box<dyn StackCapture>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("hungtask"),
            probe,
            platform,
            stacks,
            backoff: BackoffState::default(),
            policy: DEFAULT_SCHED_BACKOFF,
            count: 0,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }

    /// Kernel hung-task timeout in seconds (-1 when unsupported, 0 when
    /// admin-disabled).
    fn hung_task_timeout_secs(&self) -> i64 {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/sys/kernel/hung_task_timeout_secs")
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(-1)
        }
        #[cfg(not(target_os = "linux"))]
        {
            -1
        }
    }
}

impl Collector for HungtaskCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();
        let now_ms = u64::try_from(observed / 1_000_000).unwrap_or(0);

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records: Vec<CollectedRecord> = Vec::new();
        let events = self.probe.take_events();
        let hung = events.len();
        if hung > 0 {
            self.count += hung as u64;
            if self.backoff.admit(&self.policy, now_ms) {
                let event = &events[events.len() - 1];
                records.push(CollectedRecord::Event(HostEvent {
                    schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                    id: Uuid::now_v7(),
                    domain: EventDomain::HostKernel,
                    name: "hungtask".to_string(),
                    kind: EventKind::Anomaly,
                    severity: Severity::Error,
                    time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                    observed_time_unix_nano: observed,
                    body: serde_json::json!({
                        "pid": event.pid,
                        "comm": event.comm_str(),
                        "cpus_stack": self.stacks.all_cpus(),
                        "blocked_processes_stack": self.stacks.blocked(),
                        "hung_task_timeout_secs": if event.timeout_secs >= 0 {
                            event.timeout_secs
                        } else {
                            self.hung_task_timeout_secs()
                        },
                    }),
                    collector_name: Some("hungtask".to_string()),
                    task_id: None,
                    resource: resource.clone(),
                }));
            }
        }

        if self.count > 0 {
            records.push(CollectedRecord::Metric(cumulative(
                "molesignal_host_hungtask_total",
                self.count,
                observed,
                resource.clone(),
            )));
        }

        push_health(
            &mut records,
            &mut self.last_lost_samples,
            &mut self.last_malformed_samples,
            &self.probe.stats(),
            "hungtask",
            observed,
            resource,
        );
        records
    }
}

/// softlockup tracer.
pub struct SoftlockupCollector {
    id: CollectorId,
    probe: Box<dyn SoftlockupSource>,
    platform: Arc<dyn node_platform::Platform>,
    stacks: Box<dyn StackCapture>,
    backoff: BackoffState,
    policy: EventBackoff,
    count: u64,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for SoftlockupCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftlockupCollector")
            .field("id", &self.id)
            .field("count", &self.count)
            .finish()
    }
}

impl SoftlockupCollector {
    pub fn new(
        probe: Box<dyn SoftlockupSource>,
        platform: Arc<dyn node_platform::Platform>,
    ) -> Self {
        Self::with_stack_capture(probe, platform, Box::new(SysrqStackCapture))
    }

    pub fn with_stack_capture(
        probe: Box<dyn SoftlockupSource>,
        platform: Arc<dyn node_platform::Platform>,
        stacks: Box<dyn StackCapture>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("softlockup"),
            probe,
            platform,
            stacks,
            backoff: BackoffState::default(),
            policy: DEFAULT_SCHED_BACKOFF,
            count: 0,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for SoftlockupCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();
        let now_ms = u64::try_from(observed / 1_000_000).unwrap_or(0);

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records: Vec<CollectedRecord> = Vec::new();
        let events = self.probe.take_events();
        let lockups = events.len();
        if lockups > 0 {
            self.count += lockups as u64;
            if self.backoff.admit(&self.policy, now_ms) {
                let event = &events[events.len() - 1];
                records.push(CollectedRecord::Event(HostEvent {
                    schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                    id: Uuid::now_v7(),
                    domain: EventDomain::HostKernel,
                    name: "softlockup".to_string(),
                    kind: EventKind::Anomaly,
                    severity: Severity::Error,
                    time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                    observed_time_unix_nano: observed,
                    body: serde_json::json!({
                        "cpu": event.cpu,
                        "pid": event.pid,
                        "comm": event.comm_str(),
                        "cpus_stack": self.stacks.all_cpus(),
                    }),
                    collector_name: Some("softlockup".to_string()),
                    task_id: None,
                    resource: resource.clone(),
                }));
            }
        }

        if self.count > 0 {
            records.push(CollectedRecord::Metric(cumulative(
                "molesignal_host_softlockup_total",
                self.count,
                observed,
                resource.clone(),
            )));
        }

        push_health(
            &mut records,
            &mut self.last_lost_samples,
            &mut self.last_malformed_samples,
            &self.probe.stats(),
            "softlockup",
            observed,
            resource,
        );
        records
    }
}

/// Cumulative counter record shared by both tracers.
fn cumulative(
    name: &str,
    value: u64,
    observed: i64,
    resource: host_observe::resource::HostResource,
) -> MetricRecord {
    MetricRecord {
        name: name.to_string(),
        description: format!("{name} counter"),
        unit: None,
        kind: host_observe::metric::MetricKind::Sum,
        value: MetricValue::Int(value as i64),
        temporality: Some(Temporality::Cumulative),
        monotonic: Some(true),
        labels: Default::default(),
        start_time_unix_nano: None,
        time_unix_nano: observed,
        resource,
    }
}

/// Lost/malformed sample delta -> `agent.bpf_lost_samples` health event.
#[allow(clippy::too_many_arguments)]
fn push_health(
    records: &mut Vec<CollectedRecord>,
    last_lost: &mut u64,
    last_malformed: &mut u64,
    stats: &SchedProbeStats,
    collector: &str,
    observed: i64,
    resource: host_observe::resource::HostResource,
) {
    let lost = stats.lost_samples.saturating_sub(*last_lost);
    let malformed = stats.malformed_samples.saturating_sub(*last_malformed);
    if lost > 0 || malformed > 0 {
        *last_lost = stats.lost_samples;
        *last_malformed = stats.malformed_samples;
        let schema = host_observe::builtin_lost_samples_schema();
        records.push(CollectedRecord::Event(schema.health_event(
            serde_json::json!({
                "collector": collector,
                "lost_samples": lost,
                "malformed_samples": malformed,
            }),
            observed,
            resource,
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfError;

    fn comm() -> [u8; 16] {
        let mut c = [0u8; 16];
        c[..2].copy_from_slice(b"dd");
        c
    }

    struct FakeHung {
        events: Vec<HungtaskEvent>,
        stats: Arc<std::sync::Mutex<SchedProbeStats>>,
    }

    impl HungtaskSource for FakeHung {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<HungtaskEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> SchedProbeStats {
            let s = self.stats.lock().unwrap();
            SchedProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    struct FakeSoft {
        events: Vec<SoftlockupEvent>,
        stats: Arc<std::sync::Mutex<SchedProbeStats>>,
    }

    impl SoftlockupSource for FakeSoft {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<SoftlockupEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> SchedProbeStats {
            let s = self.stats.lock().unwrap();
            SchedProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    struct FakeStacks {
        all: String,
        blocked: String,
    }

    impl StackCapture for FakeStacks {
        fn all_cpus(&self) -> String {
            self.all.clone()
        }
        fn blocked(&self) -> String {
            self.blocked.clone()
        }
    }

    #[test]
    fn backoff_admits_then_suppresses_then_doubles() {
        let policy = EventBackoff {
            initial_ms: 100,
            max_ms: 400,
            decay_ms: 1_000,
        };
        let mut state = BackoffState::default();
        assert!(state.admit(&policy, 1_000));
        assert!(!state.admit(&policy, 1_050), "inside the 100ms window");
        assert!(state.admit(&policy, 1_200), "window elapsed");
        // After the 2nd emit the window doubles to 200ms: 1_350 is
        // inside, 1_500 is outside.
        assert!(
            !state.admit(&policy, 1_350),
            "inside the doubled 200ms window"
        );
        assert!(state.admit(&policy, 1_500), "doubled window elapsed");
        // Idle past window + decay resets the exponent.
        assert!(state.admit(&policy, 9_000));
        assert!(!state.admit(&policy, 9_050), "back to the initial window");
    }

    #[test]
    fn hungtask_event_time_is_the_kernel_occurrence_time() {
        // The hang happened 3 s before the drain: the event time is that
        // kernel time on the wall clock, not the tick.
        let three_s_ago = node_platform::clock::MonotonicToWall::sample()
            .now_monotonic_ns()
            .saturating_sub(3_000_000_000);
        let mut collector = HungtaskCollector::with_stack_capture(
            Box::new(FakeHung {
                events: vec![HungtaskEvent {
                    pid: 4242,
                    comm: comm(),
                    ktime_ns: three_s_ago,
                    timeout_secs: 10,
                }],
                stats: Arc::new(std::sync::Mutex::new(SchedProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeStacks {
                all: String::new(),
                blocked: String::new(),
            }),
        );
        let event = collector
            .tick()
            .into_iter()
            .find_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .expect("hungtask event");
        let lag = event.observed_time_unix_nano - event.time_unix_nano;
        assert!(
            (2_900_000_000..3_500_000_000).contains(&lag),
            "occurrence 3 s before the drain, got lag {lag} ns"
        );
        // The timeout the BPF program read at the event wins over the
        // sysctl at drain time (restored to 120 s by then in the dual run).
        assert_eq!(event.body["hung_task_timeout_secs"], 10);
    }

    #[test]
    fn hungtask_event_carries_stacks_and_timeout() {
        let collector = HungtaskCollector::with_stack_capture(
            Box::new(FakeHung {
                events: vec![HungtaskEvent {
                    pid: 4242,
                    comm: comm(),
                    ktime_ns: 0,
                    timeout_secs: -1,
                }],
                stats: Arc::new(std::sync::Mutex::new(SchedProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeStacks {
                all: "all-cpu stacks".into(),
                blocked: "blocked stacks".into(),
            }),
        );
        let mut collector = collector;
        let records = collector.tick();
        let event = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .expect("event");
        assert_eq!(event.name, "hungtask");
        assert_eq!(event.body["pid"], 4242);
        assert_eq!(event.body["comm"], "dd");
        assert_eq!(event.body["cpus_stack"], "all-cpu stacks");
        assert_eq!(event.body["blocked_processes_stack"], "blocked stacks");
        assert!(event.body["hung_task_timeout_secs"].is_i64());

        let metric = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m),
                _ => None,
            })
            .expect("counter");
        assert_eq!(metric.name, "molesignal_host_hungtask_total");
        assert_eq!(metric.value, MetricValue::Int(1));

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
    }

    #[test]
    fn hungtask_backoff_suppresses_second_event_but_counts() {
        // A shared pending queue lets the test inject events between ticks
        // while the collector owns its (stateful) backoff.
        let pending: Arc<std::sync::Mutex<Vec<HungtaskEvent>>> = Arc::default();
        let stats = Arc::new(std::sync::Mutex::new(SchedProbeStats::default()));
        let source = SharedHungSource {
            pending: pending.clone(),
            stats: stats.clone(),
        };
        let mut collector = HungtaskCollector::with_stack_capture(
            Box::new(source),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeStacks {
                all: String::new(),
                blocked: String::new(),
            }),
        );

        // First tick: one event + counter.
        pending.lock().unwrap().push(HungtaskEvent {
            pid: 1,
            comm: comm(),
            ktime_ns: 0,
            timeout_secs: -1,
        });
        let records = collector.tick();
        assert_eq!(
            records
                .iter()
                .filter(|r| matches!(r, CollectedRecord::Event(_)))
                .count(),
            1
        );

        // Second event within the backoff window (same millisecond in the
        // test): counter advances, no second event.
        pending.lock().unwrap().push(HungtaskEvent {
            pid: 2,
            comm: comm(),
            ktime_ns: 0,
            timeout_secs: -1,
        });
        let records = collector.tick();
        assert_eq!(
            records
                .iter()
                .filter(|r| matches!(r, CollectedRecord::Event(_)))
                .count(),
            0,
            "suppressed inside the backoff window"
        );
        let metric = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m),
                _ => None,
            })
            .expect("counter");
        assert_eq!(metric.value, MetricValue::Int(2), "count keeps rising");
    }

    /// Fake source backed by a shared pending queue.
    struct SharedHungSource {
        pending: Arc<std::sync::Mutex<Vec<HungtaskEvent>>>,
        stats: Arc<std::sync::Mutex<SchedProbeStats>>,
    }

    impl HungtaskSource for SharedHungSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<HungtaskEvent> {
            std::mem::take(&mut *self.pending.lock().unwrap())
        }
        fn stats(&self) -> SchedProbeStats {
            let s = self.stats.lock().unwrap();
            SchedProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    #[test]
    fn softlockup_event_carries_cpu_pid_and_stacks() {
        let mut collector = SoftlockupCollector::with_stack_capture(
            Box::new(FakeSoft {
                events: vec![SoftlockupEvent {
                    cpu: 3,
                    pid: 1337,
                    comm: comm(),
                    ktime_ns: 0,
                }],
                stats: Arc::new(std::sync::Mutex::new(SchedProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeStacks {
                all: "all-cpu stacks".into(),
                blocked: String::new(),
            }),
        );
        let records = collector.tick();
        let event = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .expect("event");
        assert_eq!(event.name, "softlockup");
        assert_eq!(event.body["cpu"], 3);
        assert_eq!(event.body["pid"], 1337);
        assert_eq!(event.body["cpus_stack"], "all-cpu stacks");

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
    }
}
