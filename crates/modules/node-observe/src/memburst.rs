//! `memburst` AutoTracing rule: host anonymous-memory burst, built on the
//! rule runtime ([`crate::rules`]).
//!
//! Each tick samples `Active(anon) + Inactive(anon)`. Once the sliding
//! window is full, a burst is the current value reaching `1 + growth%`
//! times the oldest value in the window *and* `anon_floor%` of MemTotal
//! (defaults: 100 % growth, 70 % floor). A burst outside the
//! cooldown (default 1800 s) emits one `memburst` event
//! with the top resident processes.
//!
//! Design notes:
//! - the window is a duration (default 10 min), mapped onto the agent tick
//!   (15 s → 40 samples);
//! - the cooldown survives agent restarts (persisted, clock-safe);
//! - the body carries the triggering values next to the
//!   `top_memory_usage` list (whose keys are capitalised: `PID` /
//!   `ProcessName` / `MemSize`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use node_platform::Platform;
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::rules::{BurstRule, Cooldown, SlidingWindow};

const COOLDOWN_KEY: &str = "host";

/// Rule configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemburstConfig {
    /// Growth over the window, percent (> 0).
    pub growth_percent: u32,
    /// Anon floor, percent of MemTotal (0..=100).
    pub anon_floor_percent: u32,
    /// Sliding window length.
    pub window: Duration,
    /// `IntervalTracing`.
    pub cooldown: Duration,
    /// `DumpProcessMaxNum` (> 0).
    pub top_processes: usize,
}

impl Default for MemburstConfig {
    fn default() -> Self {
        Self {
            growth_percent: 100,
            anon_floor_percent: 70,
            window: Duration::from_secs(600),
            cooldown: Duration::from_secs(1800),
            top_processes: 10,
        }
    }
}

impl MemburstConfig {
    /// Validate thresholds, and that the window spans >= 2 ticks.
    pub fn validate(&self, tick: Duration) -> Result<(), String> {
        if self.growth_percent == 0 {
            return Err("memburst growth percent must be positive".into());
        }
        if self.anon_floor_percent > 100 {
            return Err(format!(
                "memburst anon floor must be in [0, 100], got {}",
                self.anon_floor_percent
            ));
        }
        if self.cooldown.is_zero() {
            return Err("memburst cooldown must be positive".into());
        }
        if self.top_processes == 0 {
            return Err("memburst top process count must be positive".into());
        }
        if tick.is_zero() || self.window < tick * 2 {
            return Err(format!(
                "memburst window ({:?}) must span at least two ticks ({tick:?})",
                self.window
            ));
        }
        Ok(())
    }

    fn window_samples(&self, tick: Duration) -> usize {
        ((self.window.as_secs_f64() / tick.as_secs_f64()).round() as usize).max(2)
    }
}

/// Host anon-memory burst tracer.
pub struct MemburstCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    config: MemburstConfig,
    rule: BurstRule,
    window: SlidingWindow,
    cooldown: Cooldown,
    state_path: Option<PathBuf>,
    origin: Instant,
    error_count: u64,
}

impl std::fmt::Debug for MemburstCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemburstCollector")
            .field("config", &self.config)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemburstCollector {
    /// `tick`: the scheduler interval; `state_path`: where the cooldown is
    /// persisted (`None`: in memory only).
    pub fn new(
        platform: Arc<dyn Platform>,
        config: MemburstConfig,
        tick: Duration,
        state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        config.validate(tick)?;
        let window = SlidingWindow::new(config.window_samples(tick))?;
        let mut error_count = 0;
        let cooldown = match &state_path {
            Some(path) => Cooldown::load(path, config.cooldown, Duration::ZERO, SystemTime::now())
                .unwrap_or_else(|_| {
                    error_count += 1;
                    Cooldown::new(config.cooldown)
                }),
            None => Cooldown::new(config.cooldown),
        };
        Ok(Self {
            id: CollectorId::new("memburst"),
            platform,
            rule: BurstRule::from_percent(f64::from(config.growth_percent), 0.0),
            config,
            window,
            cooldown,
            state_path,
            origin: Instant::now(),
            error_count,
        })
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One evaluation at monotonic `now` / wall `wall` (tests drive time).
    fn tick_at(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let Ok((total, anon)) = read_anon(self.platform.as_ref()) else {
            self.error_count += 1;
            return Vec::new();
        };
        let Some(oldest) = self.window.push(anon as f64) else {
            return Vec::new();
        };
        let floor = total as f64 * f64::from(self.config.anon_floor_percent) / 100.0;
        let rule = BurstRule { floor, ..self.rule };
        if !rule.is_burst(anon as f64, oldest) || !self.cooldown.ready(COOLDOWN_KEY, now) {
            return Vec::new();
        }
        let (Ok(top), Ok(resource)) = (
            self.platform.top_rss_processes(self.config.top_processes),
            self.platform.host_resource(),
        ) else {
            // No event and no cooldown: the next tick retries.
            self.error_count += 1;
            return Vec::new();
        };
        self.cooldown.trigger(COOLDOWN_KEY, now);
        if let Some(path) = &self.state_path
            && self.cooldown.save(path, now, wall).is_err()
        {
            self.error_count += 1;
        }
        vec![CollectedRecord::Event(memburst_event(
            &self.config,
            Anon {
                current: anon,
                oldest: oldest as u64,
                total,
            },
            top,
            resource,
            wall,
        ))]
    }
}

/// Anonymous memory figures of one event, bytes.
struct Anon {
    current: u64,
    oldest: u64,
    total: u64,
}

/// `MemTotal` and `Active(anon) + Inactive(anon)`.
fn read_anon(platform: &dyn Platform) -> Result<(u64, u64), String> {
    let meminfo = platform
        .oom_meminfo()
        .map_err(|e| format!("meminfo: {e}"))?;
    let value = |key: &str| meminfo.iter().find(|e| e.key == key).map(|e| e.value_bytes);
    (|| {
        Some((
            value("MemTotal")?,
            value("Active(anon)")? + value("Inactive(anon)")?,
        ))
    })()
    .ok_or_else(|| "meminfo has no MemTotal / anon figures".to_string())
}

fn memburst_event(
    config: &MemburstConfig,
    anon: Anon,
    top: Vec<node_platform::ProcessRss>,
    resource: host_observe::resource::HostResource,
    wall: SystemTime,
) -> HostEvent {
    let observed = wall
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let top: Vec<_> = top
        .into_iter()
        .map(|p| serde_json::json!({ "PID": p.pid, "ProcessName": p.name, "MemSize": p.rss_bytes }))
        .collect();
    HostEvent {
        schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
        id: Uuid::now_v7(),
        domain: EventDomain::HostAutotracing,
        name: "memburst".to_string(),
        kind: EventKind::Anomaly,
        severity: Severity::Warn,
        time_unix_nano: observed,
        observed_time_unix_nano: observed,
        body: serde_json::json!({
            "top_memory_usage": top,
            "anon_bytes": anon.current,
            "anon_window_oldest_bytes": anon.oldest,
            "mem_total_bytes": anon.total,
            "growth_percent": config.growth_percent,
            "anon_floor_percent": config.anon_floor_percent,
            "window_seconds": config.window.as_secs(),
        }),
        collector_name: Some("memburst".to_string()),
        task_id: None,
        resource,
    }
}

/// memburst, fired now (managed `autotracing_run`): the top RSS processes
/// and the anon figures at this moment (no window: the oldest sample is
/// the current one).
pub(crate) fn snapshot_now(
    platform: &dyn Platform,
    config: &MemburstConfig,
) -> Result<crate::autotracing_run::ManualRun, String> {
    let (total, anon) = read_anon(platform)?;
    let top = platform
        .top_rss_processes(config.top_processes)
        .map_err(|e| format!("top RSS processes: {e}"))?;
    let resource = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    let leader = top
        .first()
        .map(|p| format!(", top {} (pid {}) {} MiB", p.name, p.pid, p.rss_bytes >> 20))
        .unwrap_or_default();
    let summary = format!(
        "memburst: anon {} MiB of {} MiB{leader}",
        anon >> 20,
        total >> 20
    );
    let event = memburst_event(
        config,
        Anon {
            current: anon,
            oldest: anon,
            total,
        },
        top,
        resource,
        SystemTime::now(),
    );
    Ok(crate::autotracing_run::ManualRun {
        records: vec![CollectedRecord::Event(event)],
        summary,
    })
}

impl Collector for MemburstCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        let now = self.origin.elapsed();
        self.tick_at(now, SystemTime::now())
    }
}

#[cfg(test)]
#[path = "memburst_tests.rs"]
mod tests;
