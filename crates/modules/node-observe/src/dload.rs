//! `dload` AutoTracing rule: per-container uninterruptible
//! ("D-state") load, built on the rule runtime ([`crate::rules`]).
//!
//! Each tick counts every container's running and uninterruptible tasks
//! and folds them into kernel-style 1/5-minute load averages (the kernel's
//! fixed-point load math, EXP_1 = 1884 / EXP_5 = 2014). A container whose
//! 1-minute D-load is above the threshold (default 5) and
//! outside its cooldown (default 1800 s) is traced: the D-state
//! stacks of its processes, then of the host, classified against the
//! known-issue list, become one `dload` event filed under the container.
//!
//! The cooldown starts even when the container has no D-state stack left
//! at dump time (no event then); an unclassified stack reports
//! `known_issue = "none"`; the load constants are applied per sample (one
//! sample per agent tick). On cgroup v2, which has no cgroupstats, task
//! states are counted from procfs, so `nr_iowait` is always 0. Among
//! several containers over the threshold the highest D-load is traced; the
//! cooldown survives restarts.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use node_platform::{Platform, StackScope, TaskStates};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::rules::{Cooldown, KnownIssues, Threshold, select_target};

const LOAD_FRACTION_BITS: u32 = 11;
const FIXED_ONE: u64 = 1 << LOAD_FRACTION_BITS;
const EXP_1: u64 = 1884;
const EXP_5: u64 = 2014;

fn calc_load(load: u64, exp: u64, active: u64) -> u64 {
    let new = load * exp + active * (FIXED_ONE - exp) + (1 << (LOAD_FRACTION_BITS - 1));
    new / FIXED_ONE
}

fn calc_load_avg(previous: [u64; 2], active: u64) -> [u64; 2] {
    let active = active * FIXED_ONE;
    [
        calc_load(previous[0], EXP_1, active),
        calc_load(previous[1], EXP_5, active),
    ]
}

fn load_int(load: u64) -> u64 {
    load >> LOAD_FRACTION_BITS
}

fn load_fraction(load: u64) -> u64 {
    load_int((load & (FIXED_ONE - 1)) * 100)
}

/// Fixed-point averages to two-decimal floats (`FIXED_ONE / 200` rounds).
fn load_averages(averages: [u64; 2]) -> [f64; 2] {
    averages.map(|a| {
        let load = a + FIXED_ONE / 200;
        load_int(load) as f64 + load_fraction(load) as f64 / 100.0
    })
}

/// Fixed-point load state of one container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LoadState {
    runnable: [u64; 2],
    dload: [u64; 2],
}

impl LoadState {
    /// Fold one sample in; returns (load avg, D-load avg) as floats.
    fn update(&mut self, running: u64, uninterruptible: u64) -> ([f64; 2], [f64; 2]) {
        self.runnable = calc_load_avg(self.runnable, running + uninterruptible);
        self.dload = calc_load_avg(self.dload, uninterruptible);
        (load_averages(self.runnable), load_averages(self.dload))
    }
}

/// Rule configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DloadConfig {
    /// `ThresholdLoad`: 1-minute D-load above which a container is traced.
    pub threshold_load: u32,
    /// `IntervalTracing`.
    pub cooldown: Duration,
}

impl Default for DloadConfig {
    fn default() -> Self {
        Self {
            threshold_load: 5,
            cooldown: Duration::from_secs(1800),
        }
    }
}

/// Last sample of one container (for the event body).
struct Sample {
    states: TaskStates,
    load: [f64; 2],
    dload: [f64; 2],
}

/// Per-container D-load tracer.
pub struct DloadCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    config: DloadConfig,
    loads: HashMap<String, LoadState>,
    cooldown: Cooldown,
    state_path: Option<PathBuf>,
    known_issues: KnownIssues,
    origin: Instant,
    error_count: u64,
}

impl std::fmt::Debug for DloadCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DloadCollector")
            .field("config", &self.config)
            .field("containers", &self.loads.len())
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl DloadCollector {
    pub fn new(
        platform: Arc<dyn Platform>,
        config: DloadConfig,
        state_path: Option<PathBuf>,
        known_issues: KnownIssues,
    ) -> Self {
        let mut error_count = 0;
        let cooldown = match &state_path {
            Some(path) => Cooldown::load(path, config.cooldown, Duration::ZERO, SystemTime::now())
                .unwrap_or_else(|_| {
                    error_count += 1;
                    Cooldown::new(config.cooldown)
                }),
            None => Cooldown::new(config.cooldown),
        };
        Self {
            id: CollectorId::new("dload"),
            platform,
            config,
            loads: HashMap::new(),
            cooldown,
            state_path,
            known_issues,
            origin: Instant::now(),
            error_count,
        }
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn tick_at(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let (Ok(containers), Ok(host)) =
            (self.platform.containers(), self.platform.host_resource())
        else {
            self.error_count += 1;
            return Vec::new();
        };
        self.loads
            .retain(|id, _| containers.iter().any(|c| &c.id == id));
        self.cooldown
            .retain(|id| containers.iter().any(|c| c.id == id));

        let threshold = Threshold::absolute(i64::from(self.config.threshold_load) * 100);
        let mut samples = HashMap::new();
        let mut candidates = Vec::new();
        for c in &containers {
            let Ok(states) = self.platform.container_task_states(c) else {
                self.error_count += 1;
                continue;
            };
            let state = self.loads.entry(c.id.clone()).or_default();
            let (load, dload) = state.update(states.running, states.uninterruptible);
            if let Some(score) = threshold.score((dload[0] * 100.0).round() as i64, 0) {
                candidates.push((c.id.clone(), score));
            }
            samples.insert(
                c.id.clone(),
                Sample {
                    states,
                    load,
                    dload,
                },
            );
        }

        let Some((id, _)) = select_target(candidates, &self.cooldown, now) else {
            return Vec::new();
        };
        // The cooldown starts with the trace attempt.
        self.cooldown.trigger(&id, now);
        if let Some(path) = &self.state_path
            && self.cooldown.save(path, now, wall).is_err()
        {
            self.error_count += 1;
        }
        let container = containers
            .iter()
            .find(|c| c.id == id)
            .expect("candidate is live");
        let Ok(cgroup_stack) = self
            .platform
            .uninterruptible_stacks(StackScope::Container(container))
        else {
            self.error_count += 1;
            return Vec::new();
        };
        if cgroup_stack.is_empty() {
            return Vec::new();
        }
        let host_stack = self
            .platform
            .uninterruptible_stacks(StackScope::Host)
            .unwrap_or_default();
        let known_issue = self.known_issues.classify(&cgroup_stack).unwrap_or("none");
        let mut resource = host;
        (resource.container, resource.kubernetes) = container.to_host_contexts();
        vec![CollectedRecord::Event(dload_event(
            &self.config,
            &samples[&id],
            known_issue,
            format!("{cgroup_stack}{host_stack}"),
            resource,
            wall,
        ))]
    }
}

/// The `dload` event of one traced container.
fn dload_event(
    config: &DloadConfig,
    sample: &Sample,
    known_issue: &str,
    stack: String,
    resource: host_observe::resource::HostResource,
    wall: SystemTime,
) -> HostEvent {
    let observed = wall
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    HostEvent {
        schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
        id: Uuid::now_v7(),
        domain: EventDomain::HostAutotracing,
        name: "dload".to_string(),
        kind: EventKind::Anomaly,
        severity: Severity::Warn,
        time_unix_nano: observed,
        observed_time_unix_nano: observed,
        body: serde_json::json!({
            "threshold": config.threshold_load,
            "nr_sleeping": sample.states.sleeping,
            "nr_running": sample.states.running,
            "nr_stopped": sample.states.stopped,
            "nr_uninterruptible": sample.states.uninterruptible,
            "nr_iowait": 0,
            "load_avg": sample.load[0],
            "dload_avg": sample.dload[0],
            "known_issue": known_issue,
            "stack": stack,
        }),
        collector_name: Some("dload".to_string()),
        task_id: None,
        resource,
    }
}

/// dload, fired now (managed `autotracing_run`): the D-state stacks of
/// `container_id`, else of the container with the most uninterruptible
/// tasks (ties: smaller id), plus the host's. `load_avg` / `dload_avg` are
/// the instant task counts (no averaging window).
pub(crate) fn trace_now(
    platform: &dyn Platform,
    config: &DloadConfig,
    known_issues: &KnownIssues,
    container_id: Option<&str>,
) -> Result<crate::autotracing_run::ManualRun, String> {
    use crate::autotracing_run::{describe, find_container};
    let containers = platform
        .containers()
        .map_err(|e| format!("containers: {e}"))?;
    let (container, states) = match container_id {
        Some(id) => {
            let c = find_container(&containers, id)?;
            let states = platform
                .container_task_states(c)
                .map_err(|e| format!("tasks of container {}: {e}", describe(c)))?;
            (c, states)
        }
        None => containers
            .iter()
            .filter_map(|c| platform.container_task_states(c).ok().map(|s| (c, s)))
            .max_by(|(a, sa), (b, sb)| {
                sa.uninterruptible
                    .cmp(&sb.uninterruptible)
                    .then_with(|| b.id.cmp(&a.id))
            })
            .ok_or("no container to trace on this node")?,
    };
    let mut resource = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    let cgroup_stack = platform
        .uninterruptible_stacks(StackScope::Container(container))
        .map_err(|e| format!("stacks of container {}: {e}", describe(container)))?;
    let host_stack = platform
        .uninterruptible_stacks(StackScope::Host)
        .unwrap_or_default();
    let known_issue = known_issues.classify(&cgroup_stack).unwrap_or("none");
    let load = (states.running + states.uninterruptible) as f64;
    let dload = states.uninterruptible as f64;
    let summary = format!(
        "dload: container {} has {} uninterruptible / {} running tasks, known issue {known_issue}",
        describe(container),
        states.uninterruptible,
        states.running
    );
    let sample = Sample {
        states,
        load: [load; 2],
        dload: [dload; 2],
    };
    (resource.container, resource.kubernetes) = container.to_host_contexts();
    let event = dload_event(
        config,
        &sample,
        known_issue,
        format!("{cgroup_stack}{host_stack}"),
        resource,
        SystemTime::now(),
    );
    Ok(crate::autotracing_run::ManualRun {
        records: vec![CollectedRecord::Event(event)],
        summary,
    })
}

impl Collector for DloadCollector {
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
#[path = "dload_tests.rs"]
mod tests;
