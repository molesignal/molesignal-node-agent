//! `oom` event tracer: normalizes `OomEvent` ABI records into v1
//! `HostEvent` LogRecords for the `host-events` stream.
//!
//! The BPF side fills a raw ABI record per `oom_kill_process`; this
//! collector reads those through a narrow port, attaches host resource
//! context and produces the event contract: occurrence time from the kernel
//! clock captured in the BPF program, observed time from the tick.

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::resource::HostResource;
use node_ebpf::abi::{OomEvent, OomProbeStats};
use uuid::Uuid;

#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
#[cfg(target_os = "linux")]
use node_ebpf::linux::OomProbe;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{AttributedContainer, ContainerAttribution, CssSubsys};

/// Narrow BPF port consumed by the oom collector: reading raw ABI records,
/// polling the event source and self-monitoring counters. Kept separate from
/// the generic `BpfProbe` contract so future tracers (runqlat, dropwatch)
/// can define their own record types the same way.
pub trait OomEventSource: Send + Sync {
    /// Consume one event source (perf buffer read).
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;

    /// Drain the raw ABI records collected since the last call.
    fn take_events(&mut self) -> Vec<OomEvent>;

    /// Lost/malformed counters for self-monitoring.
    fn stats(&self) -> OomProbeStats;
}

#[cfg(target_os = "linux")]
impl OomEventSource for OomProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }

    fn take_events(&mut self) -> Vec<OomEvent> {
        OomProbe::take_events(self)
    }

    fn stats(&self) -> OomProbeStats {
        OomProbe::stats(self)
    }
}

/// Normalizes OOM ABI records into `host-events` LogRecords.
pub struct OomCollector {
    id: CollectorId,
    probe: Box<dyn OomEventSource>,
    platform: Arc<dyn node_platform::Platform>,
    /// Tick failure counter (poll failures and platform read failures),
    /// surfaced for self-monitoring.
    error_count: u64,
    /// Last seen cumulative lost/malformed counters; the per-tick delta
    /// becomes an `agent.bpf_lost_samples` health event.
    last_lost_samples: u64,
    last_malformed_samples: u64,
    /// css-address -> container resolution (trigger/victim memcg css).
    /// `None` or a miss keeps the event without container identity.
    attribution: Option<Arc<ContainerAttribution>>,
}

impl std::fmt::Debug for OomCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OomCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl OomCollector {
    pub fn new(probe: Box<dyn OomEventSource>, platform: Arc<dyn node_platform::Platform>) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("oom"),
            probe,
            platform,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
            attribution: None,
        }
    }

    /// Attribute trigger/victim to containers by memory cgroup css.
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    /// Number of ticks that failed (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// Lost/malformed sample counters from the BPF probe.
    pub fn stats(&self) -> OomProbeStats {
        self.probe.stats()
    }

    /// Poll, drain and normalize one collection pass. A loss delta on the
    /// perf buffer surfaces as one `agent.bpf_lost_samples` health event so
    /// lost samples are queryable instead of silent.
    fn collect(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        // css -> container resolution. A failed lookup must not lose the
        // OOM event: the actor fields stay, the container-identity fields
        // stay absent.
        if let Some(attribution) = &self.attribution {
            attribution.sync();
        }

        let mut records: Vec<CollectedRecord> = self
            .probe
            .take_events()
            .into_iter()
            .map(|event| {
                normalize(
                    event,
                    &clock,
                    resource.clone(),
                    self.attribution.as_deref(),
                    &*self.platform,
                )
            })
            .map(CollectedRecord::Event)
            .collect();

        let stats = self.probe.stats();
        let lost = stats.lost_samples.saturating_sub(self.last_lost_samples);
        let malformed = stats
            .malformed_samples
            .saturating_sub(self.last_malformed_samples);
        if lost > 0 || malformed > 0 {
            self.last_lost_samples = stats.lost_samples;
            self.last_malformed_samples = stats.malformed_samples;
            let schema = host_observe::builtin_lost_samples_schema();
            records.push(CollectedRecord::Event(schema.health_event(
                serde_json::json!({
                    "collector": "oom",
                    "lost_samples": lost,
                    "malformed_samples": malformed,
                }),
                observed,
                resource,
            )));
        }
        records
    }
}

impl Collector for OomCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        self.collect()
    }
}

/// Kernel-address formatting:
/// `0x%016x`, with 0 rendered as an empty string.
fn format_css_addr(addr: u64) -> String {
    if addr == 0 {
        String::new()
    } else {
        format!("{addr:#018x}")
    }
}

/// Memory snapshot of a container cgroup: path,
/// current/max usage, `memory.stat` and `memory.events`. Any read failure
/// omits the whole snapshot; the actor keeps its identity.
fn cgroup_memory_snapshot(
    platform: &dyn node_platform::Platform,
    container: &node_platform::Container,
) -> Option<serde_json::Value> {
    let path = &container.cgroup_path;
    let usage = platform.cgroup_memory_usage(path, container.version).ok()?;
    let stat = platform.cgroup_memory_stat(path, container.version).ok()?;
    let events = platform
        .cgroup_memory_events(path, container.version)
        .ok()?;
    let mut snapshot = serde_json::json!({
        "path": path,
        "stat": stat,
        "events": events,
    });
    // Zero current / unlimited max are omitted.
    if usage.current != 0 {
        snapshot["current"] = serde_json::json!(usage.current);
    }
    if let Some(max) = usage.max {
        snapshot["max"] = serde_json::json!(max);
    }
    Some(snapshot)
}

/// Normalize one raw ABI record into the v1 event contract: trigger/victim
/// actors with kernel css addresses, and a host-memory snapshot. Container
/// identity and cgroup snapshots attach when the css address resolves to a
/// running container.
fn normalize(
    event: OomEvent,
    clock: &node_platform::clock::MonotonicToWall,
    resource: HostResource,
    attribution: Option<&ContainerAttribution>,
    platform: &dyn node_platform::Platform,
) -> HostEvent {
    let resolve = |css: u64| -> Option<AttributedContainer> {
        attribution.and_then(|a| a.by_css_at(css, CssSubsys::Memory, event.occurrence_ns))
    };
    let trigger_container = resolve(event.trigger_memcg_css);
    let victim_container = resolve(event.victim_memcg_css);
    // Actor: container_id / container_hostname / cgroup are omitted
    // unless the css resolves to a container.
    let actor = |comm: &str, pid: u32, css: u64, container: Option<&AttributedContainer>| {
        let mut actor = serde_json::json!({
            "memory_cgroup_css_addr": format_css_addr(css),
            "pid": pid,
            "comm": comm,
        });
        if let Some(hit) = container {
            actor["container_id"] = serde_json::json!(hit.runtime_id);
            actor["container_hostname"] = serde_json::json!(hit.hostname());
            if let Some(snapshot) = cgroup_memory_snapshot(platform, &hit.container) {
                actor["cgroup"] = snapshot;
            }
        }
        actor
    };
    let trigger = actor(
        &event.trigger_comm_str(),
        event.trigger_pid,
        event.trigger_memcg_css,
        trigger_container.as_ref(),
    );
    let victim = actor(
        &event.victim_comm_str(),
        event.victim_pid,
        event.victim_memcg_css,
        victim_container.as_ref(),
    );
    // The record is filed under the victim's container.
    let mut resource = resource;
    if let Some(hit) = &victim_container {
        hit.apply_to(&mut resource);
    }

    // Host memory snapshot: whitelisted meminfo keys in bytes. A read
    // failure omits the snapshot, never the event.
    let mut body = serde_json::json!({
        "trigger": trigger,
        "victim": victim,
        "mem_limit_pages": event.mem_limit_pages,
        "mem_usage_pages": event.mem_usage_pages,
    });
    if let Ok(meminfo) = platform.oom_meminfo() {
        let snapshot: serde_json::Map<String, serde_json::Value> = meminfo
            .into_iter()
            .map(|e| (e.key, serde_json::json!(e.value_bytes)))
            .collect();
        if !snapshot.is_empty() {
            body["memory_snapshot"] = serde_json::json!({
                "host_meminfo": snapshot,
            });
        }
    }

    HostEvent {
        schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
        id: Uuid::now_v7(),
        domain: EventDomain::HostKernel,
        name: "oom".to_string(),
        kind: EventKind::Anomaly,
        severity: Severity::Error,
        time_unix_nano: clock.to_unix_ns(event.occurrence_ns),
        observed_time_unix_nano: clock.now_unix_ns(),
        body,
        collector_name: Some("oom".to_string()),
        task_id: None,
        resource,
    }
}

#[cfg(test)]
#[path = "oom_tests.rs"]
mod tests;
