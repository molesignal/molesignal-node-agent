//! On-demand node tools: `dropwatch` and `tcpshark` as a library.
//!
//! There is no process boundary between a tool and the agent: the
//! collectors, the CLI
//! (`molesignal-node-agent tool ...`) and managed `tool` tasks share
//!
//! - one validated [`ToolSpec`] (CLI flags and the lease `spec` JSON map
//!   onto it),
//! - one event-body builder per tool (`dropwatch::event_body`,
//!   `tcp_retransmit::event_body`), so every path emits the registered
//!   `dropwatch` / `tcp_retransmit` event schema, with `source` = `events`
//!   or `tools`,
//! - one [`run`] loop (deadline, cancel, rate limit, counters) writing to a
//!   [`ToolSink`]: text / NDJSON for the CLI ([`output`]), host events
//!   tagged with the task id for managed runs ([`run_task`]).
//!
//! `iotracing` and `perf` are snapshot tools: they record for the whole
//! window and emit one record at the end ([`ToolEngine::finish`]).

pub mod dropwatch;
pub mod iotracing;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod output;
pub mod perf;
pub mod tcpshark;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, HostEvent};
use host_observe::resource::HostResource;
use serde_json::{Value, json};

use crate::container_attribution::{ContainerAttribution, EventCgroupNetns, attributed_resource};
use crate::control::lease::{LeaseKey, TaskKind, TaskResult, TaskStatus};
use crate::cpu_profile::CpuProfileOptions;
use crate::iotracing::{IotracingOptions, parse_devices};
use crate::packet::filter::PacketFilter;

/// `source` of agent-driven (collector) events.
pub const SOURCE_EVENTS: &str = "events";
/// `source` of tool runs (CLI or managed task).
pub const SOURCE_TOOLS: &str = "tools";

/// Longest managed tool run; CLI runs may be unbounded (`duration` 0).
pub const MANAGED_MAX_DURATION: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolName {
    Dropwatch,
    Tcpshark,
    Iotracing,
    Perf,
}

impl ToolName {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dropwatch" => Some(Self::Dropwatch),
            "tcpshark" => Some(Self::Tcpshark),
            "iotracing" => Some(Self::Iotracing),
            "perf" => Some(Self::Perf),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dropwatch => "dropwatch",
            Self::Tcpshark => "tcpshark",
            Self::Iotracing => "iotracing",
            Self::Perf => "perf",
        }
    }

    /// Snapshot tools record a whole window and emit one record at the end.
    pub fn is_snapshot(self) -> bool {
        matches!(self, Self::Iotracing | Self::Perf)
    }

    /// The registered event schema the tool's records follow.
    pub fn event_name(self) -> &'static str {
        match self {
            Self::Dropwatch => "dropwatch",
            Self::Tcpshark => "tcp_retransmit",
            Self::Iotracing => "iotracing",
            Self::Perf => "perf",
        }
    }
}

/// dropwatch device selection (`--device` / `--device-excluded`):
/// an allow list drops SKBs without a net_device, a deny list passes them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DeviceSelect {
    #[default]
    All,
    Only(Vec<String>),
    Except(Vec<String>),
}

impl DeviceSelect {
    /// From the two comma-separated flags (mutually exclusive).
    pub fn from_lists(only: &[String], except: &[String]) -> Result<Self, String> {
        let clean = |list: &[String]| -> Vec<String> {
            list.iter()
                .flat_map(|s| s.split(','))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let (only, except) = (clean(only), clean(except));
        match (only.is_empty(), except.is_empty()) {
            (true, true) => Ok(Self::All),
            (false, true) => Ok(Self::Only(only)),
            (true, false) => Ok(Self::Except(except)),
            (false, false) => Err("devices and devices_excluded are mutually exclusive".into()),
        }
    }

    pub fn admits(&self, device: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(list) => !device.is_empty() && list.iter().any(|d| d == device),
            Self::Except(list) => device.is_empty() || !list.iter().any(|d| d == device),
        }
    }
}

/// A validated tool invocation, shared by the CLI and managed tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub tool: ToolName,
    /// tcpdump-subset expression (`crate::packet::filter`); empty = all.
    pub filter: String,
    /// dropwatch only.
    pub devices: DeviceSelect,
    /// tcpshark only: include Tail Loss Probe events.
    pub enable_tlp: bool,
    /// Zero: until cancelled (CLI only).
    pub duration: Duration,
    /// Zero: unlimited.
    pub max_events_per_second: u64,
    /// iotracing only (its `duration` is the spec's).
    pub io: IotracingOptions,
    /// perf only (its `duration` is the spec's).
    pub cpu: CpuProfileOptions,
    /// perf, CLI only: also write the pprof profile here (never part of a
    /// managed spec).
    pub pprof_out: Option<std::path::PathBuf>,
    /// perf with `language` `java` / `python`: an external runtime
    /// profiler instead of eBPF sampling (target from `cpu.tgid` /
    /// `cpu.container_id`, frequency from `cpu.frequency_hz`).
    pub runtime: Option<RuntimeSpec>,
    /// Where the external profilers live: agent configuration or the CLI,
    /// never a managed spec (a task must not pick executables).
    pub runtime_tools: crate::runtime_profile::RuntimeTools,
}

/// The language runtime part of a `perf` spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeSpec {
    pub language: crate::runtime_profile::RuntimeLanguage,
    pub mode: crate::runtime_profile::RuntimeMode,
}

impl ToolSpec {
    /// Defaults: unbounded streaming tools; iotracing records 8 s.
    pub fn new(tool: ToolName) -> Self {
        let (io, cpu) = (IotracingOptions::default(), CpuProfileOptions::default());
        let duration = match tool {
            ToolName::Iotracing => io.duration,
            ToolName::Perf => cpu.duration,
            _ => Duration::ZERO,
        };
        Self {
            tool,
            filter: String::new(),
            devices: DeviceSelect::All,
            enable_tlp: false,
            duration,
            max_events_per_second: 0,
            io,
            cpu,
            pprof_out: None,
            runtime: None,
            runtime_tools: crate::runtime_profile::RuntimeTools::new(
                crate::runtime_profile::RuntimeTools::DEFAULT_DIR,
            ),
        }
    }

    /// The perf sampling options (window = the spec's duration).
    pub fn cpu_options(&self) -> CpuProfileOptions {
        CpuProfileOptions {
            duration: self.duration,
            ..self.cpu.clone()
        }
    }

    /// The iotracing session options (window = the spec's duration).
    pub fn io_options(&self) -> IotracingOptions {
        IotracingOptions {
            duration: self.duration,
            ..self.io.clone()
        }
    }

    /// Parse a managed task `spec`:
    /// `{"tool": "dropwatch"|"tcpshark", "filter", "duration_secs",
    /// "max_events_per_second", "devices"/"devices_excluded" (dropwatch),
    /// "mode": "retransmit", "enable_tlp" (tcpshark)}`. Unknown keys are
    /// rejected, never ignored.
    pub fn from_json(spec: &Value) -> Result<Self, String> {
        let obj = spec.as_object().ok_or("tool spec must be a JSON object")?;
        let tool_name = obj
            .get("tool")
            .and_then(Value::as_str)
            .ok_or("tool spec needs \"tool\"")?;
        let tool =
            ToolName::parse(tool_name).ok_or_else(|| format!("unknown tool {tool_name:?}"))?;
        let allowed: &[&str] = match tool {
            ToolName::Dropwatch => &[
                "tool",
                "filter",
                "duration_secs",
                "max_events_per_second",
                "devices",
                "devices_excluded",
            ],
            ToolName::Tcpshark => &[
                "tool",
                "filter",
                "duration_secs",
                "max_events_per_second",
                "mode",
                "enable_tlp",
            ],
            ToolName::Iotracing => &[
                "tool",
                "duration_secs",
                "devices",
                "max_stack",
                "max_process",
                "max_files_per_process",
                "schedule_threshold_ms",
            ],
            ToolName::Perf => &[
                "tool",
                "duration_secs",
                "pid",
                "container_id",
                "frequency_hz",
                "mode",
                "phase",
                "min_duration_us",
                "probability",
                "language",
            ],
        };
        if let Some(key) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!("unknown {tool_name} spec field {key:?}"));
        }
        let string = |key: &str| -> Result<String, String> {
            match obj.get(key) {
                None => Ok(String::new()),
                Some(v) => v
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{key} must be a string")),
            }
        };
        let uint = |key: &str| -> Result<u64, String> {
            match obj.get(key) {
                None => Ok(0),
                Some(v) => v
                    .as_u64()
                    .ok_or_else(|| format!("{key} must be a non-negative integer")),
            }
        };
        let list = |key: &str| -> Result<Vec<String>, String> {
            match obj.get(key) {
                None => Ok(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| format!("{key} must be strings"))
                    })
                    .collect(),
                Some(_) => Err(format!("{key} must be an array of strings")),
            }
        };
        let mut spec = Self::new(tool);
        spec.filter = string("filter")?;
        if obj.contains_key("duration_secs") {
            spec.duration = Duration::from_secs(uint("duration_secs")?);
        }
        spec.max_events_per_second = uint("max_events_per_second")?;
        match tool {
            ToolName::Dropwatch => {
                spec.devices =
                    DeviceSelect::from_lists(&list("devices")?, &list("devices_excluded")?)?;
            }
            ToolName::Tcpshark => {
                let mode = string("mode")?;
                if !mode.is_empty() && mode != "retransmit" {
                    return Err(format!(
                        "invalid tcpshark mode {mode:?}; want \"retransmit\""
                    ));
                }
                spec.enable_tlp = match obj.get("enable_tlp") {
                    None => false,
                    Some(v) => v.as_bool().ok_or("enable_tlp must be a boolean")?,
                };
            }
            ToolName::Iotracing => {
                spec.io.devices = parse_devices(&list("devices")?.join(","))?;
                let count = |key: &str, default: usize| -> Result<usize, String> {
                    if obj.contains_key(key) {
                        Ok(uint(key)? as usize)
                    } else {
                        Ok(default)
                    }
                };
                spec.io.max_stack = count("max_stack", spec.io.max_stack)?;
                spec.io.max_process = count("max_process", spec.io.max_process)?;
                spec.io.max_files_per_process =
                    count("max_files_per_process", spec.io.max_files_per_process)?;
                if obj.contains_key("schedule_threshold_ms") {
                    spec.io.schedule_threshold =
                        Duration::from_millis(uint("schedule_threshold_ms")?);
                }
            }
            ToolName::Perf => {
                spec.cpu.tgid = u32::try_from(uint("pid")?).map_err(|_| "pid out of range")?;
                let container = string("container_id")?;
                spec.cpu.container_id = (!container.is_empty()).then_some(container);
                if obj.contains_key("frequency_hz") {
                    spec.cpu.frequency_hz = uint("frequency_hz")?;
                }
                let mode = string("mode")?;
                let language = string("language")?;
                if !language.is_empty() && language != "native" {
                    let language = crate::runtime_profile::RuntimeLanguage::parse(&language)
                        .ok_or_else(|| {
                            format!(
                                "invalid perf language {language:?}; want native, java or python"
                            )
                        })?;
                    if let Some(key) = ["phase", "min_duration_us", "probability"]
                        .into_iter()
                        .find(|k| obj.contains_key(*k))
                    {
                        return Err(format!(
                            "{key} does not apply to {} profiling",
                            language.as_str()
                        ));
                    }
                    let mode = crate::runtime_profile::RuntimeMode::parse(language, &mode)?;
                    spec.runtime = Some(RuntimeSpec { language, mode });
                    return Ok(spec);
                }
                spec.cpu.mode = crate::cpu_profile::ProfileMode::parse(&mode).ok_or_else(|| {
                    format!(
                        "invalid perf mode {mode:?}; want oncpu, offcpu, virtual_alloc, \
                         physical_alloc or physical_usage"
                    )
                })?;
                let phase = string("phase")?;
                spec.cpu.offcpu_phase = crate::cpu_profile::offcpu::OffcpuPhase::parse(&phase)
                    .ok_or_else(|| {
                        format!("invalid phase {phase:?}; want all, blocked or runqueue")
                    })?;
                if obj.contains_key("min_duration_us") {
                    spec.cpu.offcpu_min_duration = Duration::from_micros(uint("min_duration_us")?);
                }
                if obj.contains_key("probability") {
                    spec.cpu.probability = u32::try_from(uint("probability")?)
                        .map_err(|_| "probability out of range")?;
                }
            }
        }
        Ok(spec)
    }

    /// The canonical JSON form (what [`from_json`](Self::from_json) reads).
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "tool": self.tool.as_str(),
            "filter": self.filter,
            "duration_secs": self.duration.as_secs(),
            "max_events_per_second": self.max_events_per_second,
        });
        match self.tool {
            ToolName::Dropwatch => match &self.devices {
                DeviceSelect::All => {}
                DeviceSelect::Only(list) => v["devices"] = json!(list),
                DeviceSelect::Except(list) => v["devices_excluded"] = json!(list),
            },
            ToolName::Tcpshark => {
                v["mode"] = json!("retransmit");
                v["enable_tlp"] = json!(self.enable_tlp);
            }
            ToolName::Iotracing => {
                return json!({
                    "tool": "iotracing",
                    "duration_secs": self.duration.as_secs(),
                    "devices": self.io.devices.iter().map(|(a, b)| format!("{a}:{b}")).collect::<Vec<_>>(),
                    "max_stack": self.io.max_stack,
                    "max_process": self.io.max_process,
                    "max_files_per_process": self.io.max_files_per_process,
                    "schedule_threshold_ms": self.io.schedule_threshold.as_millis() as u64,
                });
            }
            ToolName::Perf => {
                let mut v = json!({
                    "tool": "perf",
                    "duration_secs": self.duration.as_secs(),
                    "pid": self.cpu.tgid,
                    "mode": self.cpu.mode.as_str(),
                });
                if let Some(runtime) = &self.runtime {
                    v["language"] = json!(runtime.language.as_str());
                    v["mode"] = json!(runtime.mode.as_str());
                    if runtime.mode == crate::runtime_profile::RuntimeMode::Cpu {
                        v["frequency_hz"] = json!(self.cpu.frequency_hz);
                    }
                    if let Some(id) = &self.cpu.container_id {
                        v["container_id"] = json!(id);
                    }
                    return v;
                }
                match self.cpu.mode {
                    crate::cpu_profile::ProfileMode::OnCpu => {
                        v["frequency_hz"] = json!(self.cpu.frequency_hz)
                    }
                    crate::cpu_profile::ProfileMode::OffCpu => {
                        v["phase"] = json!(self.cpu.offcpu_phase.as_str());
                        v["min_duration_us"] =
                            json!(self.cpu.offcpu_min_duration.as_micros() as u64);
                    }
                    crate::cpu_profile::ProfileMode::Memory(m) => {
                        if m.is_physical() {
                            v["probability"] = json!(self.cpu.probability);
                        }
                    }
                }
                if let Some(id) = &self.cpu.container_id {
                    v["container_id"] = json!(id);
                }
                return v;
            }
        }
        v
    }

    /// Validate and compile the filter. Managed runs must be bounded.
    pub fn validate(&self, managed: bool) -> Result<PacketFilter, String> {
        if self.tool != ToolName::Dropwatch && self.devices != DeviceSelect::All {
            return Err("device selection applies to dropwatch only".into());
        }
        if self.tool != ToolName::Tcpshark && self.enable_tlp {
            return Err("enable_tlp applies to tcpshark only".into());
        }
        if self.tool.is_snapshot() && (!self.filter.is_empty() || self.max_events_per_second != 0) {
            return Err(format!(
                "{} takes no filter or rate limit",
                self.tool.as_str()
            ));
        }
        match self.tool {
            ToolName::Iotracing => self.io_options().validate()?,
            ToolName::Perf => {
                let cpu = self.cpu_options();
                cpu.validate()?;
                if cpu.mode != crate::cpu_profile::ProfileMode::OffCpu
                    && (cpu.offcpu_phase != crate::cpu_profile::offcpu::OffcpuPhase::All
                        || cpu.offcpu_min_duration != Duration::from_millis(1))
                {
                    return Err("phase / min_duration_us apply to perf mode offcpu".into());
                }
                let physical = matches!(
                    cpu.mode,
                    crate::cpu_profile::ProfileMode::Memory(m) if m.is_physical()
                );
                if !physical && cpu.probability != 100 {
                    return Err(
                        "probability applies to perf modes physical_alloc / physical_usage".into(),
                    );
                }
                if cpu.tgid != 0 && cpu.container_id.is_some() {
                    return Err("perf takes a pid or a container, not both".into());
                }
                if let Some(runtime) = &self.runtime {
                    if cpu.tgid == 0 && cpu.container_id.is_none() {
                        return Err(format!(
                            "{} profiling needs a pid or a container",
                            runtime.language.as_str()
                        ));
                    }
                    if self.duration.is_zero() {
                        return Err(format!(
                            "{} profiling needs a duration",
                            runtime.language.as_str()
                        ));
                    }
                }
            }
            _ => {}
        }
        if managed && (self.duration.is_zero() || self.duration > MANAGED_MAX_DURATION) {
            return Err(format!(
                "managed tool runs need 1..={} duration_secs",
                MANAGED_MAX_DURATION.as_secs()
            ));
        }
        PacketFilter::compile(&self.filter)
            .map_err(|e| format!("invalid filter {:?}: {e}", self.filter))
    }
}

/// One tool output record: a body of the tool's registered event schema.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolRecord {
    pub event_name: &'static str,
    /// Domain, kind and severity of the registered schema.
    pub domain: EventDomain,
    pub kind: host_observe::event::EventKind,
    pub severity: host_observe::event::Severity,
    pub observed_unix_nano: i64,
    pub body: Value,
    /// Kernel identities for container attribution.
    pub ids: EventCgroupNetns,
    /// The complete profile of a profiling tool (`perf`): managed tasks
    /// upload it, the CLI writes it with `--pprof-out`.
    pub profile: Option<Box<ToolProfile>>,
}

/// What a profile was taken of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileTarget {
    Host,
    Process(u32),
    Container(String),
}

/// A tool's pprof profile, before the sink gives it an identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolProfile {
    pub profile_type: host_observe::profile::ProfileType,
    /// Sampling frequency (0: traced, not sampled).
    pub frequency_hz: u64,
    pub start_unix_nano: i64,
    pub duration: Duration,
    pub target: ProfileTarget,
    pub payload: Vec<u8>,
}

impl ToolProfile {
    /// The upload of a managed task: service `host:<host name>`, the
    /// container id or `pid:<pid>`; a container target without attribution
    /// still names its container in the resource.
    pub fn upload(
        &self,
        mut resource: HostResource,
        task_id: Option<uuid::Uuid>,
    ) -> crate::pprof::ProfileUpload {
        let service = match &self.target {
            ProfileTarget::Host => format!("host:{}", resource.host_name),
            ProfileTarget::Process(pid) => format!("pid:{pid}"),
            ProfileTarget::Container(id) => {
                if resource.container.is_none() {
                    resource.container = Some(host_observe::resource::ContainerContext {
                        id: Some(id.clone()),
                        name: None,
                        runtime: None,
                    });
                }
                id.clone()
            }
        };
        crate::pprof::ProfileUpload {
            artifact: host_observe::profile::ProfileArtifact {
                schema_version: host_observe::profile::PROFILE_SCHEMA_VERSION,
                task_id,
                language: self.profile_type.language(),
                profile_type: self.profile_type,
                sample_frequency_hz: self.frequency_hz as u32,
                start_time_unix_nano: self.start_unix_nano,
                duration_nanos: self.duration.as_nanos() as i64,
                service_name: service,
                resource,
                artifact: crate::pprof::artifact_reference(&self.payload),
            },
            payload: self.payload.clone(),
        }
    }
}

/// Counters an engine keeps across polls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineCounters {
    /// Rejected by the filter, device selection or TLP setting.
    pub filtered: u64,
    pub lost_samples: u64,
    /// Suppressed by BPF-side admission control.
    pub bpf_rate_limited: u64,
}

/// A tool's event source + decoding (the BPF probe behind a narrow port).
pub trait ToolEngine: Send {
    fn tool(&self) -> ToolName;
    /// Drain new events into records.
    fn poll(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String>;
    /// End of the run: snapshot tools emit their record here (never rate
    /// limited).
    fn finish(&mut self, _observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        Ok(Vec::new())
    }
    fn counters(&self) -> EngineCounters;
}

/// Where a run writes its records.
pub trait ToolSink {
    fn write(&mut self, record: &ToolRecord) -> std::io::Result<()>;
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    /// Artifacts the run produced (`TaskResult.artifact_refs`).
    fn artifact_refs(&self) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("invalid tool spec: {0}")]
    Spec(String),
    #[error("tool unavailable: {0}")]
    Unavailable(String),
    #[error("event source: {0}")]
    Source(String),
    #[error("output: {0}")]
    Sink(#[from] std::io::Error),
}

/// Per-second admission (`--max-events-per-second`).
#[derive(Debug, Clone)]
pub struct RateLimiter {
    max_per_second: u64,
    window: i64,
    admitted: u64,
}

impl RateLimiter {
    pub fn new(max_per_second: u64) -> Self {
        Self {
            max_per_second,
            window: i64::MIN,
            admitted: 0,
        }
    }

    pub fn admit(&mut self, unix_nano: i64) -> bool {
        if self.max_per_second == 0 {
            return true;
        }
        let second = unix_nano.div_euclid(1_000_000_000);
        if second != self.window {
            self.window = second;
            self.admitted = 0;
        }
        if self.admitted < self.max_per_second {
            self.admitted += 1;
            true
        } else {
            false
        }
    }
}

/// What a run did; the managed `TaskResult.summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSummary {
    pub tool: ToolName,
    pub events: u64,
    /// Suppressed by the userspace rate limit.
    pub rate_limited: u64,
    pub counters: EngineCounters,
}

impl ToolSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "tool": self.tool.as_str(),
            "events": self.events,
            "rate_limited": self.rate_limited,
            "bpf_rate_limited": self.counters.bpf_rate_limited,
            "filtered": self.counters.filtered,
            "lost_samples": self.counters.lost_samples,
        })
    }
}

/// Deadline + external cancel (signal, `LeaseCancel`, lease expiry).
#[derive(Debug, Clone)]
pub struct StopSignal {
    deadline: Option<Instant>,
    cancel: Arc<AtomicBool>,
}

impl StopSignal {
    /// `duration` zero: no deadline.
    pub fn new(duration: Duration, cancel: Arc<AtomicBool>) -> Self {
        let deadline = (!duration.is_zero()).then(|| Instant::now() + duration);
        Self { deadline, cancel }
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn stopped(&self) -> bool {
        self.cancelled() || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// Wall clock in unix nanoseconds.
pub fn wall_clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Loop knobs (tests use a fixed clock and no sleep).
#[derive(Debug, Clone, Copy)]
pub struct RunOptions {
    pub poll_interval: Duration,
    pub clock: fn() -> i64,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(100),
            clock: wall_clock,
        }
    }
}

/// Poll `engine` until `stop` says so (one final poll drains what arrived
/// before the stop), rate-limit, and write records to `sink`.
pub fn run(
    engine: &mut dyn ToolEngine,
    sink: &mut dyn ToolSink,
    max_events_per_second: u64,
    stop: &dyn Fn() -> bool,
    options: RunOptions,
) -> Result<ToolSummary, ToolError> {
    let mut limiter = RateLimiter::new(max_events_per_second);
    let mut summary = ToolSummary {
        tool: engine.tool(),
        events: 0,
        rate_limited: 0,
        counters: EngineCounters::default(),
    };
    loop {
        let last = stop();
        let now = (options.clock)();
        for record in engine.poll(now).map_err(ToolError::Source)? {
            if limiter.admit(now) {
                sink.write(&record)?;
                summary.events += 1;
            } else {
                summary.rate_limited += 1;
            }
        }
        if last {
            break;
        }
        if !options.poll_interval.is_zero() {
            std::thread::sleep(options.poll_interval);
        }
    }
    for record in engine
        .finish((options.clock)())
        .map_err(ToolError::Source)?
    {
        sink.write(&record)?;
        summary.events += 1;
    }
    sink.finish()?;
    summary.counters = engine.counters();
    Ok(summary)
}

/// Managed-task sink: every record becomes a host event of the tool's
/// schema tagged with the task id (`molesignal.task.id`), through the
/// normal event pipeline. With [`with_profiles`](Self::with_profiles), a record's
/// profile is uploaded too: the event body gets the `profile` reference
/// and the task result the artifact (`pprof:sha256:<hex>`).
pub struct EventSink<'a> {
    task_id: uuid::Uuid,
    resource: HostResource,
    attribution: Option<Arc<ContainerAttribution>>,
    emit: &'a mut dyn FnMut(HostEvent),
    emit_profile: Option<&'a mut dyn FnMut(crate::pprof::ProfileUpload)>,
    artifact_refs: Vec<String>,
}

impl<'a> EventSink<'a> {
    pub fn new(
        task_id: uuid::Uuid,
        resource: HostResource,
        attribution: Option<Arc<ContainerAttribution>>,
        emit: &'a mut dyn FnMut(HostEvent),
    ) -> Self {
        Self {
            task_id,
            resource,
            attribution,
            emit,
            emit_profile: None,
            artifact_refs: Vec::new(),
        }
    }

    /// Upload record profiles through `emit_profile`.
    pub fn with_profiles(
        mut self,
        emit_profile: &'a mut dyn FnMut(crate::pprof::ProfileUpload),
    ) -> Self {
        self.emit_profile = Some(emit_profile);
        self
    }
}

impl ToolSink for EventSink<'_> {
    fn write(&mut self, record: &ToolRecord) -> std::io::Result<()> {
        let resource = attributed_resource(self.attribution.as_deref(), record.ids, &self.resource);
        let mut body = record.body.clone();
        if let (Some(profile), Some(emit_profile)) = (&record.profile, self.emit_profile.as_mut()) {
            let upload = profile.upload(resource.clone(), Some(self.task_id));
            body["profile"] = upload.reference_json();
            self.artifact_refs.push(format!(
                "pprof:sha256:{}",
                upload.artifact.artifact.checksum_sha256
            ));
            emit_profile(upload);
        }
        (self.emit)(HostEvent {
            schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
            id: uuid::Uuid::now_v7(),
            domain: record.domain,
            name: record.event_name.to_string(),
            kind: record.kind,
            severity: record.severity,
            // The kernel occurrence time when the record carries one.
            time_unix_nano: if record.ids.ktime_ns != 0 {
                node_platform::clock::MonotonicToWall::sample().to_unix_ns(record.ids.ktime_ns)
            } else {
                record.observed_unix_nano
            },
            observed_time_unix_nano: record.observed_unix_nano,
            body,
            collector_name: Some(record.event_name.to_string()),
            task_id: Some(self.task_id),
            resource,
        });
        Ok(())
    }

    fn artifact_refs(&self) -> Vec<String> {
        self.artifact_refs.clone()
    }
}

/// The lease's `task_id` as the event `molesignal.task.id` (control-plane
/// task ids are UUIDs; every attempt of a task shares it).
pub fn task_uuid(key: &LeaseKey) -> Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(&key.task_id)
        .map_err(|_| format!("task id {:?} is not a UUID", key.task_id))
}

/// Parse and validate a lease's `spec` for a `tool` task.
pub fn task_spec(kind: TaskKind, spec: &Value) -> Result<(ToolSpec, PacketFilter), String> {
    if kind != TaskKind::Tool {
        return Err(format!("{} is not a tool task", kind.as_str()));
    }
    let spec = ToolSpec::from_json(spec)?;
    let filter = spec.validate(true)?;
    Ok((spec, filter))
}

/// Run a managed `tool` task to completion: same engine, loop and schema
/// as the CLI; records go to `sink` (normally an [`EventSink`]), the
/// result carries the run summary.
pub fn run_task(
    key: &LeaseKey,
    spec: &ToolSpec,
    engine: &mut dyn ToolEngine,
    sink: &mut dyn ToolSink,
    cancel: Arc<AtomicBool>,
    options: RunOptions,
) -> TaskResult {
    let stop = StopSignal::new(spec.duration, cancel);
    let outcome = run(
        engine,
        sink,
        spec.max_events_per_second,
        &|| stop.stopped(),
        options,
    );
    let (status, summary) = match outcome {
        Ok(summary) => {
            let status = if stop.cancelled() {
                TaskStatus::Cancelled
            } else {
                TaskStatus::Succeeded
            };
            (status, summary.to_json().to_string())
        }
        Err(err) => (
            TaskStatus::Failed,
            json!({ "tool": spec.tool.as_str(), "error": err.to_string() }).to_string(),
        ),
    };
    TaskResult {
        key: key.clone(),
        status,
        summary,
        artifact_refs: sink.artifact_refs(),
    }
}

/// Attach the real probes for `spec` (Linux only).
pub fn open_engine(
    spec: &ToolSpec,
    filter: PacketFilter,
) -> Result<Box<dyn ToolEngine>, ToolError> {
    #[cfg(target_os = "linux")]
    {
        linux::open_engine(spec, filter)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = filter;
        Err(ToolError::Unavailable(format!(
            "{} needs Linux (eBPF)",
            spec.tool.as_str()
        )))
    }
}

#[cfg(test)]
mod tests;
