//! `perf` tool engine: one on-CPU sampling, off-CPU tracing or memory
//! window (host, a process or a container), emitting the flame graph as a
//! single `perf` record (`mode` `oncpu`: values are samples; `offcpu`:
//! microseconds off CPU; memory modes: bytes).

use std::sync::Arc;

use super::{
    EngineCounters, ProfileTarget, SOURCE_TOOLS, ToolEngine, ToolName, ToolProfile, ToolRecord,
};
use crate::container_attribution::EventCgroupNetns;
use crate::cpu_profile::memory::{MemSession, MemSource, MemoryMode};
use crate::cpu_profile::offcpu::{OffcpuSession, OffcpuSource};
use crate::cpu_profile::{
    CpuProfileOptions, CpuProfileSession, CpuSamplerSource, UserStackResolver,
};
use crate::softirq_tracing::StackSymbolizer;

enum Session {
    OnCpu(CpuProfileSession),
    OffCpu(OffcpuSession),
    Memory(MemSession),
}

pub struct PerfTool {
    session: Option<Session>,
    options: CpuProfileOptions,
    pprof_out: Option<std::path::PathBuf>,
    started_unix_nano: i64,
}

impl PerfTool {
    /// On-CPU sampling.
    pub fn new(
        source: Box<dyn CpuSamplerSource>,
        options: CpuProfileOptions,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        Self::with_session(
            Session::OnCpu(CpuProfileSession::new(source, kernel, user)),
            options,
        )
    }

    /// Off-CPU tracing.
    pub fn offcpu(
        source: Box<dyn OffcpuSource>,
        options: CpuProfileOptions,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        Self::with_session(
            Session::OffCpu(OffcpuSession::new(source, kernel, user)),
            options,
        )
    }

    /// Memory allocation / usage.
    pub fn memory(
        source: Box<dyn MemSource>,
        mode: MemoryMode,
        options: CpuProfileOptions,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        let probability = options.probability;
        Self::with_session(
            Session::Memory(MemSession::new(source, mode, probability, kernel, user)),
            options,
        )
    }

    fn with_session(session: Session, options: CpuProfileOptions) -> Self {
        Self {
            session: Some(session),
            options,
            pprof_out: None,
            started_unix_nano: super::wall_clock(),
        }
    }

    /// Also write the complete profile as pprof to `path` (CLI).
    pub fn with_pprof_out(mut self, path: std::path::PathBuf) -> Self {
        self.pprof_out = Some(path);
        self
    }

    fn write_pprof(&self, bytes: &[u8]) -> Result<(), String> {
        match &self.pprof_out {
            Some(path) => {
                std::fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
            }
            None => Ok(()),
        }
    }

    fn target(&self) -> ProfileTarget {
        match (&self.options.container_id, self.options.tgid) {
            (Some(id), _) => ProfileTarget::Container(id.clone()),
            (None, 0) => ProfileTarget::Host,
            (None, pid) => ProfileTarget::Process(pid),
        }
    }
}

impl ToolEngine for PerfTool {
    fn tool(&self) -> ToolName {
        ToolName::Perf
    }

    fn poll(&mut self, _observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        Ok(Vec::new())
    }

    fn finish(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        let Some(session) = self.session.take() else {
            return Ok(Vec::new());
        };
        let o = &self.options;
        let mut body = serde_json::json!({
            "duration_secs": o.duration.as_secs(),
            "pid": o.tgid,
            "mode": o.mode.as_str(),
            "source": SOURCE_TOOLS,
        });
        let (graph, profile_type, frequency_hz, payload) = match session {
            Session::OnCpu(session) => {
                let profile = session.finish()?;
                let payload = profile.pprof(o.frequency_hz, self.started_unix_nano, o.duration);
                body["frequency_hz"] = o.frequency_hz.into();
                body["samples"] = profile.samples.into();
                body["sample_event"] = profile.sample_event.into();
                body["value_unit"] = "samples".into();
                (
                    profile.graph,
                    host_observe::profile::ProfileType::CpuOn,
                    o.frequency_hz,
                    payload,
                )
            }
            Session::OffCpu(session) => {
                let profile = session.finish()?;
                let payload = profile.pprof(self.started_unix_nano, o.duration);
                // `frequency_hz` is required by the schema: 0, traced not sampled.
                body["frequency_hz"] = 0.into();
                body["samples"] = profile.intervals.into();
                body["total_offcpu_ns"] = profile.total_ns.into();
                body["phase"] = o.offcpu_phase.as_str().into();
                body["min_duration_us"] = (o.offcpu_min_duration.as_micros() as u64).into();
                body["value_unit"] = "microseconds".into();
                (
                    profile.graph,
                    host_observe::profile::ProfileType::CpuOff,
                    0,
                    payload,
                )
            }
            Session::Memory(session) => {
                let profile = session.finish()?;
                let payload = profile.pprof(self.started_unix_nano, o.duration);
                // `frequency_hz` is required by the schema: 0, traced not sampled.
                body["frequency_hz"] = 0.into();
                body["samples"] = profile.events.into();
                body["total_bytes"] = profile.bytes.into();
                if profile.mode.is_physical() {
                    body["probability"] = o.probability.into();
                }
                body["value_unit"] = "bytes".into();
                (profile.graph, profile.mode.profile_type(), 0, payload)
            }
        };
        self.write_pprof(&payload)?;
        if let Some(id) = &o.container_id {
            body["container_id"] = id.clone().into();
        }
        graph.write_into(&mut body);
        Ok(vec![ToolRecord {
            event_name: ToolName::Perf.event_name(),
            domain: host_observe::event::EventDomain::HostTool,
            kind: host_observe::event::EventKind::TaskResult,
            severity: host_observe::event::Severity::Info,
            observed_unix_nano,
            body,
            ids: EventCgroupNetns::default(),
            profile: Some(Box::new(ToolProfile {
                profile_type,
                frequency_hz,
                start_unix_nano: self.started_unix_nano,
                duration: o.duration,
                target: self.target(),
                payload,
            })),
        }])
    }

    fn counters(&self) -> EngineCounters {
        EngineCounters::default()
    }
}
