//! The `perf` tool engine for language runtimes: one Java / Python window,
//! emitting the flame graph as a single `perf` record plus the pprof
//! profile (managed tasks upload it, the CLI writes `--pprof-out`).

use std::path::PathBuf;
use std::time::Duration;

use super::java::{JavaSession, RuntimeProfile};
use super::python::PythonSession;
use super::{RuntimeLanguage, RuntimeMode, RuntimeTarget, RuntimeTools};
use crate::container_attribution::EventCgroupNetns;
use crate::tools::{
    EngineCounters, ProfileTarget, SOURCE_TOOLS, ToolEngine, ToolName, ToolProfile, ToolRecord,
};

/// Flame graph row budget of the event body (the pprof keeps everything).
const FLAME_BUDGET: usize = 2048;

enum Session {
    Java(JavaSession),
    Python(PythonSession),
}

pub struct RuntimeProfileTool {
    session: Option<Session>,
    language: RuntimeLanguage,
    mode: RuntimeMode,
    target: RuntimeTarget,
    frequency_hz: u64,
    duration: Duration,
    tool_version: Option<String>,
    pprof_out: Option<PathBuf>,
    started_unix_nano: i64,
}

impl RuntimeProfileTool {
    /// Resolve the target processes and start the external profiler.
    pub fn start(
        tools: RuntimeTools,
        language: RuntimeLanguage,
        mode: RuntimeMode,
        target: RuntimeTarget,
        frequency_hz: u64,
        duration: Duration,
    ) -> Result<Self, String> {
        Self::start_in(
            "/proc",
            tools,
            language,
            mode,
            target,
            frequency_hz,
            duration,
        )
    }

    /// [`Self::start`] against a procfs root (fixtures).
    pub fn start_in(
        proc: impl Into<PathBuf>,
        tools: RuntimeTools,
        language: RuntimeLanguage,
        mode: RuntimeMode,
        target: RuntimeTarget,
        frequency_hz: u64,
        duration: Duration,
    ) -> Result<Self, String> {
        if duration.is_zero() {
            return Err(format!("{} profiling needs a duration", language.as_str()));
        }
        tools.check(language)?;
        let proc = proc.into();
        let pids = super::discover(&proc, language, &target)?;
        let tool_version = tools.version(language);
        let started_unix_nano = crate::tools::wall_clock();
        let session = match language {
            RuntimeLanguage::Java => Session::Java(JavaSession::start(
                tools,
                proc,
                &pids,
                mode,
                frequency_hz,
                duration,
            )?),
            RuntimeLanguage::Python => {
                Session::Python(PythonSession::start(&tools, &pids, frequency_hz, duration)?)
            }
        };
        Ok(Self {
            session: Some(session),
            language,
            mode,
            target,
            frequency_hz,
            duration,
            tool_version,
            pprof_out: None,
            started_unix_nano,
        })
    }

    /// Also write the complete profile as pprof to `path` (CLI).
    pub fn with_pprof_out(mut self, path: PathBuf) -> Self {
        self.pprof_out = Some(path);
        self
    }

    fn profile_target(&self) -> ProfileTarget {
        match &self.target {
            RuntimeTarget::Process(pid) => ProfileTarget::Process(*pid),
            RuntimeTarget::Container(id) => ProfileTarget::Container(id.clone()),
        }
    }

    /// The record of a finished window.
    pub fn record(
        &self,
        profile: RuntimeProfile,
        observed_unix_nano: i64,
    ) -> Result<ToolRecord, String> {
        let frequency_hz = if self.mode == RuntimeMode::Cpu {
            self.frequency_hz
        } else {
            0
        };
        let payload = super::pprof(
            &profile.folded,
            self.mode,
            frequency_hz,
            self.started_unix_nano,
            self.duration,
        );
        if let Some(path) = &self.pprof_out {
            std::fs::write(path, &payload).map_err(|e| format!("write {}: {e}", path.display()))?;
        }
        let mut body = serde_json::json!({
            "duration_secs": self.duration.as_secs(),
            "language": self.language.as_str(),
            "mode": self.mode.as_str(),
            // `frequency_hz` is required by the schema: 0 for allocation
            // modes (sampled by bytes, not time).
            "frequency_hz": frequency_hz,
            "samples": profile.total,
            "value_unit": self.mode.value_unit(),
            "pids": profile.pids,
            "source": SOURCE_TOOLS,
        });
        match &self.target {
            RuntimeTarget::Process(pid) => body["pid"] = (*pid).into(),
            RuntimeTarget::Container(id) => body["container_id"] = id.clone().into(),
        }
        if let Some(version) = &self.tool_version {
            body["tool_version"] = version.clone().into();
        }
        if !profile.errors.is_empty() {
            body["errors"] = profile.errors.clone().into();
        }
        crate::cpu_profile::flame_graph(&profile.folded, FLAME_BUDGET).write_into(&mut body);
        Ok(ToolRecord {
            event_name: ToolName::Perf.event_name(),
            domain: host_observe::event::EventDomain::HostTool,
            kind: host_observe::event::EventKind::TaskResult,
            severity: host_observe::event::Severity::Info,
            observed_unix_nano,
            body,
            ids: EventCgroupNetns::default(),
            profile: Some(Box::new(ToolProfile {
                profile_type: self.mode.profile_type(self.language),
                frequency_hz,
                start_unix_nano: self.started_unix_nano,
                duration: self.duration,
                target: self.profile_target(),
                payload,
            })),
        })
    }
}

impl ToolEngine for RuntimeProfileTool {
    fn tool(&self) -> ToolName {
        ToolName::Perf
    }

    fn poll(&mut self, _observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        if let Some(Session::Java(session)) = &mut self.session {
            session.poll();
        }
        Ok(Vec::new())
    }

    fn finish(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        let profile = match self.session.take() {
            None => return Ok(Vec::new()),
            Some(Session::Java(session)) => session.finish(),
            Some(Session::Python(session)) => session.finish()?,
        };
        Ok(vec![self.record(profile, observed_unix_nano)?])
    }

    fn counters(&self) -> EngineCounters {
        EngineCounters::default()
    }
}

impl Drop for RuntimeProfileTool {
    /// A cancelled run still stops async-profiler and reaps py-spy.
    fn drop(&mut self) {
        match self.session.take() {
            Some(Session::Java(session)) => {
                let _ = session.finish();
            }
            Some(Session::Python(session)) => session.abort(),
            None => {}
        }
    }
}
