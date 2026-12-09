//! Manual AutoTracing runs: the managed `autotracing_run` task
//! (docs/control-protocol.md §7). A run fires one rule's diagnostic action
//! right away — no threshold, no cooldown, and the rule's cooldown state is
//! left alone — and yields the same `host_autotracing` event (plus the
//! profile upload of the CPU rules) the rule emits when it triggers by
//! itself, stamped with the task id and `"trigger": "manual"`.
//!
//! What each rule does on a manual run:
//! - `cpusys`: samples the whole host for the rule's window (10 s); the
//!   system CPU % is measured over that window (delta 0).
//! - `cpuidle`: samples one container for the window — `container_id`, else
//!   the container (passing the rule's filter) with the highest total CPU
//!   over a 1 s pre-sample; its percentages are measured over the window.
//! - `dload`: the D-state stacks of one container (and the host) —
//!   `container_id`, else the container with the most uninterruptible
//!   tasks; `load_avg` / `dload_avg` are the instant task counts.
//! - `memburst`: the top RSS processes and the anon figures now (no window:
//!   `anon_window_oldest_bytes` is the current value).
//! - `iotracing`: one trace window (10 s); `reason_snapshot` is the busiest
//!   disk over that window, type `manual`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use node_platform::{Container, Platform};
use uuid::Uuid;

use crate::collector::CollectedRecord;
use crate::cpu_profile::UserStackResolver;
use crate::cpu_profile::rules::{CpuidleConfig, CpusysConfig, SamplerFactory};
use crate::dload::DloadConfig;
use crate::iotracing::IoResolver;
use crate::iotracing::rule::{IotracingRuleConfig, ProbeFactory};
use crate::memburst::MemburstConfig;
use crate::rules::KnownIssues;
use crate::softirq_tracing::StackSymbolizer;

/// The rules a manual run can fire.
pub const RULES: [&str; 5] = ["cpusys", "cpuidle", "dload", "memburst", "iotracing"];

/// `autotracing_run` task spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutotracingRunSpec {
    pub rule: String,
    /// cpuidle / dload only: the container to trace (full id or a unique
    /// prefix); `None`: the rule picks one.
    pub container_id: Option<String>,
}

impl AutotracingRunSpec {
    /// Parse and check a spec (unknown fields are rejected).
    pub fn from_json(spec: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_slice(spec).map_err(|e| format!("autotracing_run spec: {e}"))?;
        let obj = value
            .as_object()
            .ok_or("autotracing_run spec must be a JSON object")?;
        if let Some(key) = obj
            .keys()
            .find(|k| !matches!(k.as_str(), "rule" | "container_id"))
        {
            return Err(format!("autotracing_run spec: unknown field {key:?}"));
        }
        let rule = obj
            .get("rule")
            .ok_or("autotracing_run spec: missing field \"rule\"")?
            .as_str()
            .ok_or("autotracing_run spec: \"rule\" must be a string")?
            .to_string();
        let container_id = match obj.get("container_id") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(id)) => Some(id.clone()),
            Some(_) => return Err("autotracing_run spec: \"container_id\" must be a string".into()),
        };
        let spec = Self { rule, container_id };
        if !RULES.contains(&spec.rule.as_str()) {
            return Err(format!(
                "unknown rule {:?} (expected one of {})",
                spec.rule,
                RULES.join(", ")
            ));
        }
        if spec.container_id.is_some() && !matches!(spec.rule.as_str(), "cpuidle" | "dload") {
            return Err(format!("rule {} has no container target", spec.rule));
        }
        if spec.container_id.as_deref() == Some("") {
            return Err("container_id must not be empty".into());
        }
        Ok(spec)
    }
}

/// What a manual run produced.
#[derive(Debug)]
pub struct ManualRun {
    /// The event (first), then the profile upload of the CPU rules.
    pub records: Vec<CollectedRecord>,
    /// One line for `TaskResult.summary`.
    pub summary: String,
}

/// CPU sampling inputs of cpusys / cpuidle.
pub struct CpuInputs {
    pub factory: SamplerFactory,
    pub kernel: Arc<dyn StackSymbolizer>,
    pub user: Arc<dyn UserStackResolver>,
    pub cpusys: CpusysConfig,
    pub cpuidle: CpuidleConfig,
}

/// IO tracing inputs of iotracing.
pub struct IoInputs {
    pub factory: ProbeFactory,
    pub resolver: Arc<dyn IoResolver>,
    pub symbolizer: Arc<dyn StackSymbolizer>,
    pub config: IotracingRuleConfig,
}

/// Everything the five rules need, built like the rules themselves.
pub struct AutotracingKit {
    pub platform: Arc<dyn Platform>,
    pub cpu: CpuInputs,
    pub dload: DloadConfig,
    pub known_issues: KnownIssues,
    pub memburst: MemburstConfig,
    pub io: IoInputs,
}

impl std::fmt::Debug for AutotracingKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutotracingKit").finish_non_exhaustive()
    }
}

impl AutotracingKit {
    /// Fire `spec.rule` once, on the caller's thread (CPU and IO windows
    /// block for their duration; `cancel` ends them early with an error).
    pub fn run(
        &self,
        spec: &AutotracingRunSpec,
        task_id: Uuid,
        cancel: &AtomicBool,
    ) -> Result<ManualRun, String> {
        let platform = self.platform.as_ref();
        let target = spec.container_id.as_deref();
        let mut run = match spec.rule.as_str() {
            "cpusys" => crate::cpu_profile::rules::run_cpusys_now(
                platform,
                &self.cpu,
                Some(task_id),
                cancel,
            )?,
            "cpuidle" => crate::cpu_profile::rules::run_cpuidle_now(
                platform,
                &self.cpu,
                target,
                Some(task_id),
                cancel,
            )?,
            "dload" => crate::dload::trace_now(platform, &self.dload, &self.known_issues, target)?,
            "memburst" => crate::memburst::snapshot_now(platform, &self.memburst)?,
            "iotracing" => crate::iotracing::rule::trace_now(platform, &self.io, cancel)?,
            other => return Err(format!("unknown rule {other:?}")),
        };
        for record in &mut run.records {
            if let CollectedRecord::Event(event) = record {
                event.task_id = Some(task_id);
                event.body["trigger"] = "manual".into();
            }
        }
        Ok(run)
    }
}

/// Sleep `total` in short steps; `false` when `cancel` was set meanwhile.
pub(crate) fn sleep_unless_cancelled(cancel: &AtomicBool, total: Duration) -> bool {
    let step = Duration::from_millis(100);
    let mut left = total;
    while !left.is_zero() {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let nap = left.min(step);
        std::thread::sleep(nap);
        left -= nap;
    }
    !cancel.load(Ordering::Relaxed)
}

/// The container `id` names: an exact id, else a unique id prefix.
pub(crate) fn find_container<'a>(
    containers: &'a [Container],
    id: &str,
) -> Result<&'a Container, String> {
    if let Some(c) = containers.iter().find(|c| c.id == id) {
        return Ok(c);
    }
    let mut matches = containers.iter().filter(|c| c.id.starts_with(id));
    match (matches.next(), matches.next()) {
        (Some(c), None) => Ok(c),
        (Some(_), Some(_)) => Err(format!("container id prefix {id:?} is ambiguous")),
        (None, _) => Err(format!("no container {id:?} on this node")),
    }
}

/// Short form of a container for summaries: pod (or name) and a 12-char id.
pub(crate) fn describe(c: &Container) -> String {
    let short: String = c.id.chars().take(12).collect();
    match c.pod_name.as_deref().or(c.name.as_deref()) {
        Some(name) => format!("{name} ({short})"),
        None => short,
    }
}

#[cfg(test)]
#[path = "autotracing_run_tests.rs"]
mod tests;
