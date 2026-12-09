//! Managed mode (docs/control-protocol.md): enrollment, the NodeControl
//! session and managed tasks, driving the pure state machines of
//! `node_observe::control` over the `node-control` transport.
//!
//! Runs on its own thread with a small tokio runtime; the collect/export
//! loop stays the single owner of the exporter: task events and profiles
//! come back through [`Managed::drain`] and pass the event gate like every
//! other event (same data plane in standalone and managed mode).
//!
//! Scope of this version: task kinds `tool` (dropwatch / tcpshark /
//! iotracing / perf through `node_observe::tools`) and `profile` (the perf
//! tool's fields without `"tool"`: `duration_secs`, `pid` or
//! `container_id`, `frequency_hz`, `mode`, optional `language`).
//! `autotracing_run` has no executor yet and is not declared, so the
//! control plane never offers it.
//!
//! Config updates (schema v1, agreed with the control plane) are verified
//! (CA signature), validated as overrides of the local config
//! ([`effective_config`]), applied by the collect loop at a tick boundary
//! (the collector set is rebuilt), observed for a grace window and either
//! kept as last-known-good or rolled back. Schema v1, every key optional
//! (an unset key keeps the local env value):
//!
//! ```json
//! {"collectors": {"allow": [..], "deny": [..]},
//!  "dropwatch_filter": "tcp",
//!  "memory_reclaim_blocked_threshold_ns": 900000000,
//!  "profiling": {"oncpu": true, "offcpu": false, "interval_secs": 10,
//!                "frequency_hz": 99, "max_workloads": 32,
//!                "offcpu_min_duration_us": 1000}}
//! ```

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::HostEvent;
use node_control::client::{self, ControlEndpoint};
use node_control::identity::{self, Identity, IdentityStore, LastKnownGood};
use node_control::proto;
use node_control::proto::agent_message::Payload as Up;
use node_control::proto::control_message::Payload as Down;
use node_observe::autotracing_run::{AutotracingKit, AutotracingRunSpec};
use node_observe::collector::CollectedRecord;
use node_observe::control::config::{ConfigAction, ConfigState, ConfigTracker};
use node_observe::control::lease::{
    self, LeaseAction, LeaseKey, LeaseOffer, LeaseTable, RejectReason, TaskKind, TaskResult,
    TaskStatus,
};
use node_observe::control::session::{
    PROTOCOL_VERSION, ProtocolVersion, Session, SessionAction, SessionState,
};
use node_observe::pprof::ProfileUpload;

use crate::config::{AgentConfig, ConfigError};

/// Managed config schema v1 (see the module docs).
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedConfigV1 {
    collectors: Option<CollectorsV1>,
    dropwatch_filter: Option<String>,
    memory_reclaim_blocked_threshold_ns: Option<u64>,
    profiling: Option<ProfilingV1>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorsV1 {
    allow: Option<Vec<String>>,
    deny: Option<Vec<String>>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilingV1 {
    oncpu: Option<bool>,
    offcpu: Option<bool>,
    interval_secs: Option<u64>,
    frequency_hz: Option<u64>,
    max_workloads: Option<u64>,
    offcpu_min_duration_us: Option<u64>,
}

/// The local config with a managed config's keys applied, fully validated
/// (an invalid result is a rejected revision, never a partial apply).
pub fn effective_config(
    base: &AgentConfig,
    managed: &serde_json::Value,
) -> Result<AgentConfig, String> {
    if !managed.is_object() {
        return Err("config must be a JSON object".into());
    }
    let v: ManagedConfigV1 =
        serde_json::from_value(managed.clone()).map_err(|e| format!("config: {e}"))?;
    let mut config = base.clone();
    if let Some(collectors) = v.collectors {
        if let Some(allow) = collectors.allow {
            config.collectors.allow = allow;
        }
        if let Some(deny) = collectors.deny {
            config.collectors.deny = deny;
        }
    }
    let options = &mut config.collector_options;
    if let Some(filter) = v.dropwatch_filter {
        options.dropwatch_filter = filter;
    }
    if let Some(ns) = v.memory_reclaim_blocked_threshold_ns {
        options.memory_reclaim_blocked_threshold_ns = ns;
    }
    if let Some(p) = v.profiling {
        let cpu = &mut options.profiling_cpu;
        if let Some(b) = p.oncpu {
            cpu.oncpu = b;
        }
        if let Some(b) = p.offcpu {
            cpu.offcpu = b;
        }
        if let Some(s) = p.interval_secs {
            cpu.interval = Duration::from_secs(s);
        }
        if let Some(hz) = p.frequency_hz {
            cpu.frequency_hz = hz;
        }
        if let Some(n) = p.max_workloads {
            cpu.max_workloads = usize::try_from(n).unwrap_or(usize::MAX);
        }
        if let Some(us) = p.offcpu_min_duration_us {
            cpu.offcpu_min_duration = Duration::from_micros(us);
        }
    }
    config.validate().map_err(|errors| {
        errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    Ok(config)
}

/// A config the collect loop must switch to at its next tick boundary.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigChange {
    /// The managed revision, or `None` for the local config.
    pub revision: Option<u64>,
    pub config: serde_json::Value,
}

/// Managed-mode settings (`MS_CONTROL_*`); managed mode is off unless an
/// endpoint is configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedSection {
    /// `https://host:5086` (the control plane's single TLS port).
    pub endpoint: Option<String>,
    /// TLS server name when it differs from the endpoint host.
    pub server_name: Option<String>,
    /// File holding the one-time enrollment token (read only to enroll).
    pub enrollment_token_path: Option<PathBuf>,
    /// CA that signs the control plane's certificate, trusted for `Enroll`
    /// (afterwards the enrollment's own CA bundle is used); unset: the
    /// public web PKI roots.
    pub bootstrap_ca_path: Option<PathBuf>,
    /// Managed tasks run at once.
    pub max_running_tasks: u32,
}

impl Default for ManagedSection {
    fn default() -> Self {
        Self {
            endpoint: None,
            server_name: None,
            enrollment_token_path: None,
            bootstrap_ca_path: None,
            max_running_tasks: 2,
        }
    }
}

impl ManagedSection {
    pub(crate) fn apply_env(
        &mut self,
        get: &dyn Fn(&str) -> Option<String>,
        errors: &mut Vec<ConfigError>,
    ) {
        let text = |name: &str| {
            get(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = text("CONTROL_ENDPOINT") {
            self.endpoint = Some(v);
        }
        if let Some(v) = text("CONTROL_SERVER_NAME") {
            self.server_name = Some(v);
        }
        if let Some(v) = text("ENROLLMENT_TOKEN_PATH") {
            self.enrollment_token_path = Some(PathBuf::from(v));
        }
        if let Some(v) = text("CONTROL_CA_PATH") {
            self.bootstrap_ca_path = Some(PathBuf::from(v));
        }
        if let Some(v) = get("MANAGED_MAX_TASKS") {
            match v.trim().parse::<u32>() {
                Ok(n) => self.max_running_tasks = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_MANAGED_MAX_TASKS",
                    format!("not a number: {v:?}"),
                )),
            }
        }
    }

    pub(crate) fn validate(&self, errors: &mut Vec<ConfigError>) {
        let Some(endpoint) = &self.endpoint else {
            return;
        };
        match url::Url::parse(endpoint) {
            Ok(u) if u.scheme() == "https" && u.host_str().is_some() => {}
            _ => errors.push(ConfigError::new(
                "managed.endpoint",
                "MS_CONTROL_ENDPOINT must be an https URL, e.g. https://molesignal.example:5086",
            )),
        }
        if !(1..=16).contains(&self.max_running_tasks) {
            errors.push(ConfigError::new(
                "managed.max_running_tasks",
                "MS_MANAGED_MAX_TASKS must be 1..=16",
            ));
        }
    }

    pub fn enabled(&self) -> bool {
        self.endpoint.is_some()
    }
}

/// Output of managed tasks for the collect/export loop.
pub enum ManagedOutput {
    Event(Box<HostEvent>),
    Profile(Box<ProfileUpload>),
}

/// Collector state reported in heartbeats (filled by the collect loop):
/// `running`, `disabled`, `degraded` or `unsupported`; only `degraded`
/// makes the node health degraded (unsupported hardware is expected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorReport {
    pub name: String,
    pub state: String,
    pub message: String,
}

/// Host identity sent at enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentity {
    pub host_id: String,
    pub host_name: String,
    pub boot_id: String,
}

/// The host resource stamped on task events (resolved per task).
pub type ResourceFn =
    Arc<dyn Fn() -> Result<host_observe::resource::HostResource, String> + Send + Sync>;

/// Handle owned by the collect/export loop.
pub struct Managed {
    outputs: mpsc::Receiver<ManagedOutput>,
    collectors: Arc<Mutex<Vec<CollectorReport>>>,
    desired: Arc<Mutex<Option<ConfigChange>>>,
    apply_failures: Arc<Mutex<Vec<Option<u64>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Managed {
    /// Start managed mode when configured.
    pub fn start(
        section: &ManagedSection,
        state_dir: PathBuf,
        host: HostIdentity,
        resources: ResourceFn,
        autotracing: Arc<AutotracingKit>,
        base: AgentConfig,
    ) -> Option<Self> {
        let endpoint = ControlEndpoint {
            url: section.endpoint.clone()?,
            server_name: section.server_name.clone(),
        };
        let (out_tx, outputs) = mpsc::channel();
        let collectors = Arc::new(Mutex::new(Vec::new()));
        let desired = Arc::new(Mutex::new(None));
        let apply_failures = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = Context {
            endpoint,
            token_path: section.enrollment_token_path.clone(),
            bootstrap_ca_path: section.bootstrap_ca_path.clone(),
            max_running: section.max_running_tasks.max(1),
            store: IdentityStore::new(&state_dir),
            host,
            resources,
            autotracing,
            outputs: out_tx,
            collectors: collectors.clone(),
            desired: desired.clone(),
            apply_failures: apply_failures.clone(),
            base,
            stop: stop.clone(),
        };
        let thread = std::thread::Builder::new()
            .name("managed-control".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(error = %e, "managed mode: cannot start its runtime");
                        return;
                    }
                };
                runtime.block_on(control_loop(ctx));
            })
            .map_err(|e| tracing::error!(error = %e, "managed mode: cannot start its thread"))
            .ok()?;
        Some(Self {
            outputs,
            collectors,
            desired,
            apply_failures,
            stop,
            thread: Some(thread),
        })
    }

    /// Task events and profiles produced since the last call.
    pub fn drain(&self) -> (Vec<HostEvent>, Vec<ProfileUpload>) {
        let mut events = Vec::new();
        let mut profiles = Vec::new();
        while let Ok(output) = self.outputs.try_recv() {
            match output {
                ManagedOutput::Event(e) => events.push(*e),
                ManagedOutput::Profile(p) => profiles.push(*p),
            }
        }
        (events, profiles)
    }

    /// A config to switch to at this tick boundary, if one is due.
    pub fn take_config_change(&self) -> Option<ConfigChange> {
        self.desired.lock().ok()?.take()
    }

    /// The collect loop could not apply a change (its revision rolls back).
    pub fn report_apply_failure(&self, revision: Option<u64>) {
        if let Ok(mut failures) = self.apply_failures.lock() {
            failures.push(revision);
        }
    }

    /// Latest collector states, for the next heartbeat.
    pub fn report_collectors(&self, reports: Vec<CollectorReport>) {
        if let Ok(mut current) = self.collectors.lock() {
            *current = reports;
        }
    }

    /// Stop the control thread (running tasks are cancelled).
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Context {
    endpoint: ControlEndpoint,
    token_path: Option<PathBuf>,
    bootstrap_ca_path: Option<PathBuf>,
    max_running: u32,
    store: IdentityStore,
    host: HostIdentity,
    resources: ResourceFn,
    /// What `autotracing_run` tasks fire.
    autotracing: Arc<AutotracingKit>,
    outputs: mpsc::Sender<ManagedOutput>,
    collectors: Arc<Mutex<Vec<CollectorReport>>>,
    desired: Arc<Mutex<Option<ConfigChange>>>,
    apply_failures: Arc<Mutex<Vec<Option<u64>>>>,
    /// The local (env) config managed overrides apply to.
    base: AgentConfig,
    stop: Arc<AtomicBool>,
}

/// What the agent declares (only kinds it can run).
const TASK_KINDS: [TaskKind; 3] = [TaskKind::Tool, TaskKind::Profile, TaskKind::AutotracingRun];
const TICK: Duration = Duration::from_secs(1);

fn wall_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Jitter in [-1, 1] for reconnect backoff (no RNG dependency needed).
fn jitter() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos % 2001) / 1000.0 - 1.0
}

fn capabilities(max_running: u32) -> proto::Capabilities {
    proto::Capabilities {
        task_kinds: TASK_KINDS.iter().map(|k| k.as_str().to_string()).collect(),
        features: Vec::new(),
        max_running_tasks: max_running,
    }
}

fn read_text(path: &PathBuf) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("{}: {e}", path.display()))
}

async fn sleep_or_stop(stop: &AtomicBool, total: Duration) {
    let deadline = Instant::now() + total;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(TICK.min(deadline.saturating_duration_since(Instant::now()))).await;
    }
}

/// Enroll with the one-time token: fresh key, CSR, persisted identity.
async fn enroll(ctx: &Context) -> Result<Identity, String> {
    let token_path = ctx
        .token_path
        .as_ref()
        .ok_or("not enrolled and MS_ENROLLMENT_TOKEN_PATH is not set")?;
    let token = read_text(token_path)?;
    let bootstrap_ca = match &ctx.bootstrap_ca_path {
        Some(path) => Some(read_text(path)?),
        None => None,
    };
    let (key_pem, csr_pem) = identity::generate_key_and_csr().map_err(|e| e.to_string())?;
    let response = client::enroll(
        &ctx.endpoint,
        bootstrap_ca.as_deref(),
        proto::EnrollRequest {
            enrollment_token: token,
            csr_pem,
            host_id: ctx.host.host_id.clone(),
            boot_id: ctx.host.boot_id.clone(),
            agent_version: node_platform::AGENT_VERSION.to_string(),
            protocol_version: format!("{}.{}", PROTOCOL_VERSION.major, PROTOCOL_VERSION.minor),
            capabilities: Some(capabilities(ctx.max_running)),
            hostname: ctx.host.host_name.clone(),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let (not_before, not_after) =
        identity::certificate_validity(&response.certificate_pem).map_err(|e| e.to_string())?;
    let identity = Identity {
        node_id: response.node_id,
        key_pem,
        cert_pem: response.certificate_pem,
        ca_pem: response.ca_bundle_pem,
        not_before,
        not_after,
    };
    ctx.store.save(&identity).map_err(|e| e.to_string())?;
    Ok(identity)
}

async fn control_loop(ctx: Context) {
    let mut identity = match ctx.store.load() {
        Ok(identity) => identity,
        Err(e) => {
            tracing::error!(error = %e, "managed mode: cannot read the node identity; staying standalone");
            return;
        }
    };
    let lkg = ctx.store.load_last_known_good().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "managed mode: ignoring an unreadable last-known-good config");
        None
    });
    let mut state = State {
        session: Session::new(
            identity
                .as_ref()
                .map(|i| (i.node_id.clone(), i.not_before, i.not_after)),
        ),
        config: ConfigTracker::new(lkg.as_ref().map(|l| l.revision)),
        leases: LeaseTable::new(TASK_KINDS, ctx.max_running as usize),
        pending_configs: HashMap::new(),
        tasks: HashMap::new(),
        heartbeat_interval: Duration::from_secs(30),
        started: Instant::now(),
        grace_revision: None,
        degraded_before: 0,
    };
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<TaskResult>();
    let mut enroll_attempts = 0u32;

    while !ctx.stop.load(Ordering::SeqCst) {
        match state.session.state().clone() {
            SessionState::Unenrolled => match enroll(&ctx).await {
                Ok(new) => {
                    tracing::info!(node_id = %new.node_id, "managed mode: enrolled");
                    state
                        .session
                        .on_enrolled(new.node_id.clone(), new.not_before, new.not_after);
                    identity = Some(new);
                    enroll_attempts = 0;
                }
                Err(e) => {
                    let after =
                        node_observe::control::session::reconnect_delay(enroll_attempts, jitter());
                    enroll_attempts = enroll_attempts.saturating_add(1);
                    tracing::warn!(error = %e, retry_in_secs = after.as_secs(), "managed mode: enrollment failed");
                    sleep_or_stop(&ctx.stop, after).await;
                }
            },
            SessionState::Enrolled => {
                let Some(current) = identity.clone() else {
                    return;
                };
                let outcome = run_session(&ctx, &mut state, &current, &done_tx, &mut done_rx).await;
                match outcome {
                    SessionEnd::Revoked => {
                        if let Err(e) = ctx.store.wipe() {
                            tracing::error!(error = %e, "managed mode: cannot delete the revoked identity");
                        }
                        tracing::warn!(
                            "managed mode: node revoked; identity deleted, re-enrollment required"
                        );
                        return;
                    }
                    SessionEnd::Rotated(new) => identity = Some(new),
                    SessionEnd::Incompatible | SessionEnd::Stopped => {}
                    SessionEnd::Disconnected(reason) => {
                        if let Some(SessionAction::Reconnect { after }) =
                            state.session.on_disconnect(jitter())
                        {
                            tracing::warn!(reason = %reason, retry_in_secs = after.as_secs(), "managed mode: control session lost");
                            sleep_or_stop(&ctx.stop, after).await;
                        }
                    }
                }
            }
            SessionState::Incompatible { server } => {
                tracing::error!(
                    server = %format!("{}.{}", server.major, server.minor),
                    agent = %format!("{}.{}", PROTOCOL_VERSION.major, PROTOCOL_VERSION.minor),
                    "managed mode: the control plane speaks another protocol major version; running standalone"
                );
                return;
            }
            SessionState::Expired => {
                tracing::error!(
                    "managed mode: the node certificate expired without a rotation; running standalone until re-enrolled"
                );
                return;
            }
            SessionState::Revoked => return,
            SessionState::Connected | SessionState::Draining { .. } => {
                // A session never outlives run_session.
                let _ = state.session.on_disconnect(jitter());
            }
        }
    }
    for task in state.tasks.values() {
        task.cancel.store(true, Ordering::SeqCst);
    }
}

struct RunningTask {
    cancel: Arc<AtomicBool>,
    /// Local monotonic deadline (the task never runs past it).
    deadline: Duration,
}

struct State {
    session: Session,
    config: ConfigTracker,
    leases: LeaseTable,
    /// Configs applied but not yet last-known-good, by revision.
    pending_configs: HashMap<u64, serde_json::Value>,
    tasks: HashMap<LeaseKey, RunningTask>,
    heartbeat_interval: Duration,
    started: Instant,
    /// The revision in its grace window and the degraded collectors before it.
    grace_revision: Option<u64>,
    degraded_before: usize,
}

impl State {
    fn now(&self) -> Duration {
        self.started.elapsed()
    }
}

enum SessionEnd {
    Disconnected(String),
    Revoked,
    Rotated(Identity),
    Incompatible,
    Stopped,
}

fn key_proto(key: &LeaseKey) -> proto::LeaseKey {
    proto::LeaseKey {
        task_id: key.task_id.clone(),
        attempt: key.attempt,
    }
}

fn result_proto(result: &TaskResult) -> proto::TaskResult {
    proto::TaskResult {
        result_id: result.result_id(),
        task_id: result.key.task_id.clone(),
        attempt: result.key.attempt,
        status: match result.status {
            TaskStatus::Succeeded => proto::TaskStatus::Succeeded,
            TaskStatus::Failed => proto::TaskStatus::Failed,
            TaskStatus::Cancelled => proto::TaskStatus::Cancelled,
            TaskStatus::LeaseExpired => proto::TaskStatus::LeaseExpired,
        } as i32,
        summary: result.summary.clone(),
        artifact_refs: result.artifact_refs.clone(),
    }
}

/// Validate a managed config against schema v1 and the local config.
fn validate_config(raw: &[u8], base: &AgentConfig) -> Result<serde_json::Value, String> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("config is not JSON: {e}"))?;
    effective_config(base, &value)?;
    Ok(value)
}

fn degraded_count(ctx: &Context) -> usize {
    ctx.collectors
        .lock()
        .map(|c| c.iter().filter(|c| c.state == "degraded").count())
        .unwrap_or(0)
}

async fn run_session(
    ctx: &Context,
    state: &mut State,
    identity: &Identity,
    done_tx: &tokio::sync::mpsc::UnboundedSender<TaskResult>,
    done_rx: &mut tokio::sync::mpsc::UnboundedReceiver<TaskResult>,
) -> SessionEnd {
    let (tx, rx) = tokio::sync::mpsc::channel::<proto::AgentMessage>(64);
    let send = |payload: Up| {
        let tx = tx.clone();
        async move {
            tx.send(proto::AgentMessage {
                payload: Some(payload),
            })
            .await
            .is_ok()
        }
    };
    let reconciliation = state.leases.reconciliation();
    let hello = Up::Hello(proto::Hello {
        node_id: identity.node_id.clone(),
        protocol_version: format!("{}.{}", PROTOCOL_VERSION.major, PROTOCOL_VERSION.minor),
        agent_version: node_platform::AGENT_VERSION.to_string(),
        capabilities: Some(capabilities(ctx.max_running)),
        applied_config_revision: state.config.applied_revision().unwrap_or(0),
        active_leases: reconciliation.active_leases.iter().map(key_proto).collect(),
        pending_results: reconciliation.pending_results,
    });
    if !send(hello).await {
        return SessionEnd::Disconnected("session channel closed".into());
    }
    let mut inbound = match client::open_session(&ctx.endpoint, identity, rx).await {
        Ok(stream) => stream,
        Err(e) if e.is_unsupported_protocol() => return unsupported(state, &e),
        Err(e) => return SessionEnd::Disconnected(e.to_string()),
    };

    // The first server message must be Welcome.
    let welcome = match inbound.message().await {
        Ok(Some(proto::ControlMessage {
            payload: Some(Down::Welcome(w)),
        })) => w,
        Ok(_) => return SessionEnd::Disconnected("session did not start with Welcome".into()),
        Err(status) => return SessionEnd::Disconnected(status.to_string()),
    };
    let server = ProtocolVersion::parse(&welcome.protocol_version)
        .unwrap_or(ProtocolVersion { major: 0, minor: 0 });
    state.heartbeat_interval =
        Duration::from_secs(welcome.heartbeat_interval_seconds.max(1).into());
    state
        .session
        .on_welcome(server, state.heartbeat_interval, state.now());
    if matches!(state.session.state(), SessionState::Incompatible { .. }) {
        return SessionEnd::Incompatible;
    }
    if node_observe::control::session::clock_skew_exceeded(welcome.server_time, wall_secs()) {
        tracing::warn!(
            server_time = welcome.server_time,
            local_time = wall_secs(),
            "managed mode: clock skew to the control plane exceeds 60 s"
        );
    }
    tracing::info!(node_id = %identity.node_id, "managed mode: control session established");
    for result in state.leases.pending_results() {
        if !send(Up::TaskResult(result_proto(&result))).await {
            return SessionEnd::Disconnected("session channel closed".into());
        }
    }

    let mut ticker = tokio::time::interval(TICK);
    loop {
        if ctx.stop.load(Ordering::SeqCst) {
            return SessionEnd::Stopped;
        }
        let mut lease_actions = Vec::new();
        let mut config_actions = Vec::new();
        let mut session_actions = Vec::new();
        tokio::select! {
            message = inbound.message() => {
                let message = match message {
                    Ok(Some(m)) => m,
                    Ok(None) => return SessionEnd::Disconnected("control plane closed the session".into()),
                    Err(status) if status.code() == tonic::Code::FailedPrecondition
                        && status.message().starts_with("UNSUPPORTED_PROTOCOL") =>
                    {
                        return unsupported(state, &node_control::ControlError::from(status));
                    }
                    Err(status) => return SessionEnd::Disconnected(status.to_string()),
                };
                let now = state.now();
                match message.payload {
                    Some(Down::HeartbeatAck(ack)) => {
                        state.session.on_heartbeat_ack(now);
                        for renewal in ack.lease_renewals {
                            let key = LeaseKey::new(renewal.task_id, renewal.attempt);
                            let expires = lease::local_expiry(now, ack.server_time, renewal.lease_expires_at);
                            state.leases.on_renewal(&key, expires);
                        }
                    }
                    Some(Down::ConfigUpdate(update)) => {
                        let validation = node_control::verify::verify_config(
                            &identity.ca_pem, update.revision, &update.config, &update.signature,
                        )
                        .and_then(|()| validate_config(&update.config, &ctx.base));
                        let outcome = match validation {
                            Ok(value) => {
                                state.pending_configs.insert(update.revision, value);
                                Ok(())
                            }
                            Err(reason) => Err(reason),
                        };
                        config_actions = state.config.on_update(
                            update.revision, outcome, now, state.heartbeat_interval * 2,
                        );
                    }
                    Some(Down::LeaseOffer(offer)) => {
                        let key = LeaseKey::new(offer.task_id.clone(), offer.attempt);
                        let expires = lease::local_expiry(now, offer.server_time, offer.lease_expires_at);
                        let deadline = lease::local_expiry(now, offer.server_time, offer.deadline);
                        lease_actions = state.leases.on_offer(
                            LeaseOffer { key: key.clone(), kind: offer.kind.clone(), expires },
                            now,
                            state.session.accepts_leases(),
                        );
                        for action in &lease_actions {
                            if let LeaseAction::Start { key, kind } = action {
                                let cancel = Arc::new(AtomicBool::new(false));
                                state.tasks.insert(key.clone(), RunningTask { cancel: cancel.clone(), deadline });
                                start_task(ctx, key.clone(), *kind, offer.spec.clone(), cancel, done_tx.clone());
                            }
                        }
                    }
                    Some(Down::LeaseCancel(cancel)) => {
                        lease_actions = state.leases.on_cancel(&LeaseKey::new(cancel.task_id, cancel.attempt));
                    }
                    Some(Down::ResultAck(ack)) => state.leases.on_result_ack(&ack.result_id),
                    Some(Down::Drain(drain)) => {
                        let deadline = lease::local_expiry(now, wall_secs(), drain.deadline);
                        state.session.on_drain(deadline);
                        tracing::info!("managed mode: draining (no new tasks)");
                    }
                    Some(Down::Revoke(revoke)) => {
                        tracing::warn!(reason = %revoke.reason, "managed mode: revoked by the control plane");
                        let _ = state.session.on_revoke();
                        for action in state.leases.revoke() {
                            if let LeaseAction::Stop(key) = action
                                && let Some(task) = state.tasks.remove(&key)
                            {
                                task.cancel.store(true, Ordering::SeqCst);
                            }
                        }
                        return SessionEnd::Revoked;
                    }
                    Some(Down::Welcome(_)) | None => {}
                }
            }
            Some(result) = done_rx.recv() => {
                state.tasks.remove(&result.key);
                lease_actions = state.leases.on_finished(result);
            }
            _ = ticker.tick() => {
                let now = state.now();
                // Deadlines bound a task whatever its renewals.
                for task in state.tasks.values() {
                    if now >= task.deadline {
                        task.cancel.store(true, Ordering::SeqCst);
                    }
                }
                session_actions = state.session.poll(now, wall_secs(), state.leases.idle(), jitter());
                lease_actions = state.leases.poll(now);
                // Healthy: the collect loop applied the revision and no more
                // collectors are degraded than before it.
                let failed = ctx
                    .apply_failures
                    .lock()
                    .map(|mut f| std::mem::take(&mut *f))
                    .unwrap_or_default();
                let healthy = !failed.iter().any(|r| r.is_some() && *r == state.grace_revision)
                    && degraded_count(ctx) <= state.degraded_before;
                config_actions = state.config.poll(now, healthy);
            }
        }

        for action in lease_actions {
            let payload = match action {
                LeaseAction::Accept(key) => Some(Up::LeaseAccept(proto::LeaseAccept {
                    task_id: key.task_id,
                    attempt: key.attempt,
                })),
                LeaseAction::Reject { key, reason } => Some(Up::LeaseReject(proto::LeaseReject {
                    task_id: key.task_id,
                    attempt: key.attempt,
                    reason: match reason {
                        RejectReason::UnsupportedKind => proto::RejectReason::UnsupportedKind,
                        RejectReason::Quota => proto::RejectReason::Quota,
                        RejectReason::Draining => proto::RejectReason::Draining,
                        RejectReason::Expired => proto::RejectReason::Expired,
                    } as i32,
                })),
                LeaseAction::Start { .. } => None,
                LeaseAction::Stop(key) => {
                    if let Some(task) = state.tasks.get(&key) {
                        task.cancel.store(true, Ordering::SeqCst);
                    }
                    None
                }
                LeaseAction::SendResult(result) => Some(Up::TaskResult(result_proto(&result))),
            };
            if let Some(payload) = payload
                && !send(payload).await
            {
                return SessionEnd::Disconnected("session channel closed".into());
            }
        }
        for action in config_actions {
            match action {
                ConfigAction::Apply { revision } => {
                    tracing::info!(
                        revision,
                        "managed mode: applying config revision (grace window)"
                    );
                    let config = state
                        .pending_configs
                        .get(&revision)
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    state.grace_revision = Some(revision);
                    state.degraded_before = degraded_count(ctx);
                    if let Ok(mut desired) = ctx.desired.lock() {
                        *desired = Some(ConfigChange {
                            revision: Some(revision),
                            config,
                        });
                    }
                }
                ConfigAction::Revert { to } => {
                    tracing::warn!(to = ?to, "managed mode: config rolled back");
                    let lkg = ctx.store.load_last_known_good().ok().flatten();
                    let config = match (to, lkg) {
                        (Some(revision), Some(lkg)) if lkg.revision == revision => lkg.config,
                        _ => serde_json::json!({}),
                    };
                    state.grace_revision = None;
                    if let Ok(mut desired) = ctx.desired.lock() {
                        *desired = Some(ConfigChange {
                            revision: to,
                            config,
                        });
                    }
                }
                ConfigAction::PersistLastKnownGood { revision } => {
                    let config = state
                        .pending_configs
                        .remove(&revision)
                        .unwrap_or_else(|| serde_json::json!({}));
                    state.pending_configs.retain(|r, _| *r > revision);
                    if let Err(e) = ctx
                        .store
                        .save_last_known_good(&LastKnownGood { revision, config })
                    {
                        tracing::warn!(error = %e, "managed mode: cannot persist the last-known-good config");
                    }
                }
                ConfigAction::Report(status) => {
                    let payload = Up::ConfigStatus(proto::ConfigStatus {
                        revision: status.revision,
                        state: match status.state {
                            ConfigState::Applied => proto::ConfigState::Applied,
                            ConfigState::Rejected => proto::ConfigState::Rejected,
                            ConfigState::RolledBack => proto::ConfigState::RolledBack,
                        } as i32,
                        reason: status.reason.unwrap_or_default(),
                    });
                    if !send(payload).await {
                        return SessionEnd::Disconnected("session channel closed".into());
                    }
                }
            }
        }
        for action in session_actions {
            match action {
                SessionAction::SendHeartbeat { seq } => {
                    let collectors = ctx.collectors.lock().map(|c| c.clone()).unwrap_or_default();
                    let degraded: Vec<String> = collectors
                        .iter()
                        .filter(|c| c.state == "degraded")
                        .map(|c| format!("{}: {}", c.name, c.message))
                        .collect();
                    let heartbeat = Up::Heartbeat(proto::Heartbeat {
                        seq,
                        applied_config_revision: state.config.applied_revision().unwrap_or(0),
                        health: Some(proto::Health {
                            state: if degraded.is_empty() {
                                proto::HealthState::Healthy
                            } else {
                                proto::HealthState::Degraded
                            } as i32,
                            messages: degraded,
                        }),
                        collector_states: collectors
                            .into_iter()
                            .map(|c| proto::CollectorState {
                                name: c.name,
                                state: c.state,
                                message: c.message,
                            })
                            .collect(),
                        active_leases: state
                            .leases
                            .reconciliation()
                            .active_leases
                            .iter()
                            .map(key_proto)
                            .collect(),
                    });
                    if !send(heartbeat).await {
                        return SessionEnd::Disconnected("session channel closed".into());
                    }
                }
                SessionAction::Reconnect { .. } => {
                    return SessionEnd::Disconnected("heartbeats unacknowledged".into());
                }
                SessionAction::RotateCertificate => match rotate(ctx, identity).await {
                    Ok(new) => {
                        state.session.on_rotated(new.not_before, new.not_after);
                        tracing::info!("managed mode: certificate rotated; reconnecting with it");
                        return SessionEnd::Rotated(new);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "managed mode: certificate rotation failed; retrying later")
                    }
                },
                SessionAction::SendDrained => {
                    for action in state.leases.stop_running() {
                        if let LeaseAction::Stop(key) = action
                            && let Some(task) = state.tasks.get(&key)
                        {
                            task.cancel.store(true, Ordering::SeqCst);
                        }
                    }
                    if !send(Up::Drained(proto::Drained {})).await {
                        return SessionEnd::Disconnected("session channel closed".into());
                    }
                }
                SessionAction::WipeIdentity => return SessionEnd::Revoked,
            }
        }
    }
}

fn unsupported(state: &mut State, error: &node_control::ControlError) -> SessionEnd {
    tracing::error!(error = %error, "managed mode: protocol version rejected by the control plane");
    state.session.on_welcome(
        ProtocolVersion {
            major: PROTOCOL_VERSION.major + 1,
            minor: 0,
        },
        Duration::from_secs(30),
        state.now(),
    );
    SessionEnd::Incompatible
}

async fn rotate(ctx: &Context, identity: &Identity) -> Result<Identity, String> {
    let csr = identity::csr_for_key(&identity.key_pem).map_err(|e| e.to_string())?;
    let response = client::rotate_certificate(&ctx.endpoint, identity, csr)
        .await
        .map_err(|e| e.to_string())?;
    let (not_before, not_after) =
        identity::certificate_validity(&response.certificate_pem).map_err(|e| e.to_string())?;
    let new = Identity {
        cert_pem: response.certificate_pem,
        ca_pem: if response.ca_bundle_pem.is_empty() {
            identity.ca_pem.clone()
        } else {
            response.ca_bundle_pem
        },
        not_before,
        not_after,
        ..identity.clone()
    };
    ctx.store.save(&new).map_err(|e| e.to_string())?;
    Ok(new)
}

/// Run one managed task on its own thread; its result comes back on `done`.
fn start_task(
    ctx: &Context,
    key: LeaseKey,
    kind: TaskKind,
    spec: Vec<u8>,
    cancel: Arc<AtomicBool>,
    done: tokio::sync::mpsc::UnboundedSender<TaskResult>,
) {
    let resources = ctx.resources.clone();
    let autotracing = ctx.autotracing.clone();
    let outputs = ctx.outputs.clone();
    let thread_key = key.clone();
    let spawned = std::thread::Builder::new()
        .name("managed-task".into())
        .spawn(move || {
            let result = match kind {
                TaskKind::AutotracingRun => {
                    run_autotracing_task(&thread_key, &spec, &cancel, &autotracing, &outputs)
                }
                TaskKind::Tool | TaskKind::Profile => {
                    run_tool_task(&thread_key, kind, &spec, cancel, &resources, outputs)
                }
            };
            let _ = done.send(result);
        });
    if let Err(e) = spawned {
        tracing::error!(error = %e, "managed mode: cannot start a task thread");
    }
}

fn failed(key: &LeaseKey, summary: String) -> TaskResult {
    TaskResult {
        key: key.clone(),
        status: TaskStatus::Failed,
        summary,
        artifact_refs: Vec::new(),
    }
}

fn run_tool_task(
    key: &LeaseKey,
    kind: TaskKind,
    spec: &[u8],
    cancel: Arc<AtomicBool>,
    resources: &ResourceFn,
    outputs: mpsc::Sender<ManagedOutput>,
) -> TaskResult {
    let Ok(task_id) = uuid::Uuid::parse_str(&key.task_id) else {
        return failed(key, "task_id is not a UUID".into());
    };
    let mut value: serde_json::Value = match serde_json::from_slice(spec) {
        Ok(v) => v,
        Err(e) => return failed(key, format!("tool spec is not JSON: {e}")),
    };
    match kind {
        TaskKind::Tool => {}
        // A profile task is a perf run: the perf tool's fields without
        // `"tool"`.
        TaskKind::Profile => match value.as_object_mut() {
            Some(obj) if !obj.contains_key("tool") => {
                obj.insert("tool".into(), serde_json::Value::from("perf"));
            }
            Some(_) => return failed(key, "profile spec must not name a tool".into()),
            None => return failed(key, "profile spec must be a JSON object".into()),
        },
        TaskKind::AutotracingRun => {
            return failed(
                key,
                format!("task kind {} is not a tool run", kind.as_str()),
            );
        }
    }
    let spec = match node_observe::tools::ToolSpec::from_json(&value) {
        Ok(s) => s,
        Err(e) => return failed(key, format!("tool spec: {e}")),
    };
    let filter = match spec.validate(true) {
        Ok(f) => f,
        Err(e) => return failed(key, format!("tool spec: {e}")),
    };
    let resource = match resources() {
        Ok(r) => r,
        Err(e) => return failed(key, format!("host resource: {e}")),
    };
    let mut engine = match node_observe::tools::open_engine(&spec, filter) {
        Ok(engine) => engine,
        Err(e) => return failed(key, format!("tool start: {e}")),
    };
    let event_out = outputs.clone();
    let mut emit = move |event: HostEvent| {
        let _ = event_out.send(ManagedOutput::Event(Box::new(event)));
    };
    let mut emit_profile = move |profile: ProfileUpload| {
        let _ = outputs.send(ManagedOutput::Profile(Box::new(profile)));
    };
    let mut sink = node_observe::tools::EventSink::new(task_id, resource, None, &mut emit)
        .with_profiles(&mut emit_profile);
    node_observe::tools::run_task(
        key,
        &spec,
        engine.as_mut(),
        &mut sink,
        cancel,
        node_observe::tools::RunOptions::default(),
    )
}

/// An `autotracing_run` task: fire one AutoTracing rule now (no threshold,
/// no cooldown); its event (and profile) carry the task id.
fn run_autotracing_task(
    key: &LeaseKey,
    spec: &[u8],
    cancel: &AtomicBool,
    kit: &AutotracingKit,
    outputs: &mpsc::Sender<ManagedOutput>,
) -> TaskResult {
    let Ok(task_id) = uuid::Uuid::parse_str(&key.task_id) else {
        return failed(key, "task_id is not a UUID".into());
    };
    let spec = match AutotracingRunSpec::from_json(spec) {
        Ok(s) => s,
        Err(e) => return failed(key, e),
    };
    let run = match kit.run(&spec, task_id, cancel) {
        Ok(run) => run,
        Err(_) if cancel.load(Ordering::SeqCst) => {
            return TaskResult {
                key: key.clone(),
                status: TaskStatus::Cancelled,
                summary: format!("{}: cancelled", spec.rule),
                artifact_refs: Vec::new(),
            };
        }
        Err(e) => return failed(key, format!("{}: {e}", spec.rule)),
    };
    let mut artifact_refs = Vec::new();
    for record in run.records {
        match record {
            CollectedRecord::Event(event) => {
                let _ = outputs.send(ManagedOutput::Event(Box::new(event)));
            }
            CollectedRecord::Profile(upload) => {
                artifact_refs.push(format!(
                    "pprof:sha256:{}",
                    upload.artifact.artifact.checksum_sha256
                ));
                let _ = outputs.send(ManagedOutput::Profile(upload));
            }
            CollectedRecord::Metric(_) => {}
        }
    }
    TaskResult {
        key: key.clone(),
        status: TaskStatus::Succeeded,
        summary: run.summary,
        artifact_refs,
    }
}

#[cfg(test)]
#[path = "managed_tests.rs"]
mod tests;
