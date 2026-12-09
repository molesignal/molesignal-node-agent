//! Subcommand implementations.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail};
use host_observe::capability::CapabilityManifest;
use node_observe::{CollectedRecord, CollectorId, CollectorRegistry, LoadavgCollector};
use node_platform::Platform;
use otlp_exporter::{
    Exporter, OtlpExporter, RetryPolicy, wal::DiskFullPolicy as WalDiskFullPolicy,
};

use crate::config::{AgentConfig, ConfigError, DiskFullPolicy, redact_endpoint};
use crate::{doctor, health, shutdown, telemetry};

/// Collection tick interval (configurable later; loadavg is a slow signal).
const TICK_INTERVAL: Duration = Duration::from_secs(15);

/// Default dropwatch event budget (events/s), enforced in BPF before the perf
/// buffer (the userspace event gate applies the same budget again).
#[cfg(target_os = "linux")]
const DROPWATCH_MAX_EVENTS_PER_SECOND: u64 = 100;

/// Run the collection main loop: token + exporter
/// (gRPC primary, HTTP fallback, bounded WAL), collector registry
/// (loadavg always, oom when the probe attaches), 15s collect/export
/// cycle, startup WAL replay and bounded drain on SIGTERM/SIGINT.
pub fn run() -> Result<(), anyhow::Error> {
    let config = AgentConfig::load().map_err(config_errors_to_anyhow)?;
    telemetry::init(&config.agent.log_format, &config.agent.log_level)?;
    let _span = telemetry::root_span().entered();

    // --- exporter: bearer token from file, gRPC + HTTP fallback + WAL ---
    let token = std::fs::read_to_string(config.export.token_path.as_path())
        .map_err(|e| anyhow!("cannot read token file: {e}"))?;
    let mut token = token.trim().to_string();

    let spool_dir = if config.spool.dir.as_os_str().is_empty() {
        config.agent.state_dir.join("spool")
    } else {
        config.spool.dir.clone()
    };
    let wal_policy = match config.spool.disk_full_policy {
        DiskFullPolicy::DropWithHealthEvent => WalDiskFullPolicy::DropWithHealthEvent,
        DiskFullPolicy::Reject => WalDiskFullPolicy::Reject,
    };
    let wal = otlp_exporter::wal::Wal::open(&spool_dir, config.spool.quota_bytes, wal_policy)
        .map_err(|e| anyhow!("cannot open WAL at {}: {e}", spool_dir.display()))?;

    let retry = RetryPolicy {
        initial_backoff_ms: config.export.retry_initial_backoff_ms,
        max_backoff_ms: config.export.retry_max_backoff_ms,
        max_attempts: config.export.retry_max_attempts,
        timeout_ms: config.export.timeout_ms,
    };
    let mut exporter = OtlpExporter::connect(
        &config.export.endpoint,
        config.export.http_endpoint.as_deref(),
        token.clone(),
        config.export.stream_name.clone(),
        config.export.events_stream_name.clone(),
        config.export.batch_max_records as usize,
        retry,
    )
    .map_err(|e| anyhow!("exporter setup failed: {e}"))?
    .with_wal(wal);

    // Startup replay: push everything the previous run left unacked.
    match exporter.replay_pending() {
        Ok(n) if n > 0 => tracing::info!(batches = n, "replayed pending WAL batches"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "WAL replay failed; batches stay pending"),
    }

    // Managed mode starts from its last-known-good config (overrides of the
    // local one) so a restart while disconnected keeps the managed setup.
    let startup_config = if config.managed.enabled() {
        let store = node_control::identity::IdentityStore::new(&config.agent.state_dir);
        match store.load_last_known_good() {
            Ok(Some(lkg)) => match crate::managed::effective_config(&config, &lkg.config) {
                Ok(effective) => {
                    tracing::info!(
                        revision = lkg.revision,
                        "managed mode: starting with the last-known-good config"
                    );
                    effective
                }
                Err(e) => {
                    tracing::warn!(error = %e, "managed mode: ignoring an invalid last-known-good config");
                    config.clone()
                }
            },
            Ok(None) => config.clone(),
            Err(e) => {
                tracing::warn!(error = %e, "managed mode: cannot read the last-known-good config");
                config.clone()
            }
        }
    } else {
        config.clone()
    };
    let (mut platform, mut registry) = build_registry(&startup_config);

    // Managed mode (MS_CONTROL_ENDPOINT): enrollment, control session and
    // managed tasks; task output joins this loop's data plane below.
    let managed = if config.managed.enabled() {
        let resource = platform
            .host_resource()
            .map_err(|e| anyhow!("managed mode needs the host identity: {e}"))?;
        let host = crate::managed::HostIdentity {
            host_id: resource.host_id.clone(),
            host_name: resource.host_name.clone(),
            boot_id: platform.boot_id().ok().flatten().unwrap_or_default(),
        };
        let task_platform = platform.clone();
        crate::managed::Managed::start(
            &config.managed,
            config.agent.state_dir.clone(),
            host,
            Arc::new(move || task_platform.host_resource().map_err(|e| e.to_string())),
            Arc::new(autotracing_kit(platform.clone())),
            config.clone(),
        )
    } else {
        None
    };
    if managed.is_some() {
        tracing::info!("managed mode enabled");
    }

    let mut server = health::HealthServer::start(&config.agent.health_addr)?;
    let watch = shutdown::ShutdownWatch::install()?;
    server.set_ready(true);
    tracing::info!(
        health_addr = %server.addr(),
        endpoint = %redact_endpoint(&config.export.endpoint),
        collectors = registry.len(),
        "agent running; send SIGTERM/SIGINT to stop"
    );

    // Event schema registry (cross-checked against the capability
    // manifest at startup) and the event gate — every collected event passes
    // schema validation, rate limiting, backoff suppression and coalescing
    // before the WAL, so an event storm can never flood the WAL.
    host_observe::verify_builtin_event_schemas()
        .map_err(|e| anyhow!("event schema registry failed verification: {e}"))?;
    let event_gate = node_observe::EventGate::new(
        host_observe::EventSchemaRegistry::load_builtin()
            .map_err(|e| anyhow!("failed to load event schema registry: {e}"))?,
    );
    let spool_drop_schema = host_observe::builtin_spool_drop_schema();

    // --- main collect/export cycle ---
    // Monotonic scheduling: tick_due realigns on a missed tick instead of
    // bursting a backlog, and wait_timeout doubles as the shutdown watch.
    let mut scheduler = node_observe::Scheduler::new(TICK_INTERVAL);
    let mut self_mon = node_observe::SelfMonitoring::new();
    let mut last_dropped = 0u64;
    let mut event_gate = event_gate;
    while !watch.wait_timeout(scheduler.time_until_next(Instant::now())) {
        if !scheduler.tick_due(Instant::now()) {
            self_mon.record_missed_tick();
            continue;
        }
        // Managed config switch at the tick boundary: the old collector set
        // (and its probes) goes first, then the new one is built.
        if let Some(managed) = &managed
            && let Some(change) = managed.take_config_change()
        {
            match crate::managed::effective_config(&config, &change.config) {
                Ok(effective) => {
                    drop(registry);
                    (platform, registry) = build_registry(&effective);
                    tracing::info!(
                        revision = ?change.revision,
                        collectors = registry.len(),
                        "managed config applied; collector set rebuilt"
                    );
                }
                Err(e) => {
                    tracing::warn!(revision = ?change.revision, error = %e, "managed config could not be applied");
                    managed.report_apply_failure(change.revision);
                }
            }
        }
        let mut metrics = Vec::new();
        let mut events = Vec::new();
        let mut profiles = Vec::new();
        for status in registry.statuses() {
            let id = CollectorId::new(status.name.clone());
            let Ok(collector) = registry.get_mut(&id) else {
                continue;
            };
            let started = Instant::now();
            let records = collector.tick();
            self_mon.record_tick(&status.name, started.elapsed(), records.len());
            for record in records {
                match record {
                    CollectedRecord::Metric(m) => metrics.push(m),
                    CollectedRecord::Event(e) => events.push(e),
                    CollectedRecord::Profile(p) => profiles.push(p),
                }
            }
        }
        // Managed tasks: their events pass the same gate, their profiles
        // the same upload; the collector states feed the next heartbeat.
        if let Some(managed) = &managed {
            let (task_events, task_profiles) = managed.drain();
            events.extend(task_events);
            profiles.extend(task_profiles.into_iter().map(Box::new));
            managed.report_collectors(
                registry
                    .statuses()
                    .into_iter()
                    .map(|s| crate::managed::CollectorReport {
                        state: match s.state {
                            host_observe::capability::CapabilityState::Enabled => "running",
                            host_observe::capability::CapabilityState::Disabled => "disabled",
                            host_observe::capability::CapabilityState::Degraded => "degraded",
                            host_observe::capability::CapabilityState::Unsupported => "unsupported",
                        }
                        .to_string(),
                        message: s.reason.clone().unwrap_or_default(),
                        name: s.name,
                    })
                    .collect(),
            );
        }
        // WAL spool drops become a queryable health event (a delta is
        // only reported once), so a full disk is never a silent data loss.
        let dropped = exporter.dropped_batches();
        if dropped > last_dropped {
            let new_drops = dropped - last_dropped;
            last_dropped = dropped;
            if let Ok(resource) = platform.host_resource() {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                events.push(spool_drop_schema.health_event(
                    serde_json::json!({
                        "dropped_batches": new_drops,
                        "total_dropped": dropped,
                    }),
                    now,
                    resource,
                ));
            }
        }
        // Gate every event (schema validation + rate limit + backoff +
        // coalesce), then append the tick's health events (throttle reports,
        // coalesce releases) — health events bypass the gate by design.
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let now_ms = u64::try_from(now_unix / 1_000_000).unwrap_or(0);
        let (mut events, gate_stats) = event_gate.apply(events, now_ms);
        if gate_stats.rejected > 0 || gate_stats.suppressed > 0 {
            tracing::warn!(
                rejected = gate_stats.rejected,
                suppressed = gate_stats.suppressed,
                coalesced = gate_stats.coalesced,
                "event gate dropped or folded events this tick"
            );
        }
        if let Ok(resource) = platform.host_resource() {
            events.extend(event_gate.take_health_events(now_ms, now_unix, resource));
        }
        if let Err(e) = exporter.export_metrics(metrics) {
            tracing::warn!(error = %e, "metric export failed (WAL keeps unacked batches)");
        }
        if let Err(e) = exporter.export_events(events) {
            tracing::warn!(error = %e, "event export failed (WAL keeps unacked batches)");
        }
        // AutoTracing profiles go to the profile intake (not spooled;
        // a failed upload is counted and logged, the event keeps the
        // reference and the flame graph).
        for profile in profiles {
            if let Err(e) = exporter.export_profile(&profile.artifact, &profile.payload) {
                tracing::warn!(
                    error = %e,
                    service = %profile.artifact.service_name,
                    "profile upload failed"
                );
            }
        }

        // Periodic self-monitoring snapshot (every 4 ticks = 60s): low-
        // cardinality collector names only, no org/host/container labels.
        if self_mon.ticks.is_multiple_of(4) {
            let snap = self_mon.snapshot();
            tracing::info!(
                uptime_secs = snap.uptime_secs,
                ticks = snap.ticks,
                missed_ticks = snap.missed_ticks,
                records = snap.records_collected,
                collectors = ?snap.collectors,
                "self-monitoring snapshot"
            );

            // Rotate the bearer token without restarting — re-read the
            // token file and push a change into the shared transport handle.
            if let Ok(new_token) = std::fs::read_to_string(config.export.token_path.as_path()) {
                let new_token = new_token.trim().to_string();
                if new_token != token {
                    exporter.reload_token(new_token.clone());
                    token = new_token;
                    tracing::info!("bearer token reloaded");
                }
            }
        }
    }

    // --- bounded drain ---
    server.set_ready(false);
    tracing::info!(
        shutdown_timeout_ms = config.agent.shutdown_timeout_ms,
        "shutdown signal received; draining"
    );
    let deadline = Instant::now() + Duration::from_millis(config.agent.shutdown_timeout_ms);
    loop {
        if Instant::now() >= deadline {
            tracing::warn!("drain window exhausted; remaining WAL batches replay on next start");
            break;
        }
        match exporter.replay_pending() {
            Ok(0) => break,
            Ok(n) => tracing::info!(batches = n, "drained pending WAL batches"),
            Err(e) => {
                tracing::warn!(error = %e, "drain interrupted; remaining batches replay on next start");
                break;
            }
        }
    }
    if let Some(managed) = managed {
        managed.shutdown();
    }
    // Registry (and its probes) drop here: perf buffers stop reading, then
    // links detach, then maps/FDs close — the RAII order from the BPF spike.
    drop(registry);

    server.stop();
    tracing::info!("shutdown complete");
    Ok(())
}

/// Every enabled collector (allow/deny over the defaults), shared by `run`
/// and `snapshot`. BPF collectors whose probe fails to attach are registered
/// degraded; the agent continues.
/// CPU sampling inputs of cpusys / cpuidle (rules and manual runs).
fn cpu_sampling(
    platform: Arc<dyn node_platform::Platform>,
) -> (
    node_observe::cpu_profile::rules::SamplerFactory,
    Arc<dyn node_observe::softirq_tracing::StackSymbolizer>,
    Arc<dyn node_observe::cpu_profile::UserStackResolver>,
) {
    let factory: node_observe::cpu_profile::rules::SamplerFactory = Arc::new(
        move |options: &node_observe::cpu_profile::CpuProfileOptions| {
            node_observe::cpu_profile::attach_sampler(options, platform.as_ref())
        },
    );
    (
        factory,
        Arc::new(node_observe::softirq_tracing::KsymSymbolizer),
        Arc::new(node_platform::usym::UserSymbolizer::new("/")),
    )
}

/// What managed `autotracing_run` tasks fire: the five rules with the
/// configs and inputs `build_registry` gives them.
pub(crate) fn autotracing_kit(
    platform: Arc<dyn node_platform::Platform>,
) -> node_observe::autotracing_run::AutotracingKit {
    use node_observe::autotracing_run::{AutotracingKit, CpuInputs, IoInputs};
    let (factory, kernel, user) = cpu_sampling(platform.clone());
    AutotracingKit {
        cpu: CpuInputs {
            factory,
            kernel,
            user,
            cpusys: node_observe::cpu_profile::rules::CpusysConfig::default(),
            cpuidle: node_observe::cpu_profile::rules::CpuidleConfig::default(),
        },
        dload: node_observe::DloadConfig::default(),
        known_issues: node_observe::rules::KnownIssues::default(),
        memburst: node_observe::MemburstConfig::default(),
        io: IoInputs {
            factory: Arc::new(node_observe::iotracing::attach_probe),
            resolver: Arc::new(node_observe::iotracing::PlatformResolver(platform.clone())),
            symbolizer: Arc::new(node_observe::softirq_tracing::KsymSymbolizer),
            config: node_observe::iotracing::rule::IotracingRuleConfig::default(),
        },
        platform,
    }
}

pub(crate) fn build_registry(
    config: &AgentConfig,
) -> (Arc<node_platform::LinuxProcfsPlatform>, CollectorRegistry) {
    // --- collectors: allow/deny filtering over the defaults ---
    let enabled = |name: &str| -> bool {
        let denied = config.collectors.deny.iter().any(|d| d == name);
        let allowed =
            config.collectors.allow.is_empty() || config.collectors.allow.iter().any(|a| a == name);
        allowed && !denied
    };

    // Perf ring buffers need RLIMIT_MEMLOCK headroom.
    #[cfg(target_os = "linux")]
    if let Err(e) = node_ebpf::linux::raise_memlock_rlimit() {
        tracing::warn!(
            error = %e,
            "cannot raise RLIMIT_MEMLOCK (needs CAP_SYS_RESOURCE); perf-buffer probes may fail to attach"
        );
    }
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut registry = CollectorRegistry::new();
    if enabled("loadavg") {
        registry
            .register(Box::new(LoadavgCollector::new(platform.clone())))
            .expect("loadavg registration");
    }
    if enabled("cpu_util") {
        registry
            .register(Box::new(node_observe::CpuUtilCollector::new(
                platform.clone(),
            )))
            .expect("cpu_util registration");
    }
    if enabled("cpu_stat") {
        registry
            .register(Box::new(node_observe::CpuStatCollector::new(
                platform.clone(),
            )))
            .expect("cpu_stat registration");
    }
    if enabled("tcp_memory") {
        registry
            .register(Box::new(node_observe::TcpMemoryCollector::new(
                platform.clone(),
            )))
            .expect("tcp_memory registration");
    }
    if enabled("memory_buddyinfo") {
        registry
            .register(Box::new(node_observe::MemoryBuddyinfoCollector::new(
                platform.clone(),
            )))
            .expect("memory_buddyinfo registration");
    }
    use crate::config_options::Pattern::*;
    if enabled("memory_vmstat") {
        registry
            .register(Box::new(
                node_observe::MemoryVmstatCollector::new(platform.clone()).with_key_filters(
                    config
                        .collector_options
                        .value_filter(VmstatIncludedOnHost, Some(VmstatExcludedOnHost)),
                    config
                        .collector_options
                        .value_filter(VmstatIncludedOnContainer, Some(VmstatExcludedOnContainer)),
                ),
            ))
            .expect("memory_vmstat registration");
    }
    if enabled("memory_events") {
        registry
            .register(Box::new(
                node_observe::MemoryEventsCollector::new(platform.clone()).with_key_filter(
                    config
                        .collector_options
                        .value_filter(MemoryEventsIncluded, Some(MemoryEventsExcluded)),
                ),
            ))
            .expect("memory_events registration");
    }
    if enabled("diskio") {
        registry
            .register(Box::new(node_observe::DiskioCollector::new(
                platform.clone(),
            )))
            .expect("diskio registration");
    }
    if enabled("netdev") {
        registry
            .register(Box::new(
                node_observe::NetdevCollector::new(platform.clone()).with_device_filter(
                    config
                        .collector_options
                        .value_filter(NetdevDeviceIncluded, Some(NetdevDeviceExcluded)),
                ),
            ))
            .expect("netdev registration");
    }
    if enabled("netdev_qdisc") {
        registry
            .register(Box::new(
                node_observe::NetdevQdiscCollector::new(platform.clone()).with_device_filter(
                    config
                        .collector_options
                        .value_filter(QdiscDeviceIncluded, Some(QdiscDeviceExcluded)),
                ),
            ))
            .expect("netdev_qdisc registration");
    }
    if enabled("netdev_dcb") {
        registry
            .register(Box::new(
                node_observe::NetdevDcbCollector::new(platform.clone())
                    .with_device_filter(config.collector_options.netdev_dcb_filter()),
            ))
            .expect("netdev_dcb registration");
    }
    if enabled("netdev_rdma_link") {
        registry
            .register(Box::new(node_observe::NetdevRdmaLinkCollector::new(
                platform.clone(),
            )))
            .expect("netdev_rdma_link registration");
    }
    if enabled("sockstat") {
        registry
            .register(Box::new(node_observe::SockstatCollector::new(
                platform.clone(),
            )))
            .expect("sockstat registration");
    }
    if enabled("netstat") {
        registry
            .register(Box::new(
                node_observe::NetstatCollector::new(platform.clone()).with_key_filter(
                    config
                        .collector_options
                        .value_filter(NetstatIncluded, Some(NetstatExcluded)),
                ),
            ))
            .expect("netstat registration");
    }
    if enabled("arp") {
        registry
            .register(Box::new(node_observe::ArpCollector::new(platform.clone())))
            .expect("arp registration");
    }
    if enabled("mountpoint_perm") {
        registry
            .register(Box::new(
                node_observe::MountpointPermCollector::new(platform.clone())
                    .with_mount_point_filter(
                        config
                            .collector_options
                            .value_filter(MountpointsIncluded, None),
                    ),
            ))
            .expect("mountpoint_perm registration");
    }
    // AutoTracing rule state (cooldowns) survives restarts.
    let autotracing_state = |rule: &str| {
        let dir = config.agent.state_dir.join("autotracing");
        std::fs::create_dir_all(&dir)
            .ok()
            .map(|()| dir.join(format!("{rule}.cooldown.json")))
    };
    if enabled("dload") {
        registry
            .register(Box::new(node_observe::DloadCollector::new(
                platform.clone(),
                node_observe::DloadConfig::default(),
                autotracing_state("dload"),
                node_observe::rules::KnownIssues::default(),
            )))
            .expect("dload registration");
    }
    if enabled("memburst") {
        let state_path = autotracing_state("memburst");
        let collector = node_observe::MemburstCollector::new(
            platform.clone(),
            node_observe::MemburstConfig::default(),
            TICK_INTERVAL,
            state_path,
        )
        .expect("default memburst config is valid");
        registry
            .register(Box::new(collector))
            .expect("memburst registration");
    }
    if enabled("cpusys") || enabled("cpuidle") {
        let (factory, kernel, user) = cpu_sampling(platform.clone());
        if enabled("cpusys") {
            let collector = node_observe::cpu_profile::rules::CpusysCollector::new(
                platform.clone(),
                node_observe::cpu_profile::rules::CpusysConfig::default(),
                factory.clone(),
                kernel.clone(),
                user.clone(),
                autotracing_state("cpusys"),
            )
            .expect("default cpusys config is valid");
            registry
                .register(Box::new(collector))
                .expect("cpusys registration");
        }
        if enabled("cpuidle") {
            let collector = node_observe::cpu_profile::rules::CpuidleCollector::new(
                platform.clone(),
                node_observe::cpu_profile::rules::CpuidleConfig::default(),
                factory,
                kernel,
                user,
                autotracing_state("cpuidle"),
            )
            .expect("default cpuidle config is valid");
            registry
                .register(Box::new(collector))
                .expect("cpuidle registration");
        }
    }
    if enabled("iotracing") {
        let resolver: Arc<dyn node_observe::iotracing::IoResolver> =
            Arc::new(node_observe::iotracing::PlatformResolver(platform.clone()));
        let collector = node_observe::iotracing::rule::IotracingCollector::new(
            platform.clone(),
            node_observe::iotracing::rule::IotracingRuleConfig::default(),
            TICK_INTERVAL,
            Arc::new(node_observe::iotracing::attach_probe),
            resolver,
            Arc::new(node_observe::softirq_tracing::KsymSymbolizer),
            autotracing_state("iotracing"),
        )
        .expect("default iotracing config is valid")
        // Sample diskstats every 5 s, independent of the tick.
        .start_sampling(node_observe::iotracing::rule::SAMPLE_INTERVAL);
        registry
            .register(Box::new(collector))
            .expect("iotracing registration");
    }
    // Continuous on-CPU / off-CPU profiling: opt-in (whole host).
    if config.collector_options.profiling_enabled() && enabled("profile_native") {
        let collector = node_observe::cpu_profile::continuous::ContinuousCpuProfiler::new(
            platform.clone(),
            config.collector_options.profiling_cpu.clone(),
            Arc::new(node_observe::cpu_profile::continuous::attach_continuous),
            Arc::new(node_observe::softirq_tracing::KsymSymbolizer),
            Arc::new(node_platform::usym::UserSymbolizer::new("/")),
        )
        .expect("profiling config validated at load");
        registry
            .register(Box::new(collector))
            .expect("profile_native registration");
    }
    // Shared css/netns -> container attribution for the event tracers
    // (cgroup css probe + pod netns lookup). Attached only when
    // a tracer needs it; a css probe failure degrades to netns-only
    // attribution, never a crash.
    #[cfg(target_os = "linux")]
    let attribution: Option<Arc<node_observe::ContainerAttribution>> =
        [
            "oom",
            "dropwatch",
            "tcp_retransmit",
            "net_rx_latency",
            "memory_reclaim",
            "memory_reclaim_events",
        ]
            .iter()
            .any(|name| enabled(name))
            .then(|| {
                let css_source: Option<Box<dyn node_observe::CgroupCssSource>> =
                    match node_ebpf::linux::CgroupCssProbe::attach() {
                        Ok(probe) => {
                            if probe.sync_symbols().is_empty() {
                                tracing::warn!(
                                    "cgroup css sync handler unavailable; only containers created after startup are css-attributed"
                                );
                            }
                            Some(Box::new(probe))
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "cgroup css probe attach failed; container attribution falls back to netns only"
                            );
                            None
                        }
                    };
                Arc::new(node_observe::ContainerAttribution::new(
                    platform.clone(),
                    css_source,
                ))
            });
    // css-attributed memory reclaim: without attribution (it is created
    // whenever these are enabled) neither can produce data.
    #[cfg(target_os = "linux")]
    if let Some(attribution) = &attribution {
        if enabled("memory_reclaim") {
            match node_ebpf::linux::MemoryReclaimProbe::attach() {
                Ok(probe) => {
                    if !probe.css_release_tracked() {
                        tracing::warn!(
                            "mem_cgroup_css_released kprobe unavailable; released memcg entries linger until the map bound"
                        );
                    }
                    registry
                        .register(Box::new(node_observe::MemoryReclaimCollector::new(
                            Box::new(probe),
                            platform.clone(),
                            attribution.clone(),
                        )))
                        .expect("memory_reclaim registration");
                }
                Err(e) => register_degraded(
                    &mut registry,
                    "memory_reclaim",
                    node_observe::CollectorKind::Metric,
                    &e,
                ),
            }
        }
        if enabled("memory_reclaim_events") {
            match node_ebpf::linux::MemoryReclaimEventsProbe::attach(
                config.collector_options.memory_reclaim_blocked_threshold_ns,
            ) {
                Ok(probe) => {
                    registry
                        .register(Box::new(node_observe::MemoryReclaimEventsCollector::new(
                            Box::new(probe),
                            platform.clone(),
                            attribution.clone(),
                        )))
                        .expect("memory_reclaim_events registration");
                }
                Err(e) => register_degraded(
                    &mut registry,
                    "memory_reclaim_events",
                    node_observe::CollectorKind::Event,
                    &e,
                ),
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("oom") {
        match node_ebpf::linux::OomProbe::attach() {
            Ok(probe) => {
                let mut collector =
                    node_observe::OomCollector::new(Box::new(probe), platform.clone());
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("oom registration");
            }
            Err(e) => {
                // Optional collector: attach failure becomes a Degraded
                // status (visible in `capabilities`), never a crash.
                let id = node_observe::CollectorId::new("oom");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "oom",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("oom placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set oom degraded");
                tracing::warn!(
                    error = %e,
                    "oom probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("softirq") {
        match node_ebpf::linux::SoftirqProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::SoftirqCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("softirq registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("softirq");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "softirq",
                        node_observe::CollectorKind::Metric,
                    )))
                    .expect("softirq placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set softirq degraded");
                tracing::warn!(
                    error = %e,
                    "softirq probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("runqlat") {
        match node_ebpf::linux::RunqlatProbe::attach() {
            Ok(probe) => {
                let mut collector =
                    node_observe::RunqlatCollector::new(Box::new(probe), platform.clone());
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("runqlat registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("runqlat");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "runqlat",
                        node_observe::CollectorKind::Metric,
                    )))
                    .expect("runqlat placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set runqlat degraded");
                tracing::warn!(
                    error = %e,
                    "runqlat probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("iolatency") {
        match node_ebpf::linux::IolatencyProbe::attach() {
            Ok(probe) => {
                let mut collector =
                    node_observe::IolatencyCollector::new(Box::new(probe), platform.clone());
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("iolatency registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("iolatency");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "iolatency",
                        node_observe::CollectorKind::Metric,
                    )))
                    .expect("iolatency placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set iolatency degraded");
                tracing::warn!(
                    error = %e,
                    "iolatency probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("netdev_hw") {
        match node_ebpf::linux::NetdevHwProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(
                        node_observe::NetdevHwCollector::new(Box::new(probe), platform.clone())
                            .with_device_filter(config.collector_options.netdev_hw_filter()),
                    ))
                    .expect("netdev_hw registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("netdev_hw");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "netdev_hw",
                        node_observe::CollectorKind::Metric,
                    )))
                    .expect("netdev_hw placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set netdev_hw degraded");
                tracing::warn!(
                    error = %e,
                    "netdev_hw probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("memory_free") {
        match node_ebpf::linux::MemoryFreeCompactProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::MemoryFreeCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("memory_free registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("memory_free");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "memory_free",
                        node_observe::CollectorKind::Metric,
                    )))
                    .expect("memory_free placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set memory_free degraded");
                tracing::warn!(
                    error = %e,
                    "memory_free probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("netdev_bonding_lacp") {
        // Runs whenever the bonding module is loaded, even before any
        // 802.3ad bond exists (see the collector docs); without the
        // module the kprobe target is absent.
        match node_ebpf::linux::NetdevBondingLacpProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::NetdevBondingLacpCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("netdev_bonding_lacp registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("netdev_bonding_lacp");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "netdev_bonding_lacp",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("netdev_bonding_lacp placeholder registration");
                // No bonding module: the kprobe target is absent ->
                // Unsupported; other errors: Degraded.
                let state = if matches!(e, node_ebpf::BpfError::AttachTargetMissing { .. }) {
                    host_observe::capability::CapabilityState::Unsupported
                } else {
                    host_observe::capability::CapabilityState::Degraded
                };
                registry
                    .set_state(&id, state, Some(e.to_string()))
                    .expect("set netdev_bonding_lacp state");
                tracing::warn!(
                    error = %e,
                    "netdev_bonding_lacp probe attach failed; collector disabled for this host"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("hungtask") {
        match node_ebpf::linux::HungtaskProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::HungtaskCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("hungtask registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("hungtask");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "hungtask",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("hungtask placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set hungtask degraded");
                tracing::warn!(
                    error = %e,
                    "hungtask probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    // Shared drop-correlation cache: dropwatch records skb addresses,
    // tcp_retransmit correlates retransmits against them (2 s window).
    #[cfg(target_os = "linux")]
    let drop_correlation = std::sync::Arc::new(node_observe::DropCorrelationCache::new());
    #[cfg(target_os = "linux")]
    if enabled("dropwatch") {
        // BPF-side admission (in-kernel prefilter + rate limit): the
        // filter's required IP protocol and the default 100 reports/s.
        let dropwatch_filter = config.collector_options.dropwatch_packet_filter();
        let admission = node_ebpf::linux::DropwatchAdmission {
            l4_proto: dropwatch_filter.required_ip_protocol().unwrap_or(0),
            max_events_per_second: DROPWATCH_MAX_EVENTS_PER_SECOND,
        };
        match node_ebpf::linux::DropwatchProbe::attach_with(admission) {
            Ok(probe) => {
                let mut collector = node_observe::DropwatchCollector::with_correlation(
                    Box::new(probe),
                    platform.clone(),
                    drop_correlation.clone(),
                )
                .with_filter(dropwatch_filter);
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("dropwatch registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("dropwatch");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "dropwatch",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("dropwatch placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set dropwatch degraded");
                tracing::warn!(
                    error = %e,
                    "dropwatch probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("net_rx_latency") {
        match node_ebpf::linux::NetRxLatencyProbe::attach(
            node_ebpf::linux::RxLatThresholds::default(),
        ) {
            Ok(probe) => {
                let mut collector =
                    node_observe::NetRxLatencyCollector::new(Box::new(probe), platform.clone());
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("net_rx_latency registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("net_rx_latency");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "net_rx_latency",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("net_rx_latency placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set net_rx_latency degraded");
                tracing::warn!(
                    error = %e,
                    "net_rx_latency probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("tcp_retransmit") {
        match node_ebpf::linux::TcpRetransmitProbe::attach() {
            Ok(probe) => {
                let mut collector = node_observe::TcpRetransmitCollector::new(
                    Box::new(probe),
                    platform.clone(),
                    drop_correlation.clone(),
                );
                if let Some(attribution) = &attribution {
                    collector = collector.with_attribution(attribution.clone());
                }
                registry
                    .register(Box::new(collector))
                    .expect("tcp_retransmit registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("tcp_retransmit");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "tcp_retransmit",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("tcp_retransmit placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set tcp_retransmit degraded");
                tracing::warn!(
                    error = %e,
                    "tcp_retransmit probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("softirq_tracing") {
        match node_ebpf::linux::SoftirqTracingProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::SoftirqTracingCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("softirq_tracing registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("softirq_tracing");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "softirq_tracing",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("softirq_tracing placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set softirq_tracing degraded");
                tracing::warn!(
                    error = %e,
                    "softirq_tracing probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("ras") {
        // Kernels without the ras tracepoint subsystem (stripped VM
        // kernels) cannot load the CO-RE relocations: the kernel
        // tracepoint is absent -> Unsupported.
        if !node_ebpf::linux::RasProbe::kernel_supports_ras() {
            let id = node_observe::CollectorId::new("ras");
            registry
                .register(Box::new(node_observe::NoopCollector::new(
                    "ras",
                    node_observe::CollectorKind::Event,
                )))
                .expect("ras placeholder registration");
            registry
                .set_state(
                    &id,
                    host_observe::capability::CapabilityState::Unsupported,
                    Some("ras tracepoint subsystem absent".to_string()),
                )
                .expect("set ras unsupported");
            tracing::info!("ras: kernel tracepoint subsystem absent, collector unsupported");
        } else {
            match node_ebpf::linux::RasProbe::attach() {
                Ok(probe) => {
                    registry
                        .register(Box::new(node_observe::RasCollector::new(
                            Box::new(probe),
                            platform.clone(),
                        )))
                        .expect("ras registration");
                }
                Err(e) => {
                    let id = node_observe::CollectorId::new("ras");
                    registry
                        .register(Box::new(node_observe::NoopCollector::new(
                            "ras",
                            node_observe::CollectorKind::Event,
                        )))
                        .expect("ras placeholder registration");
                    registry
                        .set_state(
                            &id,
                            host_observe::capability::CapabilityState::Degraded,
                            Some(e.to_string()),
                        )
                        .expect("set ras degraded");
                    tracing::warn!(
                        error = %e,
                        "ras probe attach failed; collector degraded and the agent continues"
                    );
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("softlockup") {
        match node_ebpf::linux::SoftlockupProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::SoftlockupCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("softlockup registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("softlockup");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "softlockup",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("softlockup placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set softlockup degraded");
                tracing::warn!(
                    error = %e,
                    "softlockup probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if enabled("netdev_txqueue_timeout") {
        match node_ebpf::linux::NetdevTxqueueTimeoutProbe::attach() {
            Ok(probe) => {
                registry
                    .register(Box::new(node_observe::NetdevTxqueueTimeoutCollector::new(
                        Box::new(probe),
                        platform.clone(),
                    )))
                    .expect("netdev_txqueue_timeout registration");
            }
            Err(e) => {
                let id = node_observe::CollectorId::new("netdev_txqueue_timeout");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "netdev_txqueue_timeout",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("netdev_txqueue_timeout placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set netdev_txqueue_timeout degraded");
                tracing::warn!(
                    error = %e,
                    "netdev_txqueue_timeout probe attach failed; collector degraded and the agent continues"
                );
            }
        }
    }
    if enabled("netdev_events") {
        match node_observe::NetdevEventsCollector::new(platform.clone()) {
            Ok((collector, degraded_reason)) => {
                let collector =
                    collector.with_device_filter(&config.collector_options.netdev_events_filter());
                registry
                    .register(Box::new(collector))
                    .expect("netdev_events registration");
                if let Some(reason) = degraded_reason {
                    // Baseline read succeeded but the rtnetlink subscription
                    // failed: degraded (no notifications), never a crash.
                    let id = node_observe::CollectorId::new("netdev_events");
                    registry
                        .set_state(
                            &id,
                            host_observe::capability::CapabilityState::Degraded,
                            Some(reason.clone()),
                        )
                        .expect("set netdev_events degraded");
                    tracing::warn!(
                        error = %reason,
                        "netdev_events rtnetlink subscribe failed; collector degraded"
                    );
                }
            }
            // Baseline read failed entirely: the collector cannot diff.
            Err(e) => {
                let id = node_observe::CollectorId::new("netdev_events");
                registry
                    .register(Box::new(node_observe::NoopCollector::new(
                        "netdev_events",
                        node_observe::CollectorKind::Event,
                    )))
                    .expect("netdev_events placeholder registration");
                registry
                    .set_state(
                        &id,
                        host_observe::capability::CapabilityState::Degraded,
                        Some(e.to_string()),
                    )
                    .expect("set netdev_events degraded");
                tracing::warn!(
                    error = %e,
                    "netdev_events baseline failed; collector degraded and the agent continues"
                );
            }
        }
    }
    (platform, registry)
}

/// `snapshot`: tick every enabled collector `ticks` times and print each
/// metric record as one NDJSON line `{"tick": n, "metric": {...}}`; with
/// `events`, host events too as `{"tick": n, "event": {...}}`. Profiles
/// and export are out of scope.
pub fn snapshot(ticks: u32, interval: Duration, events: bool) -> Result<(), anyhow::Error> {
    use std::io::Write;
    let config = AgentConfig::load_for_collection().map_err(config_errors_to_anyhow)?;
    let (_platform, mut registry) = build_registry(&config);
    let mut out = std::io::stdout().lock();
    for tick in 0..ticks.max(1) {
        if tick > 0 {
            std::thread::sleep(interval);
        }
        let mut metrics = Vec::new();
        let mut host_events = Vec::new();
        for status in registry.statuses() {
            let Ok(collector) = registry.get_mut(&CollectorId::new(status.name.clone())) else {
                continue;
            };
            for record in collector.tick() {
                match record {
                    CollectedRecord::Metric(m) => metrics.push(m),
                    CollectedRecord::Event(e) if events => host_events.push(e),
                    _ => {}
                }
            }
        }
        for event in host_events {
            serde_json::to_writer(
                &mut out,
                &serde_json::json!({ "tick": tick, "event": event }),
            )?;
            out.write_all(b"\n")?;
        }
        for metric in metrics {
            serde_json::to_writer(
                &mut out,
                &serde_json::json!({ "tick": tick, "metric": metric }),
            )?;
            out.write_all(b"\n")?;
        }
        out.flush()?;
    }
    Ok(())
}

/// Validate the env config and print a non-sensitive summary.
/// Register a placeholder for a collector whose probe failed to attach
/// and mark it Degraded (visible in `capabilities`); the agent continues.
#[cfg(target_os = "linux")]
fn register_degraded(
    registry: &mut CollectorRegistry,
    name: &'static str,
    kind: node_observe::CollectorKind,
    error: &node_ebpf::BpfError,
) {
    registry
        .register(Box::new(node_observe::NoopCollector::new(name, kind)))
        .unwrap_or_else(|e| panic!("{name} placeholder registration: {e}"));
    registry
        .set_state(
            &CollectorId::new(name),
            host_observe::capability::CapabilityState::Degraded,
            Some(error.to_string()),
        )
        .unwrap_or_else(|e| panic!("set {name} degraded: {e}"));
    tracing::warn!(
        error = %error,
        collector = name,
        "probe attach failed; collector degraded and the agent continues"
    );
}

pub fn validate_config() -> Result<(), anyhow::Error> {
    let config = AgentConfig::load().map_err(config_errors_to_anyhow)?;

    println!("configuration OK (MS_* env)");
    println!(
        "  endpoint:            {}",
        redact_endpoint(&config.export.endpoint)
    );
    println!("  stream:              {}", config.export.stream_name);
    println!("  token:               {:?}", config.export.token_path);
    println!(
        "  export:              timeout {}ms, batch {}, retry {}..{}ms x{}",
        config.export.timeout_ms,
        config.export.batch_max_records,
        config.export.retry_initial_backoff_ms,
        config.export.retry_max_backoff_ms,
        config.export.retry_max_attempts
    );
    println!(
        "  spool:               quota {} bytes, segment {} bytes, retention {}h, policy {}",
        config.spool.quota_bytes,
        config.spool.segment_bytes,
        config.spool.max_retention_hours,
        match config.spool.disk_full_policy {
            crate::config::DiskFullPolicy::DropWithHealthEvent => "drop_with_health_event",
            crate::config::DiskFullPolicy::Reject => "reject",
        }
    );
    println!(
        "  collectors:          allow={:?} deny={:?}",
        config.collectors.allow, config.collectors.deny
    );
    println!(
        "  agent:               log={}/{} health={} shutdown={}ms",
        config.agent.log_level,
        config.agent.log_format,
        config.agent.health_addr,
        config.agent.shutdown_timeout_ms
    );
    Ok(())
}

/// Diagnose the runtime environment without leaking secrets.
pub fn doctor_cmd() -> Result<(), anyhow::Error> {
    let config = AgentConfig::load();
    // Logging level for doctor comes from config when valid; fall back to
    // defaults otherwise. Never fail the command because of logging setup.
    let (format, level) = config
        .as_ref()
        .map(|c| (c.agent.log_format.as_str(), c.agent.log_level.as_str()))
        .unwrap_or(("text", "info"));
    telemetry::init(format, level)?;
    let _span = telemetry::root_span().entered();

    let checks = doctor::run_checks(config);
    let mut failed = false;
    for check in &checks {
        println!("{:<12} {:<4} {}", check.name, check.status, check.detail);
        if check.status == doctor::Status::Fail {
            failed = true;
        }
    }
    let fail_count = checks
        .iter()
        .filter(|c| c.status == doctor::Status::Fail)
        .count();
    if failed {
        bail!("doctor found {fail_count} problem(s); fix them before running the agent");
    }
    println!("doctor: no blocking problems found");
    Ok(())
}

/// Print the built-in capability manifest (versioned data file embedded at
/// build time) as JSON.
/// `health-check`: GET the local health endpoint; success only on 200.
pub fn health_check(endpoint: &str) -> Result<(), anyhow::Error> {
    let addr = std::env::var("MS_HEALTH_ADDR").unwrap_or_else(|_| "127.0.0.1:9102".into());
    health::check(&addr, &format!("/{endpoint}"), Duration::from_secs(2))
        .map_err(|e| anyhow!("{endpoint} check failed: {e}"))?;
    println!("{endpoint}: ok");
    Ok(())
}

pub fn capabilities() -> Result<(), anyhow::Error> {
    let manifest = CapabilityManifest::load_builtin()?;
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}

/// Print version information.
pub fn version() -> Result<(), anyhow::Error> {
    println!("molesignal-node-agent {}", node_platform::AGENT_VERSION);
    Ok(())
}

/// Join config problems into a single actionable error (all problems, not
/// just the first).
fn config_errors_to_anyhow(errors: Vec<ConfigError>) -> anyhow::Error {
    let mut message = String::from("invalid configuration:");
    for error in errors {
        message.push_str(&format!("\n  - {error}"));
    }
    anyhow!(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_errors_join_all_problems() {
        let err = config_errors_to_anyhow(vec![
            ConfigError::new("export.endpoint", "bad url"),
            ConfigError::new("spool.quota_bytes", "must be > 0"),
        ]);
        let text = format!("{err:#}");
        assert!(text.contains("export.endpoint: bad url"));
        assert!(text.contains("spool.quota_bytes: must be > 0"));
        assert!(text.starts_with("invalid configuration:"));
    }
}
