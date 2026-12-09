//! `netdev_events` event tracer: link status changes from rtnetlink
//! `RTM_NEWLINK` notifications.
//!
//! Semantics:
//! - admin transitions (`IFF_UP`) map to `linkstatus_adminup/admindown`,
//!   carrier transitions (`IFF_LOWER_UP`) to `linkstatus_carrierup/down`;
//! - the initial snapshot at startup only seeds the baseline (startup
//!   state is not emitted as an event);
//! - a notification for an interface not in the baseline is ignored;
//! - every transition also bumps a per-device cumulative counter
//!   `molesignal_host_netdev_events_<status>_total`;
//! - driver identity (`driver` / `driver_version` / `firmware_version`)
//!   is read once at startup through ethtool, and an interface that does
//!   not answer (loopback, gone) leaves the baseline;
//! - the event body has stable json tags, including `start` (always
//!   false: startup snapshots are not emitted).
//!
//! rtnetlink notifications carry no kernel timestamp, so a receiver thread
//! blocks on the subscription and stamps each update on arrival; the tick
//! only drains that queue, and
//! an event's time is when the kernel announced the change, not the tick.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::metric::{MetricRecord, MetricValue, Temporality};
use host_observe::resource::HostResource;
use node_platform::linkstatus::{self, DriverInfo, LinkSubscription};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Narrow platform port: baseline flags snapshot + driver identity lookup.
pub trait NetdevEventSource: Send + Sync {
    /// Baseline `ifname -> flags` at startup.
    fn baseline(&self) -> Result<BTreeMap<String, u32>, node_platform::PlatformError>;

    /// ethtool driver identity (None when the interface does not answer).
    fn driver_info(&self, iface: &str) -> Result<Option<DriverInfo>, node_platform::PlatformError>;
}

/// Production source: sysfs baseline + ethtool driver identity.
struct SysfsSource;

impl NetdevEventSource for SysfsSource {
    fn baseline(&self) -> Result<BTreeMap<String, u32>, node_platform::PlatformError> {
        linkstatus::baseline_flags(std::path::Path::new("/"))
    }

    fn driver_info(&self, iface: &str) -> Result<Option<DriverInfo>, node_platform::PlatformError> {
        linkstatus::driver_info(iface)
    }
}

/// Most updates queued between two ticks; older ones are dropped (and
/// counted) past it, so a flapping storm cannot grow memory unbounded.
const PENDING_MAX: usize = 4096;

/// How long the receiver blocks before rechecking its stop flag.
const RECEIVE_WAIT: Duration = Duration::from_millis(200);

/// Thread that blocks on the rtnetlink subscription and queues each update
/// with its arrival time (Unix ns).
struct LinkReceiver {
    pending: Arc<Mutex<VecDeque<(linkstatus::LinkUpdate, i64)>>>,
    errors: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl LinkReceiver {
    fn spawn(sub: LinkSubscription) -> std::io::Result<Self> {
        let pending = Arc::new(Mutex::new(VecDeque::new()));
        let errors = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (pending, errors, stop) = (pending.clone(), errors.clone(), stop.clone());
            std::thread::Builder::new()
                .name("netdev-events".into())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if !sub.wait_readable(RECEIVE_WAIT) {
                            continue;
                        }
                        match sub.poll_updates() {
                            Ok(updates) if !updates.is_empty() => {
                                let at = unix_now_ns();
                                let mut queue = pending.lock().unwrap_or_else(|e| e.into_inner());
                                for update in updates {
                                    if queue.len() >= PENDING_MAX {
                                        queue.pop_front();
                                        errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                    queue.push_back((update, at));
                                }
                            }
                            Ok(_) => {}
                            Err(_) => {
                                // Self-monitored; back off so a persistent
                                // socket error cannot spin.
                                errors.fetch_add(1, Ordering::Relaxed);
                                std::thread::sleep(RECEIVE_WAIT);
                            }
                        }
                    }
                })?
        };
        Ok(Self {
            pending,
            errors,
            stop,
            thread: Some(thread),
        })
    }

    fn drain(&self) -> Vec<(linkstatus::LinkUpdate, i64)> {
        let mut queue = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        queue.drain(..).collect()
    }
}

impl Drop for LinkReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Link status change tracer: subscribes to rtnetlink notifications and
/// emits one event per admin/carrier transition.
pub struct NetdevEventsCollector {
    id: CollectorId,
    platform: Arc<dyn node_platform::Platform>,
    /// Last known raw flags per interface (the diff baseline).
    known_flags: BTreeMap<String, u32>,
    /// Driver identity per baseline interface, read once at startup.
    drivers: BTreeMap<String, DriverInfo>,
    /// Per-device cumulative transition counts (`<status>` -> ifname ->
    /// count).
    counts: BTreeMap<&'static str, BTreeMap<String, u64>>,
    /// Receiver thread over the subscription socket; None when rtnetlink
    /// subscribe failed (the collector then reports a degraded state at
    /// registration).
    receiver: Option<LinkReceiver>,
    /// Ticks that failed (self-monitoring).
    error_count: u64,
}

impl std::fmt::Debug for NetdevEventsCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevEventsCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .field("subscribed", &self.receiver.is_some())
            .finish()
    }
}

impl NetdevEventsCollector {
    /// Production constructor: sysfs baseline + rtnetlink subscription.
    /// A failed subscribe still returns a collector (with no subscription);
    /// the caller should mark it Degraded with the error.
    pub fn new(
        platform: Arc<dyn node_platform::Platform>,
    ) -> Result<(Self, Option<String>), node_platform::PlatformError> {
        Self::with_source(platform, Arc::new(SysfsSource))
    }

    /// Restrict the tracer to devices matching `filter` (the configured
    /// device list): unmatched devices leave the baseline, so their
    /// notifications are ignored like any interface outside it.
    pub fn with_device_filter(mut self, filter: &crate::DeviceFilter) -> Self {
        self.known_flags.retain(|ifname, _| filter.matches(ifname));
        self.drivers.retain(|ifname, _| filter.matches(ifname));
        self
    }

    /// Test/embedding constructor with an injected source.
    pub fn with_source(
        platform: Arc<dyn node_platform::Platform>,
        source: Arc<dyn NetdevEventSource>,
    ) -> Result<(Self, Option<String>), node_platform::PlatformError> {
        let mut known_flags = source.baseline()?;
        let mut drivers = BTreeMap::new();
        known_flags.retain(|ifname, _| match source.driver_info(ifname) {
            Ok(Some(info)) => {
                drivers.insert(ifname.clone(), info);
                true
            }
            _ => false,
        });
        let (receiver, degraded) = match LinkSubscription::subscribe() {
            Ok(sub) => match LinkReceiver::spawn(sub) {
                Ok(receiver) => (Some(receiver), None),
                Err(e) => (None, Some(format!("netdev_events receiver thread: {e}"))),
            },
            Err(e) => (None, Some(e.to_string())),
        };
        Ok((
            Self {
                id: CollectorId::new("netdev_events"),
                platform,
                known_flags,
                drivers,
                counts: BTreeMap::new(),
                receiver,
                error_count: 0,
            },
            degraded,
        ))
    }

    /// Failures (self-monitoring): ticks without a host resource plus
    /// receiver read errors and queue overflows.
    pub fn error_count(&self) -> u64 {
        self.error_count
            + self
                .receiver
                .as_ref()
                .map_or(0, |r| r.errors.load(Ordering::Relaxed))
    }

    /// Handle one RTM_NEWLINK update received at `observed` (Unix ns):
    /// diff flags, emit events and bump counters for each transition.
    fn handle_update(
        &mut self,
        update: linkstatus::LinkUpdate,
        observed: i64,
        resource: &HostResource,
        events: &mut Vec<HostEvent>,
    ) {
        let Some(&old_flags) = self.known_flags.get(&update.ifname) else {
            // Interface not in the baseline: ignored.
            return;
        };
        self.known_flags.insert(update.ifname.clone(), update.flags);
        let change = update.flags ^ old_flags;
        let transitions = linkstatus::changed(update.flags, change);
        if transitions.is_empty() {
            return;
        }

        let driver = self
            .drivers
            .get(&update.ifname)
            .cloned()
            .unwrap_or_default();

        for transition in transitions {
            let status = transition.as_str();
            *self
                .counts
                .entry(status)
                .or_default()
                .entry(update.ifname.clone())
                .or_default() += 1;

            events.push(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "netdev_events".to_string(),
                kind: EventKind::StateChange,
                severity: Severity::Info,
                time_unix_nano: observed,
                observed_time_unix_nano: observed,
                body: serde_json::json!({
                    "ifname": update.ifname,
                    "index": update.ifindex,
                    "linkstatus": status,
                    "mac": update.mac.clone().unwrap_or_default(),
                    "start": false,
                    "driver": driver.driver,
                    "driver_version": driver.version,
                    "firmware_version": driver.firmware_version,
                }),
                collector_name: Some("netdev_events".to_string()),
                task_id: None,
                resource: resource.clone(),
            });
        }
    }
}

impl Collector for NetdevEventsCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        let observed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut events = Vec::new();
        let mut records: Vec<CollectedRecord> = Vec::new();

        // Drain the received notifications first (they carry the freshest
        // flags), each with its arrival time.
        let received = self
            .receiver
            .as_ref()
            .map(LinkReceiver::drain)
            .unwrap_or_default();
        if !received.is_empty() {
            match self.platform.host_resource() {
                Ok(resource) => {
                    for (update, at) in received {
                        self.handle_update(update, at, &resource, &mut events);
                    }
                }
                Err(_) => self.error_count += 1,
            }
        }

        // Counter records (one per status x device with a nonzero count).
        if let Ok(resource) = self.platform.host_resource() {
            for (status, per_device) in &self.counts {
                for (ifname, count) in per_device {
                    let mut labels = BTreeMap::new();
                    labels.insert("device".to_string(), ifname.clone());
                    if let Some(info) = self.drivers.get(ifname)
                        && !info.driver.is_empty()
                    {
                        labels.insert("driver".to_string(), info.driver.clone());
                    }
                    records.push(CollectedRecord::Metric(MetricRecord {
                        name: format!("molesignal_host_netdev_events_{status}_total"),
                        description: format!("{status} counter"),
                        unit: None,
                        kind: host_observe::metric::MetricKind::Sum,
                        value: MetricValue::Int(*count as i64),
                        temporality: Some(Temporality::Cumulative),
                        monotonic: Some(true),
                        labels,
                        start_time_unix_nano: None,
                        time_unix_nano: observed,
                        resource: resource.clone(),
                    }));
                }
            }
        }

        records.extend(events.into_iter().map(CollectedRecord::Event));
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::resource::HostResource;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    /// In-memory source with a fixed baseline; every interface but `lo`
    /// answers the driver lookup.
    struct FakeSource {
        baseline: BTreeMap<String, u32>,
    }

    fn ixgbe() -> DriverInfo {
        DriverInfo {
            driver: "ixgbe".into(),
            version: "5.1.0-k".into(),
            firmware_version: "0x800009e0".into(),
        }
    }

    impl NetdevEventSource for FakeSource {
        fn baseline(&self) -> Result<BTreeMap<String, u32>, node_platform::PlatformError> {
            Ok(self.baseline.clone())
        }
        fn driver_info(
            &self,
            iface: &str,
        ) -> Result<Option<DriverInfo>, node_platform::PlatformError> {
            Ok((iface != "lo").then(ixgbe))
        }
    }

    fn fake_platform() -> Arc<dyn node_platform::Platform> {
        struct Fake {
            resource: HostResource,
        }
        impl node_platform::Platform for Fake {
            fn host_resource(&self) -> Result<HostResource, node_platform::PlatformError> {
                Ok(self.resource.clone())
            }
            fn boot_id(&self) -> Result<Option<String>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("boot_id"))
            }
            fn loadavg(&self) -> Result<node_platform::Loadavg, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("loadavg"))
            }
            fn cgroup(
                &self,
                _pid: u32,
            ) -> Result<node_platform::CgroupContext, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("cgroup"))
            }
            fn cgroup_load(
                &self,
                _path: &str,
            ) -> Result<node_platform::CgroupLoad, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("cgroup_load"))
            }
            fn containers(
                &self,
            ) -> Result<Vec<node_platform::Container>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("containers"))
            }
            fn cgroup_cpu_stat(
                &self,
                _path: &str,
                _version: node_platform::CgroupVersion,
            ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented(
                    "cgroup_cpu_stat",
                ))
            }
            fn cgroup_cpu_usage_ns(
                &self,
                _path: &str,
                _version: node_platform::CgroupVersion,
            ) -> Result<i64, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented(
                    "cgroup_cpu_usage_ns",
                ))
            }
            fn cgroup_memory_stat(
                &self,
                _path: &str,
                _version: node_platform::CgroupVersion,
            ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented(
                    "cgroup_memory_stat",
                ))
            }
            fn cgroup_memory_events(
                &self,
                _path: &str,
                _version: node_platform::CgroupVersion,
            ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented(
                    "cgroup_memory_events",
                ))
            }
            fn cgroup_memory_usage(
                &self,
                _path: &str,
                _version: node_platform::CgroupVersion,
            ) -> Result<node_platform::CgroupMemoryUsage, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented(
                    "cgroup_memory_usage",
                ))
            }
            fn oom_meminfo(
                &self,
            ) -> Result<Vec<node_platform::MemInfoEntry>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented("oom_meminfo"))
            }
            fn cpu_stat(&self) -> Result<node_platform::CpuTimes, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("cpu_stat"))
            }
            fn cpu_cores(&self) -> Result<usize, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("cpu_cores"))
            }
            fn tcp_memory(&self) -> Result<node_platform::TcpMemory, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("tcp_memory"))
            }
            fn buddyinfo(
                &self,
            ) -> Result<Vec<node_platform::BuddyInfoEntry>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented("buddyinfo"))
            }
            fn vmstat(
                &self,
            ) -> Result<Vec<node_platform::VmstatEntry>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("vmstat"))
            }
            fn diskstats(
                &self,
            ) -> Result<Vec<node_platform::DiskstatsEntry>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented("diskstats"))
            }
            fn netdev(
                &self,
            ) -> Result<Vec<node_platform::NetDevEntry>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("netdev"))
            }
            fn sockstat(&self) -> Result<node_platform::Sockstat, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("sockstat"))
            }
            fn netstat(
                &self,
            ) -> Result<Vec<node_platform::NetstatSection>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented("netstat"))
            }
            fn arp(&self) -> Result<node_platform::ArpStats, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("arp"))
            }
            fn mounts(
                &self,
            ) -> Result<Vec<node_platform::MountEntry>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("mounts"))
            }
            fn net_interfaces(
                &self,
            ) -> Result<Vec<node_platform::NetInterface>, node_platform::PlatformError>
            {
                Err(node_platform::PlatformError::Unimplemented(
                    "net_interfaces",
                ))
            }
            fn net_stat(
                &self,
                _iface: &str,
                _stat: &str,
            ) -> Result<u64, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("net_stat"))
            }
            fn qdisc(
                &self,
            ) -> Result<Vec<node_platform::QdiscStats>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("qdisc"))
            }
            fn dcb(&self) -> Result<Vec<node_platform::DcbPfc>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("dcb"))
            }
            fn rdma(&self) -> Result<Vec<node_platform::RdmaStats>, node_platform::PlatformError> {
                Err(node_platform::PlatformError::Unimplemented("rdma"))
            }
        }
        Arc::new(Fake {
            resource: resource(),
        })
    }

    // The collector owns an Option<LinkSubscription> concretely; for tests
    // we drive handle_update directly (the socket path needs a real
    // kernel; the Linux integration test covers it end to end).
    fn collector_with_baseline(flags: BTreeMap<String, u32>) -> NetdevEventsCollector {
        NetdevEventsCollector {
            id: CollectorId::new("netdev_events"),
            platform: fake_platform(),
            drivers: flags.keys().map(|k| (k.clone(), ixgbe())).collect(),
            known_flags: flags,
            counts: BTreeMap::new(),
            receiver: None,
            error_count: 0,
        }
    }

    fn update(ifname: &str, ifindex: u32, flags: u32) -> linkstatus::LinkUpdate {
        linkstatus::LinkUpdate {
            ifname: ifname.into(),
            ifindex,
            flags,
            mac: Some("52:54:00:aa:bb:cc".into()),
        }
    }

    #[test]
    fn admin_down_transition_emits_event_and_counter() {
        let mut collector =
            collector_with_baseline(BTreeMap::from([("eth0".to_string(), 0x10003)]));
        // 0x10003 = IFF_UP | IFF_LOWER_UP | ... -> flags drop IFF_UP.
        let mut events = Vec::new();
        collector.handle_update(update("eth0", 2, 0x10002), 1_000, &resource(), &mut events);
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.name, "netdev_events");
        assert_eq!(event.kind, EventKind::StateChange);
        assert_eq!(event.severity, Severity::Info);
        assert_eq!(event.body["ifname"], "eth0");
        assert_eq!(event.body["index"], 2);
        assert_eq!(event.body["linkstatus"], "linkstatus_admindown");
        assert_eq!(event.body["mac"], "52:54:00:aa:bb:cc");
        assert_eq!(event.body["driver"], "ixgbe");
        assert_eq!(event.body["driver_version"], "5.1.0-k");
        assert_eq!(event.body["firmware_version"], "0x800009e0");
        assert_eq!(event.body["start"], false);

        // Counter snapshot via tick.
        let records = collector.tick();
        let metrics: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(metrics.len(), 1);
        assert_eq!(
            metrics[0].name,
            "molesignal_host_netdev_events_linkstatus_admindown_total"
        );
        assert_eq!(metrics[0].value, MetricValue::Int(1));
        assert_eq!(
            metrics[0].labels.get("device").map(String::as_str),
            Some("eth0")
        );
        assert_eq!(
            metrics[0].labels.get("driver").map(String::as_str),
            Some("ixgbe")
        );
        assert_eq!(metrics[0].temporality, Some(Temporality::Cumulative));
    }

    #[test]
    fn carrier_flap_emits_both_directions() {
        let mut collector =
            collector_with_baseline(BTreeMap::from([("eth0".to_string(), 0x10003)]));
        // Carrier drops (IFF_LOWER_UP off), then returns.
        let mut events = Vec::new();
        collector.handle_update(update("eth0", 2, 0x00003), 1_000, &resource(), &mut events);
        collector.handle_update(update("eth0", 2, 0x10003), 2_000, &resource(), &mut events);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].body["linkstatus"], "linkstatus_carrierdown");
        assert_eq!(events[1].body["linkstatus"], "linkstatus_carrierup");

        // Counters: down=1, up=1.
        let records = collector.tick();
        let metric_names: Vec<String> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m.name.clone()),
                _ => None,
            })
            .collect();
        assert!(
            metric_names.contains(
                &"molesignal_host_netdev_events_linkstatus_carrierdown_total".to_string()
            )
        );
        assert!(
            metric_names
                .contains(&"molesignal_host_netdev_events_linkstatus_carrierup_total".to_string())
        );
    }

    #[test]
    fn unknown_interface_is_ignored() {
        let mut collector = collector_with_baseline(BTreeMap::new());
        let mut events = Vec::new();
        collector.handle_update(update("new0", 9, 0x10003), 1_000, &resource(), &mut events);
        assert!(events.is_empty());
        assert!(
            collector
                .tick()
                .iter()
                .all(|r| matches!(r, CollectedRecord::Metric(_)))
        );
    }

    #[test]
    fn interfaces_without_driver_info_leave_the_baseline() {
        // Interfaces whose ethtool driver info fails (lo) are skipped.
        let source = Arc::new(FakeSource {
            baseline: BTreeMap::from([("eth0".to_string(), 0x11003), ("lo".to_string(), 0x10009)]),
        });
        let (mut collector, _) =
            NetdevEventsCollector::with_source(fake_platform(), source).unwrap();
        let mut events = Vec::new();
        collector.handle_update(update("lo", 1, 0x8), 1_000, &resource(), &mut events);
        assert!(events.is_empty(), "lo is not in the baseline");
        collector.handle_update(update("eth0", 2, 0x1003), 2_000, &resource(), &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].body["linkstatus"], "linkstatus_carrierdown");
        assert_eq!(events[0].body["driver"], "ixgbe");
    }

    #[test]
    fn device_filter_drops_unlisted_devices_from_the_baseline() {
        let filter = crate::DeviceFilter::from_patterns(&["eth[0-9]+"]).unwrap();
        let mut collector = collector_with_baseline(BTreeMap::from([
            ("eth0".to_string(), 0x10003),
            ("docker0".to_string(), 0x10003),
        ]))
        .with_device_filter(&filter);
        let mut events = Vec::new();
        collector.handle_update(
            update("docker0", 3, 0x10002),
            1_000,
            &resource(),
            &mut events,
        );
        assert!(events.is_empty(), "docker0 is not in the device list");
        collector.handle_update(update("eth0", 2, 0x10002), 2_000, &resource(), &mut events);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].body["ifname"], "eth0");
    }

    #[test]
    fn unchanged_flags_emit_nothing() {
        let mut collector =
            collector_with_baseline(BTreeMap::from([("eth0".to_string(), 0x10003)]));
        let mut events = Vec::new();
        collector.handle_update(update("eth0", 2, 0x10003), 1_000, &resource(), &mut events);
        assert!(events.is_empty());
        // No counters either.
        assert!(collector.tick().is_empty());
    }

    #[test]
    fn events_pass_schema_gate() {
        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        let mut collector =
            collector_with_baseline(BTreeMap::from([("eth0".to_string(), 0x10003)]));
        let mut events = Vec::new();
        collector.handle_update(update("eth0", 2, 0x00003), 1_000, &resource(), &mut events);
        let event = &events[0];
        registry
            .validate_event(event)
            .expect("schema-valid netdev_events event");
        event.validate().expect("valid event");
    }
}
