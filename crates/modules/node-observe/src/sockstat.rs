//! `sockstat` metric collector: socket usage from
//! `/proc/net/sockstat` of the host and of every container's network
//! namespace, emitted as Gauges (kernel-defined keys).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use host_observe::resource::HostResource;
use node_platform::{PAGE_SIZE, Platform, PlatformError, Sockstat};

use crate::netns_scope::container_netns;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const SOCKSTAT_SOCKETS_USED: &str = "molesignal_host_sockstat_sockets_used";
const SOCKSTAT_PREFIX: &str = "molesignal_host_sockstat_";

/// Emits `sockets_used` plus one Gauge per protocol state every tick.
pub struct SockstatCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    error_count: u64,
}

impl std::fmt::Debug for SockstatCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SockstatCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl SockstatCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("sockstat"),
            platform,
            error_count: 0,
        }
    }

    /// Failed host ticks plus skipped containers (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. A host read failure fails the tick; a container
    /// read failure skips that container.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let sockstat = self.platform.sockstat()?;
        let host = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        emit(&mut records, &sockstat, &host, now);
        for netns in container_netns(self.platform.as_ref(), &host, &mut self.error_count) {
            match self.platform.sockstat_of(netns.pid) {
                Ok(sockstat) => emit(&mut records, &sockstat, &netns.resource, now),
                Err(_) => self.error_count += 1,
            }
        }
        Ok(records)
    }
}

/// `sockets_used` plus one Gauge per protocol state of one namespace.
fn emit(
    records: &mut Vec<CollectedRecord>,
    sockstat: &Sockstat,
    resource: &HostResource,
    now: i64,
) {
    if let Some(used) = sockstat.used {
        records.push(
            MetricRecord::gauge(
                SOCKSTAT_SOCKETS_USED,
                "Number of IPv4 sockets in use.",
                MetricValue::Int(used as i64),
                now,
                resource.clone(),
            )
            .into(),
        );
    }
    for proto in &sockstat.protocols {
        for (key, value) in &proto.fields {
            records.push(
                MetricRecord::gauge(
                    format!("{SOCKSTAT_PREFIX}{}_{}", proto.protocol, key),
                    format!("Number of {} sockets in state {}.", proto.protocol, key),
                    MetricValue::Int(*value as i64),
                    now,
                    resource.clone(),
                )
                .into(),
            );
        }
        // `mem_bytes` is derived from the page count in `mem`.
        if let Some((_, mem)) = proto.fields.iter().find(|(k, _)| k == "mem") {
            records.push(
                MetricRecord::gauge(
                    format!("{SOCKSTAT_PREFIX}{}_mem_bytes", proto.protocol),
                    format!("Number of bytes of {} socket memory.", proto.protocol),
                    MetricValue::Int((*mem * PAGE_SIZE) as i64),
                    now,
                    resource.clone(),
                )
                .into(),
            );
        }
    }
}

impl Collector for SockstatCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        match self.collect() {
            Ok(records) => records,
            Err(_) => {
                self.error_count += 1;
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::MetricKind;

    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("proc/net")).expect("mkdir net");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/net/sockstat"),
            "sockets: used 907\nTCP: inuse 12 orphan 0 tw 0 alloc 21 mem 3\nUDP: inuse 6 mem 2\n",
        )
        .expect("sockstat");
        std::fs::write(dir.path().join("etc/machine-id"), "machine-42\n").expect("machine-id");
        std::fs::write(dir.path().join("etc/hostname"), "node-a\n").expect("hostname");
        std::fs::write(
            dir.path().join("etc/os-release"),
            "PRETTY_NAME=\"AlmaLinux 10\"\n",
        )
        .expect("os-release");
        std::fs::write(dir.path().join("proc/sys/kernel/osrelease"), "6.12.0\n").expect("osr");
        std::fs::write(
            dir.path().join("proc/sys/kernel/random/boot_id"),
            "boot-boot-1234\n",
        )
        .expect("boot_id");
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(dir.path()));
        (dir, platform)
    }

    fn find<'a>(records: &'a [CollectedRecord], name: &str) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => Some(m),
            _ => None,
        })
    }

    #[test]
    fn emits_sockets_used_and_protocol_states() {
        let (_dir, platform) = fixture_platform();
        let mut collector = SockstatCollector::new(platform);
        assert_eq!(collector.id().as_str(), "sockstat");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // sockets_used + TCP(5) + TCP mem_bytes + UDP(2) + UDP mem_bytes = 10.
        assert_eq!(records.len(), 10);
        assert_eq!(collector.error_count(), 0);

        assert_eq!(
            find(&records, SOCKSTAT_SOCKETS_USED)
                .expect("sockets_used")
                .value,
            MetricValue::Int(907)
        );
        assert_eq!(
            find(&records, "molesignal_host_sockstat_TCP_inuse")
                .expect("TCP_inuse")
                .value,
            MetricValue::Int(12)
        );
        assert_eq!(
            find(&records, "molesignal_host_sockstat_TCP_mem_bytes")
                .expect("TCP_mem_bytes")
                .value,
            MetricValue::Int(3 * 4096)
        );
        assert_eq!(
            find(&records, "molesignal_host_sockstat_UDP_mem")
                .expect("UDP_mem")
                .value,
            MetricValue::Int(2)
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("sockstat emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn reports_every_container_netns() {
        use crate::netns_scope::fixture::{self, CONTAINER_ID, CONTAINER_PID, container_of};
        let dir = fixture::host_with_container();
        let root = dir.path();
        fixture::write(
            root,
            "proc/net/sockstat",
            "sockets: used 100\nTCP: inuse 10 mem 2\n",
        );
        fixture::write(
            root,
            &format!("proc/{CONTAINER_PID}/net/sockstat"),
            "sockets: used 7\nTCP: inuse 3 mem 1\n",
        );
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
        let mut collector = SockstatCollector::new(platform);
        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);
        let used: Vec<(Option<&str>, &MetricValue)> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) if m.name == SOCKSTAT_SOCKETS_USED => {
                    Some((container_of(m), &m.value))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            used,
            vec![
                (None, &MetricValue::Int(100)),
                (Some(CONTAINER_ID), &MetricValue::Int(7))
            ]
        );
        // 3 records per namespace: sockets_used, TCP_inuse, TCP_mem + mem_bytes.
        assert_eq!(records.len(), 8);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            SockstatCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
