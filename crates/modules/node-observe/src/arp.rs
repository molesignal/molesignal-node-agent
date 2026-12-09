//! `arp` metric collector: ARP table and cache entry counts, emitted
//! as Gauges: `arp_entries` for the host and for every container's network
//! namespace, `arp_cache_entries` (the kernel-wide cache) once.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::netns_scope::container_netns;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric names (listed in the capability manifest).
const ARP_ENTRIES: &str = "molesignal_host_arp_entries";
const ARP_CACHE_ENTRIES: &str = "molesignal_host_arp_cache_entries";

/// Emits two ARP gauges every tick.
pub struct ArpCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    error_count: u64,
}

impl std::fmt::Debug for ArpCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArpCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl ArpCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("arp"),
            platform,
            error_count: 0,
        }
    }

    /// Failed host ticks plus skipped containers (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. A host read failure fails the tick; a container
    /// read failure skips that container and the rest are still reported.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let arp = self.platform.arp()?;
        let host = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = vec![
            MetricRecord::gauge(
                ARP_ENTRIES,
                "ARP entries in the host netns.",
                MetricValue::Int(arp.entries as i64),
                now,
                host.clone(),
            )
            .into(),
            MetricRecord::gauge(
                ARP_CACHE_ENTRIES,
                "All ARP cache entries (host + container netns).",
                MetricValue::Int(arp.total as i64),
                now,
                host.clone(),
            )
            .into(),
        ];
        for netns in container_netns(self.platform.as_ref(), &host, &mut self.error_count) {
            match self.platform.arp_entries_of(netns.pid) {
                Ok(entries) => records.push(
                    MetricRecord::gauge(
                        ARP_ENTRIES,
                        "ARP entries in the container netns.",
                        MetricValue::Int(entries as i64),
                        now,
                        netns.resource,
                    )
                    .into(),
                ),
                Err(_) => self.error_count += 1,
            }
        }
        Ok(records)
    }
}

impl Collector for ArpCollector {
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
        std::fs::create_dir_all(dir.path().join("proc/net/stat")).expect("mkdir stat");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n192.168.1.2      0x1         0x2         aa:bb:cc:dd:ee:00     *        eth0\n",
        )
        .expect("arp");
        std::fs::write(
            dir.path().join("proc/net/stat/arp_cache"),
            "entries allocs destroys hash_grows lookups hits dests\n0a 0b 0c 0d 0e 0f 10\n",
        )
        .expect("arp_cache");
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

    #[test]
    fn emits_entries_and_cache_entries_gauges() {
        let (_dir, platform) = fixture_platform();
        let mut collector = ArpCollector::new(platform);
        assert_eq!(collector.id().as_str(), "arp");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(records.len(), 2);
        assert_eq!(collector.error_count(), 0);

        let values: Vec<(String, MetricValue)> = records
            .iter()
            .map(|r| match r {
                CollectedRecord::Metric(m) => (m.name.clone(), m.value),
                _ => panic!("arp emits metrics only"),
            })
            .collect();
        // entries = 3 lines - 1 header = 2; total = hex 0a = 10.
        assert!(values.contains(&(ARP_ENTRIES.to_string(), MetricValue::Int(2))));
        assert!(values.contains(&(ARP_CACHE_ENTRIES.to_string(), MetricValue::Int(10))));

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                unreachable!()
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn container_netns_entries() {
        use crate::netns_scope::fixture::{self, CONTAINER_ID, CONTAINER_PID, container_of};
        let dir = fixture::host_with_container();
        let root = dir.path();
        let header = "IP address HW type Flags HW address Mask Device\n";
        fixture::write(
            root,
            "proc/net/arp",
            &format!("{header}10.0.0.1 0x1 0x2 aa * eth0\n"),
        );
        fixture::write(
            root,
            "proc/net/stat/arp_cache",
            "entries  allocs\n00000005 00000001\n",
        );
        fixture::write(
            root,
            &format!("proc/{CONTAINER_PID}/net/arp"),
            &format!("{header}172.17.0.1 0x1 0x2 bb * eth0\n172.17.0.3 0x1 0x2 cc * eth0\n"),
        );
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
        let mut collector = ArpCollector::new(platform);
        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);
        let got: Vec<(&str, Option<&str>, &MetricValue)> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some((m.name.as_str(), container_of(m), &m.value)),
                _ => None,
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (ARP_ENTRIES, None, &MetricValue::Int(1)),
                (ARP_CACHE_ENTRIES, None, &MetricValue::Int(5)),
                (ARP_ENTRIES, Some(CONTAINER_ID), &MetricValue::Int(2)),
            ]
        );
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector = ArpCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
