//! `tcp_memory` metric collector: TCP protocol memory usage and limit
//! from the `net.ipv4.tcp_mem` sysctl and `/proc/net/sockstat`, emitted as
//! four Gauges.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric names.
const TCP_MEMORY_USAGE_PAGES: &str = "molesignal_host_tcp_memory_usage_pages";
const TCP_MEMORY_USAGE_BYTES: &str = "molesignal_host_tcp_memory_usage_bytes";
const TCP_MEMORY_LIMIT_PAGES: &str = "molesignal_host_tcp_memory_limit_pages";
const TCP_MEMORY_USAGE_PERCENT: &str = "molesignal_host_tcp_memory_usage_percent";

/// Emits TCP memory usage/limit Gauges every tick.
pub struct TcpMemoryCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    error_count: u64,
}

impl std::fmt::Debug for TcpMemoryCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpMemoryCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl TcpMemoryCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("tcp_memory"),
            platform,
            error_count: 0,
        }
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass: four Gauges, or an error naming the platform read
    /// that failed.
    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let tcp = self.platform.tcp_memory()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        // `usage_percent` is a ratio in [0, 1] (usage_pages / limit_pages),
        // not a 0..100 percentage.
        let usage_percent = if tcp.limit_pages > 0 {
            tcp.usage_pages as f64 / tcp.limit_pages as f64
        } else {
            0.0
        };

        Ok(vec![
            MetricRecord::gauge(
                TCP_MEMORY_USAGE_PAGES,
                "TCP memory pages usage",
                MetricValue::Int(tcp.usage_pages as i64),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                TCP_MEMORY_USAGE_BYTES,
                "TCP memory bytes usage",
                MetricValue::Int(tcp.usage_bytes as i64),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                TCP_MEMORY_LIMIT_PAGES,
                "TCP memory pages limit",
                MetricValue::Int(tcp.limit_pages as i64),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                TCP_MEMORY_USAGE_PERCENT,
                "TCP memory usage percent",
                MetricValue::Float(usage_percent),
                now,
                resource,
            )
            .into(),
        ])
    }
}

impl Collector for TcpMemoryCollector {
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

    /// Returns the platform plus the tempdir that must outlive it.
    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/net/ipv4")).expect("mkdir sysctl");
        std::fs::create_dir_all(dir.path().join("proc/net")).expect("mkdir net");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/sys/net/ipv4/tcp_mem"),
            "186048 248065 372096\n",
        )
        .expect("tcp_mem");
        std::fs::write(
            dir.path().join("proc/net/sockstat"),
            "sockets: used 907\nTCP: inuse 12 orphan 0 tw 0 alloc 21 mem 3\n",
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

    #[test]
    fn tick_emits_four_gauges() {
        let (_dir, platform) = fixture_platform();
        let mut collector = TcpMemoryCollector::new(platform);
        assert_eq!(collector.id().as_str(), "tcp_memory");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(
            records.len(),
            4,
            "collect error: {:?}",
            collector.collect().err()
        );
        assert_eq!(collector.error_count(), 0);

        let names: Vec<&str> = records
            .iter()
            .map(|r| match r {
                CollectedRecord::Metric(m) => m.name.as_str(),
                _ => panic!("tcp_memory emits metrics only"),
            })
            .collect();
        assert_eq!(
            names,
            [
                TCP_MEMORY_USAGE_PAGES,
                TCP_MEMORY_USAGE_BYTES,
                TCP_MEMORY_LIMIT_PAGES,
                TCP_MEMORY_USAGE_PERCENT,
            ]
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                unreachable!()
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }

        let values: Vec<MetricValue> = records
            .iter()
            .map(|r| match r {
                CollectedRecord::Metric(m) => m.value,
                _ => unreachable!(),
            })
            .collect();
        // usage_pages=3, usage_bytes=3*4096=12288, limit_pages=372096,
        // usage_percent=3/372096.
        assert_eq!(values[0], MetricValue::Int(3));
        assert_eq!(values[1], MetricValue::Int(3 * 4096));
        assert_eq!(values[2], MetricValue::Int(372096));
        let pct = match values[3] {
            MetricValue::Float(v) => v,
            _ => panic!("usage_percent is a float"),
        };
        assert!((pct - 3.0 / 372096.0).abs() < 1e-12);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            TcpMemoryCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 2, "each failed tick is counted");
    }
}
