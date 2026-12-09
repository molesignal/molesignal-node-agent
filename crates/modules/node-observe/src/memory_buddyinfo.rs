//! `memory_buddyinfo` metric collector: free page blocks per
//! node/zone/order from `/proc/buddyinfo`, emitted as one labelled Gauge.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric name.
const BUDDYINFO_BLOCKS: &str = "molesignal_host_memory_buddyinfo_blocks";

/// Emits a Gauge per `(node, zone, order)` of free page blocks.
pub struct MemoryBuddyinfoCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    error_count: u64,
}

impl std::fmt::Debug for MemoryBuddyinfoCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBuddyinfoCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemoryBuddyinfoCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("memory_buddyinfo"),
            platform,
            error_count: 0,
        }
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass: a Gauge per free-block order, or an error naming
    /// the platform read that failed.
    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let entries = self.platform.buddyinfo()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for entry in entries {
            for (order, blocks) in entry.blocks.iter().enumerate() {
                let mut labels = BTreeMap::new();
                labels.insert("node".to_string(), entry.node.clone());
                labels.insert("zone".to_string(), entry.zone.clone());
                labels.insert("order".to_string(), order.to_string());
                let mut record = MetricRecord::gauge(
                    BUDDYINFO_BLOCKS,
                    "free page blocks per order",
                    MetricValue::Int(*blocks as i64),
                    now,
                    resource.clone(),
                );
                record.labels = labels;
                records.push(record.into());
            }
        }
        Ok(records)
    }
}

impl Collector for MemoryBuddyinfoCollector {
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
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/buddyinfo"),
            "Node 0, zone      DMA      1      1      1      0      2      1      1      0      1      1      3\n\
             Node 0, zone   Normal    100    200    300    400    500    600    700    800    900   1000   1100\n",
        )
        .expect("buddyinfo");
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

    fn find<'a>(
        records: &'a [CollectedRecord],
        node: &str,
        zone: &str,
        order: u32,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) => {
                m.labels.get("node") == Some(&node.to_string())
                    && m.labels.get("zone") == Some(&zone.to_string())
                    && m.labels.get("order") == Some(&order.to_string())
            }
            .then_some(m),
            _ => None,
        })
    }

    #[test]
    fn tick_emits_labelled_gauges() {
        let (_dir, platform) = fixture_platform();
        let mut collector = MemoryBuddyinfoCollector::new(platform);
        assert_eq!(collector.id().as_str(), "memory_buddyinfo");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // 2 zones x 11 orders = 22 records.
        assert_eq!(
            records.len(),
            22,
            "collect error: {:?}",
            collector.collect().err()
        );
        assert_eq!(collector.error_count(), 0);

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("buddyinfo emits metrics only")
            };
            assert_eq!(m.name, BUDDYINFO_BLOCKS);
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }

        let dma_order0 = find(&records, "0", "DMA", 0).expect("DMA order0");
        assert_eq!(dma_order0.value, MetricValue::Int(1));
        let dma_order10 = find(&records, "0", "DMA", 10).expect("DMA order10");
        assert_eq!(dma_order10.value, MetricValue::Int(3));
        let normal_order1 = find(&records, "0", "Normal", 1).expect("Normal order1");
        assert_eq!(normal_order1.value, MetricValue::Int(200));
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            MemoryBuddyinfoCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1, "failed tick is counted");
    }
}
