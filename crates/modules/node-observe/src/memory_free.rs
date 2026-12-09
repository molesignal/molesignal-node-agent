//! `memory_free` metric collector: host-level memory compaction and
//! direct-reclaim stall latencies via BPF, emitted as milliseconds Gauges.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::BpfError;
use node_ebpf::abi::{MmFreeCompactEntry, MmFreeCompactProbeStats};
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const MEMORY_FREE_COMPACTION_STALL: &str = "molesignal_host_memory_free_compaction_stall";
const MEMORY_FREE_ALLOCPAGES_STALL: &str = "molesignal_host_memory_free_allocpages_stall";

const NSEC_PER_MSEC: f64 = 1_000_000.0;

/// Narrow BPF port consumed by the memory_free collector.
pub trait MemoryFreeSource: Send + Sync {
    /// Read the accumulated compaction/reclaim stall latencies, or `None`
    /// when no events have been observed yet.
    fn dump(&self) -> Result<Option<MmFreeCompactEntry>, BpfError>;

    /// Malformed-value counter for self-monitoring.
    fn stats(&self) -> MmFreeCompactProbeStats;
}

#[cfg(target_os = "linux")]
impl MemoryFreeSource for node_ebpf::linux::MemoryFreeCompactProbe {
    fn dump(&self) -> Result<Option<MmFreeCompactEntry>, BpfError> {
        node_ebpf::linux::MemoryFreeCompactProbe::dump(self)
    }

    fn stats(&self) -> MmFreeCompactProbeStats {
        node_ebpf::linux::MemoryFreeCompactProbe::stats(self)
    }
}

/// Emits two Gauges: memory compaction stall and direct-reclaim stall, each in
/// milliseconds. Zero is emitted when no events have been observed.
pub struct MemoryFreeCollector {
    id: CollectorId,
    source: Box<dyn MemoryFreeSource>,
    platform: Arc<dyn Platform>,
    error_count: u64,
}

impl std::fmt::Debug for MemoryFreeCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryFreeCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemoryFreeCollector {
    pub fn new(source: Box<dyn MemoryFreeSource>, platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("memory_free"),
            source,
            platform,
            error_count: 0,
        }
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn collect(&mut self) -> Vec<CollectedRecord> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let resource = match self.platform.host_resource() {
            Ok(resource) => resource,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        let entry = match self.source.dump() {
            Ok(Some(entry)) => entry,
            Ok(None) => MmFreeCompactEntry {
                compaction_stat: 0,
                allocstall_stat: 0,
            },
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };

        vec![
            MetricRecord::gauge(
                MEMORY_FREE_COMPACTION_STALL,
                "time stalled in memory compaction",
                MetricValue::Float(entry.compaction_stat as f64 / NSEC_PER_MSEC),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                MEMORY_FREE_ALLOCPAGES_STALL,
                "time stalled in alloc pages",
                MetricValue::Float(entry.allocstall_stat as f64 / NSEC_PER_MSEC),
                now,
                resource,
            )
            .into(),
        ]
    }
}

impl Collector for MemoryFreeCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        self.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::MetricKind;
    use node_ebpf::abi::MmFreeCompactProbeStats;

    struct FakeSource {
        entry: Option<MmFreeCompactEntry>,
    }

    impl MemoryFreeSource for FakeSource {
        fn dump(&self) -> Result<Option<MmFreeCompactEntry>, BpfError> {
            Ok(self.entry)
        }
        fn stats(&self) -> MmFreeCompactProbeStats {
            MmFreeCompactProbeStats::default()
        }
    }

    fn find<'a>(records: &'a [CollectedRecord], name: &str) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => Some(m),
            _ => None,
        })
    }

    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
        std::fs::write(dir.path().join("etc/machine-id"), "m\n").expect("machine-id");
        std::fs::write(dir.path().join("etc/hostname"), "n\n").expect("hostname");
        std::fs::write(dir.path().join("etc/os-release"), "NAME=x\n").expect("os-release");
        std::fs::write(dir.path().join("proc/sys/kernel/osrelease"), "6.12\n").expect("osr");
        std::fs::write(dir.path().join("proc/sys/kernel/random/boot_id"), "b\n").expect("boot");
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(dir.path()));
        (dir, platform)
    }

    #[test]
    fn emits_stall_gauges_in_milliseconds() {
        let (_dir, platform) = fixture_platform();
        let mut collector = MemoryFreeCollector::new(
            Box::new(FakeSource {
                entry: Some(MmFreeCompactEntry {
                    compaction_stat: 2_500_000,
                    allocstall_stat: 5_000_000,
                }),
            }),
            platform,
        );
        assert_eq!(collector.id().as_str(), "memory_free");

        let records = collector.tick();
        let compaction = find(&records, MEMORY_FREE_COMPACTION_STALL).expect("compaction");
        assert_eq!(compaction.kind, MetricKind::Gauge);
        assert!((compaction.value.as_f64() - 2.5).abs() < 1e-9);
        let allocpages = find(&records, MEMORY_FREE_ALLOCPAGES_STALL).expect("allocpages");
        assert!((allocpages.value.as_f64() - 5.0).abs() < 1e-9);
    }

    #[test]
    fn emits_zero_when_no_events() {
        let (_dir, platform) = fixture_platform();
        let mut collector =
            MemoryFreeCollector::new(Box::new(FakeSource { entry: None }), platform);
        let records = collector.tick();
        let compaction = find(&records, MEMORY_FREE_COMPACTION_STALL).expect("compaction");
        assert_eq!(compaction.value.as_f64(), 0.0);
    }
}
