//! `mountpoint_perm` metric collector: read-only mountpoint Gauge from
//! `/proc/self/mountinfo`. Mount points pass an include-only filter.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::ValueFilter;
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric name.
const MOUNTPOINT_RO: &str = "molesignal_host_mountpoint_perm_ro";

/// Emits a `ro` Gauge (0/1) per mountpoint every tick.
pub struct MountpointPermCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Mount point include filter.
    mount_points: ValueFilter,
    error_count: u64,
}

impl std::fmt::Debug for MountpointPermCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountpointPermCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MountpointPermCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("mountpoint_perm"),
            platform,
            mount_points: ValueFilter::default(),
            error_count: 0,
        }
    }

    /// Restrict the mount points reported (include list).
    pub fn with_mount_point_filter(mut self, mount_points: ValueFilter) -> Self {
        self.mount_points = mount_points;
        self
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass, or an error naming the platform read that failed.
    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let mounts = self.platform.mounts()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for mount in mounts {
            if !self.mount_points.matches(&mount.mount_point) {
                continue;
            }
            let mut record = MetricRecord::gauge(
                MOUNTPOINT_RO,
                "Whether mountpoint is readonly or not.",
                MetricValue::Int(i64::from(mount.read_only)),
                now,
                resource.clone(),
            );
            record
                .labels
                .insert("mountpoint".to_string(), mount.mount_point);
            records.push(record.into());
        }
        Ok(records)
    }
}

impl Collector for MountpointPermCollector {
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
        std::fs::create_dir_all(dir.path().join("proc/self")).expect("mkdir self");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/self/mountinfo"),
            "36 35 98:0 / / rw,noatime master:1 - ext3 /dev/root rw\n\
             37 36 98:0 /boot /boot ro master:1 - ext3 /dev/root ro\n",
        )
        .expect("mountinfo");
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

    fn find<'a>(records: &'a [CollectedRecord], mountpoint: &str) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == MOUNTPOINT_RO => {
                (m.labels.get("mountpoint") == Some(&mountpoint.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn emits_read_only_gauge_per_mountpoint() {
        let (_dir, platform) = fixture_platform();
        let mut collector = MountpointPermCollector::new(platform);
        assert_eq!(collector.id().as_str(), "mountpoint_perm");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(records.len(), 2);
        assert_eq!(collector.error_count(), 0);

        assert_eq!(find(&records, "/").expect("/").value, MetricValue::Int(0));
        assert_eq!(
            find(&records, "/boot").expect("/boot").value,
            MetricValue::Int(1)
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("mountpoint_perm emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn include_list_restricts_mount_points() {
        let (_dir, platform) = fixture_platform();
        let filter = ValueFilter::new("^/boot$", "").unwrap();
        let mut collector = MountpointPermCollector::new(platform).with_mount_point_filter(filter);
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        assert!(find(&records, "/boot").is_some() && find(&records, "/").is_none());
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            MountpointPermCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
