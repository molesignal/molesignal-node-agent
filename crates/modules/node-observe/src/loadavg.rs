//! `loadavg` metric collector: reads `/proc/loadavg` through the
//! platform port and emits three Gauges with canonical `molesignal_host_*`
//! names into the `host-metrics` stream.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
#[cfg(target_os = "linux")]
use node_platform::CgroupVersion;
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric names.
const LOAD1: &str = "molesignal_host_loadavg_load1";
const LOAD5: &str = "molesignal_host_loadavg_load5";
const LOAD15: &str = "molesignal_host_loadavg_load15";
#[cfg(target_os = "linux")]
const NR_RUNNING: &str = "molesignal_host_loadavg_nr_running";
#[cfg(target_os = "linux")]
const NR_UNINTERRUPTIBLE: &str = "molesignal_host_loadavg_nr_uninterruptible";

/// Emits 1/5/15-minute load average Gauges every tick.
pub struct LoadavgCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Tick failure counter; failures are isolated by the scheduler and
    /// counted here for self-monitoring (an empty output is not an error).
    error_count: u64,
}

impl std::fmt::Debug for LoadavgCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadavgCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl LoadavgCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("loadavg"),
            platform,
            error_count: 0,
        }
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass: three host Gauges plus, on cgroup v1, per-container
    /// runnable/uninterruptible task counts, or an error naming the platform
    /// read that failed.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let loadavg = self.platform.loadavg()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        #[allow(unused_mut)]
        let mut records = vec![
            MetricRecord::gauge(
                LOAD1,
                "1-minute load average",
                MetricValue::Float(loadavg.load1),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                LOAD5,
                "5-minute load average",
                MetricValue::Float(loadavg.load5),
                now,
                resource.clone(),
            )
            .into(),
            MetricRecord::gauge(
                LOAD15,
                "15-minute load average",
                MetricValue::Float(loadavg.load15),
                now,
                resource.clone(),
            )
            .into(),
        ];

        // Container slice: cgroup v1 only (the legacy cgroupstats netlink
        // interface has no cgroup v2 equivalent), and Linux-only (netlink).
        #[cfg(target_os = "linux")]
        if let Ok(containers) = self.platform.containers() {
            for container in containers {
                if container.version != CgroupVersion::V1 {
                    continue;
                }
                let path = format!("/sys/fs/cgroup/cpu/{}", container.cgroup_path);
                let load = match self.platform.cgroup_load(&path) {
                    Ok(load) => load,
                    Err(_) => {
                        self.error_count += 1;
                        continue;
                    }
                };
                let (container_ctx, k8s_ctx) = container.to_host_contexts();
                let mut container_resource = resource.clone();
                container_resource.container = container_ctx;
                container_resource.kubernetes = k8s_ctx;
                records.push(
                    MetricRecord::gauge(
                        NR_RUNNING,
                        "nr_running of container",
                        MetricValue::Int(load.nr_running as i64),
                        now,
                        container_resource.clone(),
                    )
                    .into(),
                );
                records.push(
                    MetricRecord::gauge(
                        NR_UNINTERRUPTIBLE,
                        "nr_uninterruptible of container",
                        MetricValue::Int(load.nr_uninterruptible as i64),
                        now,
                        container_resource,
                    )
                    .into(),
                );
            }
        }

        Ok(records)
    }
}

impl Collector for LoadavgCollector {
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
                // Failures are isolated by the scheduler and surfaced through
                // `error_count` for self-monitoring.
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
        std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir proc");
        std::fs::write(
            dir.path().join("proc/loadavg"),
            "0.52 0.58 0.59 1/1375 31112\n",
        )
        .expect("loadavg fixture");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(dir.path().join("etc/machine-id"), "machine-42\n").expect("machine-id");
        std::fs::write(dir.path().join("etc/hostname"), "node-a\n").expect("hostname");
        std::fs::write(
            dir.path().join("etc/os-release"),
            "PRETTY_NAME=\"AlmaLinux 10\"\n",
        )
        .expect("os-release");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random"))
            .expect("mkdir boot_id path");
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
    fn tick_emits_three_canonical_gauges() {
        let (_dir, platform) = fixture_platform();
        let mut collector = LoadavgCollector::new(platform);
        assert_eq!(collector.id().as_str(), "loadavg");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(
            records.len(),
            3,
            "one Gauge per load average window; collect error: {:?}",
            collector.collect().err()
        );
        assert_eq!(collector.error_count(), 0);

        let names: Vec<&str> = records
            .iter()
            .map(|r| match r {
                CollectedRecord::Metric(m) => m.name.as_str(),
                _ => panic!("loadavg emits metrics only"),
            })
            .collect();
        assert_eq!(names, [LOAD1, LOAD5, LOAD15]);

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                unreachable!()
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            assert!(m.temporality.is_none(), "Gauge carries no temporality");
            assert!(m.time_unix_nano > 0, "point time set");
            assert_eq!(m.resource.host_id, "machine-42");
            m.validate().expect("valid gauge");
        }

        let CollectedRecord::Metric(load1) = &records[0] else {
            unreachable!()
        };
        assert_eq!(load1.value, MetricValue::Float(0.52));
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector = LoadavgCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 2, "each failed tick is counted");
    }
}
