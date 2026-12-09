//! `diskio` metric collector: per-device disk I/O counters from
//! `/proc/diskstats` plus a host-level iowait percentage from `/proc/stat`.
//!
//! The per-device counters are cumulative Sums (the raw kernel counters, so
//! `rate()`/`increase()` downstream handles counter resets); the iowait
//! percentage is a Gauge computed from the iowait/total delta between ticks.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{CpuTimes, Platform, SECTOR_SIZE};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric names.
const DISKIO_READ_REQUESTS: &str = "molesignal_host_diskio_read_requests_total";
const DISKIO_WRITE_REQUESTS: &str = "molesignal_host_diskio_write_requests_total";
const DISKIO_READ_BYTES: &str = "molesignal_host_diskio_read_bytes_total";
const DISKIO_WRITTEN_BYTES: &str = "molesignal_host_diskio_written_bytes_total";
const DISKIO_READ_TIME: &str = "molesignal_host_diskio_read_time_seconds_total";
const DISKIO_WRITE_TIME: &str = "molesignal_host_diskio_write_time_seconds_total";
const DISKIO_IN_PROGRESS: &str = "molesignal_host_diskio_io_in_progress";
const DISKIO_IOWAIT_PERCENT: &str = "molesignal_host_diskio_disk_iowait_percent";

/// Emits per-device I/O counters/gauges and a host iowait Gauge every tick.
pub struct DiskioCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Previous `/proc/stat` sample for the iowait delta.
    prev_cpu: Option<CpuTimes>,
    /// Cumulative interval start for the per-device counters (agent start;
    /// the kernel counters are cumulative since boot, but the observed
    /// interval begins when the agent starts collecting).
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for DiskioCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskioCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl DiskioCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("diskio"),
            platform,
            prev_cpu: None,
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    /// Number of ticks with a failed platform read (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. A failed diskstats read is counted into
    /// `error_count` but does not abort the iowait computation, and vice
    /// versa (the two signals are independent).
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

        let mut records = Vec::new();
        match self.platform.diskstats() {
            Ok(entries) => {
                for entry in entries {
                    records.extend(self.device_records(&entry, now, &resource));
                }
            }
            Err(_) => self.error_count += 1,
        }
        if let Some(pct) = self.iowait_percent() {
            records.push(
                MetricRecord::gauge(
                    DISKIO_IOWAIT_PERCENT,
                    "CPU time spent waiting for I/O during the collection interval.",
                    MetricValue::Float(pct),
                    now,
                    resource,
                )
                .into(),
            );
        }
        records
    }

    /// Seven per-device records: six cumulative Sums and the in-flight Gauge.
    fn device_records(
        &self,
        entry: &node_platform::DiskstatsEntry,
        now: i64,
        resource: &host_observe::resource::HostResource,
    ) -> Vec<CollectedRecord> {
        let device = entry.device.clone();
        let counter = |name: &str, desc: &str, value: MetricValue| -> MetricRecord {
            let mut record = MetricRecord::cumulative_sum(
                name,
                desc,
                value,
                true,
                now,
                self.started_unix_nano,
                resource.clone(),
            );
            record.labels.insert("device".to_string(), device.clone());
            record
        };
        let mut gauge = MetricRecord::gauge(
            DISKIO_IN_PROGRESS,
            "Number of I/O requests currently in flight (queue depth).",
            MetricValue::Int(entry.in_progress as i64),
            now,
            resource.clone(),
        );
        gauge.labels.insert("device".to_string(), device.clone());

        vec![
            counter(
                DISKIO_READ_REQUESTS,
                "Total number of read requests completed successfully.",
                MetricValue::Int(entry.reads as i64),
            )
            .into(),
            counter(
                DISKIO_WRITE_REQUESTS,
                "Total number of write requests completed successfully.",
                MetricValue::Int(entry.writes as i64),
            )
            .into(),
            counter(
                DISKIO_READ_BYTES,
                "Total number of bytes read from the device.",
                MetricValue::Int((entry.read_sectors * SECTOR_SIZE) as i64),
            )
            .into(),
            counter(
                DISKIO_WRITTEN_BYTES,
                "Total number of bytes written to the device.",
                MetricValue::Int((entry.write_sectors * SECTOR_SIZE) as i64),
            )
            .into(),
            counter(
                DISKIO_READ_TIME,
                "Total seconds spent by completed read requests.",
                MetricValue::Float(entry.read_ticks as f64 / 1000.0),
            )
            .into(),
            counter(
                DISKIO_WRITE_TIME,
                "Total seconds spent by completed write requests.",
                MetricValue::Float(entry.write_ticks as f64 / 1000.0),
            )
            .into(),
            gauge.into(),
        ]
    }

    /// Host iowait percentage over the interval between `/proc/stat` samples.
    /// Returns `None` on the first sample or when a counter reset is
    /// detected (reboot).
    fn iowait_percent(&mut self) -> Option<f64> {
        let cur = self.platform.cpu_stat().ok()?;
        let Some(prev) = self.prev_cpu else {
            self.prev_cpu = Some(cur);
            return None;
        };
        self.prev_cpu = Some(cur);

        if cur.total() < prev.total() || cur.iowait < prev.iowait {
            // Counter reset (reboot): discard the stale baseline.
            return None;
        }
        let total_delta = cur.total() - prev.total();
        let iowait_delta = cur.iowait - prev.iowait;
        if total_delta == 0 || iowait_delta > total_delta {
            return None;
        }
        Some(iowait_delta as f64 / total_delta as f64 * 100.0)
    }
}

impl Collector for DiskioCollector {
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
    use host_observe::metric::{MetricKind, Temporality};

    /// Returns the platform plus the tempdir that must outlive it.
    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/diskstats"),
            "   8       0 sda 1000 200 50000 3000 2000 400 80000 6000 0 9000 15000\n\
             259       0 nvme0n1 5000 0 100000 7000 3000 0 50000 4000 5 8000 12000\n",
        )
        .expect("diskstats");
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

    fn write_stat(root: &std::path::Path, user: u64, system: u64, idle: u64, iowait: u64) {
        let content = format!("cpu  {user} 0 {system} {idle} {iowait} 0 0 0 0 0\n");
        std::fs::write(root.join("proc/stat"), content).expect("proc/stat");
    }

    fn find<'a>(
        records: &'a [CollectedRecord],
        name: &str,
        device: Option<&str>,
    ) -> Vec<&'a MetricRecord> {
        records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) if m.name == name => {
                    let device_ok = match device {
                        Some(d) => m.labels.get("device") == Some(&d.to_string()),
                        None => m.labels.is_empty(),
                    };
                    device_ok.then_some(m)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn emits_per_device_counters_and_gauge() {
        let (_dir, platform) = fixture_platform();
        let mut collector = DiskioCollector::new(platform);
        assert_eq!(collector.id().as_str(), "diskio");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // 2 devices x 7 = 14 device records; no iowait on the first tick.
        assert_eq!(records.len(), 14);
        assert_eq!(collector.error_count(), 0);

        // sda counters.
        let sda_reads = find(&records, DISKIO_READ_REQUESTS, Some("sda"));
        assert_eq!(sda_reads.len(), 1);
        assert_eq!(sda_reads[0].value, MetricValue::Int(1000));
        assert_eq!(sda_reads[0].kind, MetricKind::Sum);
        assert_eq!(sda_reads[0].temporality, Some(Temporality::Cumulative));
        assert_eq!(sda_reads[0].monotonic, Some(true));

        assert_eq!(
            find(&records, DISKIO_READ_BYTES, Some("sda"))[0].value,
            MetricValue::Int(50000 * 512)
        );
        assert_eq!(
            find(&records, DISKIO_READ_TIME, Some("sda"))[0].value,
            MetricValue::Float(3.0)
        );
        // io_in_progress is a Gauge.
        assert_eq!(
            find(&records, DISKIO_IN_PROGRESS, Some("nvme0n1"))[0].value,
            MetricValue::Int(5)
        );
        assert_eq!(
            find(&records, DISKIO_IN_PROGRESS, Some("nvme0n1"))[0].kind,
            MetricKind::Gauge
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("diskio emits metrics only")
            };
            m.validate().expect("valid record");
        }
        // No iowait on the first tick.
        assert!(find(&records, DISKIO_IOWAIT_PERCENT, None).is_empty());
    }

    #[test]
    fn computes_iowait_percent_between_samples() {
        let (dir, platform) = fixture_platform();
        write_stat(dir.path(), 100, 50, 800, 20);
        let mut collector = DiskioCollector::new(platform);
        collector.tick(); // first sample: no iowait

        // +40 user, +10 system, +50 idle, +10 iowait => total_delta 110,
        // iowait_delta 10 => 10/110*100 = 9.0909...%.
        write_stat(dir.path(), 140, 60, 850, 30);
        let records = collector.tick();

        let iowait = find(&records, DISKIO_IOWAIT_PERCENT, None);
        assert_eq!(iowait.len(), 1);
        let MetricValue::Float(pct) = iowait[0].value else {
            panic!("iowait is a float")
        };
        assert!((pct - 10.0 / 110.0 * 100.0).abs() < 1e-9);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector = DiskioCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
