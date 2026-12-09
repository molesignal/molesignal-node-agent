//! `cpu_util` metric collector: CPU utilization of the node and of
//! every container.
//!
//! Host: a delta between two `/proc/stat` samples. The cumulative jiffy
//! counters reset on reboot, so a non-monotonic drop is treated as a reset:
//! the baseline is discarded and no bogus interval is emitted.
//!
//! Containers: cgroup CPU time (user / system / total microseconds) over
//! `capacity cores x wall time`, where capacity is the bound core count
//! (`min(cpuset, quota/period)`). A
//! container reports `cores` every tick and `usr`/`sys`/`total` once it has
//! a baseline; samples closer than one second, or whose CPU time exceeds the
//! capacity of the interval (counter reset, capacity change), keep the last
//! utilization and only refresh the baseline. The first observation emits no
//! utilization: there is no baseline interval yet, and dividing lifetime
//! usage by an arbitrary epoch would report a near-zero value.
//!
//! All values are Gauges (instantaneous, no temporality); container identity
//! travels in the resource context.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use host_observe::metric::{MetricRecord, MetricValue};
use host_observe::resource::HostResource;
use node_platform::{ContainerCpuSample, CpuTimes, Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const CPU_UTIL_USR: &str = "molesignal_host_cpu_util_usr";
const CPU_UTIL_SYS: &str = "molesignal_host_cpu_util_sys";
const CPU_UTIL_TOTAL: &str = "molesignal_host_cpu_util_total";
const CPU_UTIL_CORES: &str = "molesignal_host_cpu_util_cores";

/// Minimum spacing between two container samples.
const MIN_CONTAINER_INTERVAL: Duration = Duration::from_secs(1);

/// One container's baseline and last computed utilization.
#[derive(Debug, Clone, Copy)]
struct ContainerUtil {
    last: ContainerCpuSample,
    at: Instant,
    /// usr / sys / total percent of the container's capacity.
    util: Option<[f64; 3]>,
}

impl ContainerUtil {
    /// Fold a new sample in.
    fn update(&mut self, sample: ContainerCpuSample, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at);
        if elapsed < MIN_CONTAINER_INTERVAL {
            return;
        }
        let real_us = sample.capacity_cores * elapsed.as_micros() as f64;
        let deltas = (
            sample.total_us.checked_sub(self.last.total_us),
            sample.user_us.checked_sub(self.last.user_us),
            sample.system_us.checked_sub(self.last.system_us),
        );
        if let (Some(total), Some(usr), Some(sys)) = deltas
            && real_us > 0.0
            && total as f64 <= real_us
            && (usr + sys) as f64 <= real_us
        {
            let pct = |d: u64| d as f64 * 100.0 / real_us;
            self.util = Some([pct(usr), pct(sys), pct(total)]);
        }
        self.last = sample;
        self.at = now;
    }
}

/// Node and per-container CPU utilization (usr/sys/total percentage) +
/// core count.
pub struct CpuUtilCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Previous host sample for the delta; `None` on the first tick and
    /// after a counter reset.
    prev: Option<CpuTimes>,
    /// Per-container state by short container id.
    containers: HashMap<String, ContainerUtil>,
    error_count: u64,
}

impl std::fmt::Debug for CpuUtilCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpuUtilCollector")
            .field("id", &self.id)
            .field("containers", &self.containers.len())
            .field("error_count", &self.error_count)
            .finish()
    }
}

fn unix_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl CpuUtilCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("cpu_util"),
            platform,
            prev: None,
            containers: HashMap::new(),
            error_count: 0,
        }
    }

    /// Failed host or per-container reads (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn collect_at(&mut self, at: Instant) -> Vec<CollectedRecord> {
        let resource = match self.platform.host_resource() {
            Ok(resource) => resource,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        let now = unix_nanos();
        let mut records = self.collect_containers(&resource, now, at);
        match self.collect_host(resource, now) {
            Ok(host) => records.extend(host),
            Err(_) => self.error_count += 1,
        }
        records
    }

    fn collect_containers(
        &mut self,
        host: &HostResource,
        now: i64,
        at: Instant,
    ) -> Vec<CollectedRecord> {
        let containers = match self.platform.containers() {
            Ok(containers) => containers,
            Err(PlatformError::Unimplemented(_)) => return Vec::new(),
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        self.containers
            .retain(|id, _| containers.iter().any(|c| &c.id == id));
        let mut records = Vec::new();
        for container in containers {
            let sample = match self.platform.container_cpu_sample(&container) {
                Ok(sample) => sample,
                Err(_) => {
                    self.error_count += 1;
                    continue;
                }
            };
            let state = self
                .containers
                .entry(container.id.clone())
                .and_modify(|s| s.update(sample, at))
                .or_insert(ContainerUtil {
                    last: sample,
                    at,
                    util: None,
                });
            let (container_ctx, k8s_ctx) = container.to_host_contexts();
            let mut resource = host.clone();
            resource.container = container_ctx;
            resource.kubernetes = k8s_ctx;
            let gauge = |name: &'static str, description: &'static str, v: f64| {
                CollectedRecord::from(MetricRecord::gauge(
                    name,
                    description,
                    MetricValue::Float(v),
                    now,
                    resource.clone(),
                ))
            };
            records.push(gauge(
                CPU_UTIL_CORES,
                "cpu core number for the containers",
                sample.capacity_cores,
            ));
            if let Some([usr, sys, total]) = state.util {
                records.push(gauge(CPU_UTIL_USR, "cpu usr for the containers", usr));
                records.push(gauge(CPU_UTIL_SYS, "cpu sys for the containers", sys));
                records.push(gauge(CPU_UTIL_TOTAL, "cpu total for the containers", total));
            }
        }
        records
    }

    fn collect_host(
        &mut self,
        resource: HostResource,
        now_unix: i64,
    ) -> Result<Vec<CollectedRecord>, PlatformError> {
        let now = self.platform.cpu_stat()?;
        let cores = self.platform.cpu_cores()?;

        let mut records = vec![
            MetricRecord::gauge(
                CPU_UTIL_CORES,
                "Logical CPU count",
                MetricValue::Int(cores as i64),
                now_unix,
                resource.clone(),
            )
            .into(),
        ];

        if let Some(prev) = self.prev {
            let total_delta = now.total().saturating_sub(prev.total());
            if now.total() < prev.total() {
                // Counter reset (reboot): discard the stale baseline.
                self.prev = Some(now);
                return Ok(records);
            }
            if total_delta > 0 {
                let usr_delta = (now.user + now.nice).saturating_sub(prev.user + prev.nice);
                let sys_delta = (now.system + now.irq + now.softirq)
                    .saturating_sub(prev.system + prev.irq + prev.softirq);
                let busy_delta =
                    total_delta.saturating_sub(now.idle_total().saturating_sub(prev.idle_total()));
                let pct = |d: u64| MetricValue::Float(d as f64 / total_delta as f64 * 100.0);
                records.push(
                    MetricRecord::gauge(
                        CPU_UTIL_USR,
                        "CPU user time percentage",
                        pct(usr_delta),
                        now_unix,
                        resource.clone(),
                    )
                    .into(),
                );
                records.push(
                    MetricRecord::gauge(
                        CPU_UTIL_SYS,
                        "CPU system time percentage",
                        pct(sys_delta),
                        now_unix,
                        resource.clone(),
                    )
                    .into(),
                );
                records.push(
                    MetricRecord::gauge(
                        CPU_UTIL_TOTAL,
                        "CPU total busy percentage",
                        pct(busy_delta),
                        now_unix,
                        resource,
                    )
                    .into(),
                );
            }
        }
        self.prev = Some(now);
        Ok(records)
    }
}

impl Collector for CpuUtilCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        self.collect_at(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir proc");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel")).expect("mkdir kernel");
        std::fs::write(dir.path().join("etc/machine-id"), "m\n").expect("machine-id");
        std::fs::write(dir.path().join("etc/hostname"), "n\n").expect("hostname");
        std::fs::write(
            dir.path().join("etc/os-release"),
            "PRETTY_NAME=\"AlmaLinux 10\"\n",
        )
        .expect("os-release");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir");
        std::fs::write(dir.path().join("proc/sys/kernel/osrelease"), "6.12.0\n").expect("osr");
        std::fs::write(dir.path().join("proc/sys/kernel/random/boot_id"), "boot\n")
            .expect("boot_id");
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(dir.path()));
        (dir, platform)
    }

    /// Write a /proc/stat fixture with the given first-sample counters and
    /// two cpus.
    fn write_stat(root: &std::path::Path, user: u64, system: u64, idle: u64) {
        let content = format!(
            "cpu  {user} 0 {system} {idle} 0 0 0 0 0 0\ncpu0 {user} 0 {system} {idle} 0 0 0 0 0 0\ncpu1 {user} 0 {system} {idle} 0 0 0 0 0 0\n"
        );
        std::fs::write(root.join("proc/stat"), content).expect("proc/stat");
    }

    #[test]
    fn first_tick_emits_core_count_only() {
        let (dir, platform) = fixture_platform();
        write_stat(dir.path(), 100, 50, 800);
        let mut collector = CpuUtilCollector::new(platform);

        let records = collector.tick();
        // First sample: only the core count (no delta yet).
        assert_eq!(records.len(), 1);
        let CollectedRecord::Metric(m) = &records[0] else {
            panic!("metric");
        };
        assert_eq!(m.name, CPU_UTIL_CORES);
        assert_eq!(m.value, MetricValue::Int(2));
    }

    #[test]
    fn second_tick_computes_percentages() {
        let (dir, platform) = fixture_platform();
        write_stat(dir.path(), 100, 50, 800);
        let mut collector = CpuUtilCollector::new(platform);
        collector.tick();

        // +40 user, +10 system, +50 idle => total_delta 100, busy_delta 50.
        write_stat(dir.path(), 140, 60, 850);
        let records = collector.tick();

        let names: Vec<&str> = records
            .iter()
            .map(|r| match r {
                CollectedRecord::Metric(m) => m.name.as_str(),
                _ => "",
            })
            .collect();
        assert!(names.contains(&CPU_UTIL_USR));
        assert!(names.contains(&CPU_UTIL_SYS));
        assert!(names.contains(&CPU_UTIL_TOTAL));

        let find = |n: &str| -> f64 {
            records
                .iter()
                .find_map(|r| match r {
                    CollectedRecord::Metric(m) if m.name == n => Some(m.value.as_f64()),
                    _ => None,
                })
                .unwrap()
        };
        // usr = 40/100 = 40%, sys = 10/100 = 10%, total busy = 50/100 = 50%.
        assert!((find(CPU_UTIL_USR) - 40.0).abs() < 1e-9);
        assert!((find(CPU_UTIL_SYS) - 10.0).abs() < 1e-9);
        assert!((find(CPU_UTIL_TOTAL) - 50.0).abs() < 1e-9);
    }

    #[test]
    fn counter_reset_discards_stale_baseline() {
        let (dir, platform) = fixture_platform();
        write_stat(dir.path(), 1000, 500, 8000);
        let mut collector = CpuUtilCollector::new(platform);
        collector.tick();

        // Reboot: counters drop below the previous sample.
        write_stat(dir.path(), 10, 5, 80);
        let records = collector.tick();
        // No utilization Gauges, only the core count (no bogus interval).
        assert_eq!(records.len(), 1);
    }

    mod containers {
        use super::*;
        use crate::netns_scope::fixture::*;

        fn cgroup(root: &std::path::Path, usage: u64, user: u64, system: u64) {
            write(
                root,
                &format!("{}/cpu.stat", container_cgroup()),
                &format!("usage_usec {usage}\nuser_usec {user}\nsystem_usec {system}\n"),
            );
        }

        /// `name` -> (value, is container) of every metric.
        fn values(records: &[CollectedRecord]) -> Vec<(String, f64, bool)> {
            records
                .iter()
                .filter_map(|r| match r {
                    CollectedRecord::Metric(m) => Some((
                        m.name.clone(),
                        m.value.as_f64(),
                        container_of(m) == Some(CONTAINER_ID),
                    )),
                    _ => None,
                })
                .collect()
        }

        fn container_value(records: &[CollectedRecord], name: &str) -> Option<f64> {
            values(records)
                .into_iter()
                .find(|(n, _, c)| n == name && *c)
                .map(|(_, v, _)| v)
        }

        #[test]
        fn utilization_over_bounded_capacity() {
            let dir = host_with_container();
            let root = dir.path();
            write(
                root,
                "proc/stat",
                "cpu  1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 0 0 0 0\ncpu2 0 0 0 0 0 0 0 0 0 0\ncpu3 0 0 0 0 0 0 0 0 0 0\n",
            );
            let cg = container_cgroup();
            // Quota of 2 cores on a 0-7 cpuset: capacity 2.
            write(root, &format!("{cg}/cpu.max"), "200000 100000\n");
            write(root, &format!("{cg}/cpuset.cpus.effective"), "0-7\n");
            cgroup(root, 1_000_000, 600_000, 400_000);
            let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
            let mut collector = CpuUtilCollector::new(platform);
            let t0 = Instant::now();

            let first = collector.collect_at(t0);
            assert_eq!(container_value(&first, CPU_UTIL_CORES), Some(2.0));
            assert_eq!(
                container_value(&first, CPU_UTIL_TOTAL),
                None,
                "no baseline yet"
            );

            // 10 s on 2 cores = 20 s of capacity; 5 s used (3 usr + 1 sys).
            cgroup(root, 6_000_000, 3_600_000, 1_400_000);
            let second = collector.collect_at(t0 + Duration::from_secs(10));
            assert_eq!(container_value(&second, CPU_UTIL_TOTAL), Some(25.0));
            assert_eq!(container_value(&second, CPU_UTIL_USR), Some(15.0));
            assert_eq!(container_value(&second, CPU_UTIL_SYS), Some(5.0));
            assert!(
                values(&second)
                    .iter()
                    .any(|(n, _, c)| n == CPU_UTIL_CORES && !c),
                "host series still emitted"
            );

            // Under a second later: the last utilization, baseline untouched.
            cgroup(root, 6_500_000, 3_900_000, 1_600_000);
            let early = collector.collect_at(t0 + Duration::from_millis(10_500));
            assert_eq!(container_value(&early, CPU_UTIL_TOTAL), Some(25.0));

            // Counter reset: keep the last value, re-baseline.
            cgroup(root, 100, 60, 40);
            let reset = collector.collect_at(t0 + Duration::from_secs(20));
            assert_eq!(container_value(&reset, CPU_UTIL_TOTAL), Some(25.0));
            // Next interval is measured from the reset sample: 2 s of 20.
            cgroup(root, 2_000_100, 1_000_060, 1_000_040);
            let after = collector.collect_at(t0 + Duration::from_secs(30));
            assert_eq!(container_value(&after, CPU_UTIL_TOTAL), Some(10.0));
        }

        #[test]
        fn unbounded_quota_uses_the_cpuset_and_vanished_containers_are_dropped() {
            let dir = host_with_container();
            let root = dir.path();
            write(
                root,
                "proc/stat",
                "cpu  1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n",
            );
            let cg = container_cgroup();
            write(root, &format!("{cg}/cpu.max"), "max 100000\n");
            write(root, &format!("{cg}/cpuset.cpus.effective"), "0-2,5\n");
            cgroup(root, 0, 0, 0);
            let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
            let mut collector = CpuUtilCollector::new(platform);
            let first = collector.collect_at(Instant::now());
            assert_eq!(container_value(&first, CPU_UTIL_CORES), Some(4.0));
            assert_eq!(collector.containers.len(), 1);

            std::fs::remove_dir_all(root.join(&cg)).unwrap();
            let gone = collector.collect_at(Instant::now());
            assert!(values(&gone).iter().all(|(_, _, c)| !c));
            assert!(collector.containers.is_empty());
        }

        #[test]
        fn unreadable_container_is_counted_not_fatal() {
            let dir = host_with_container();
            let root = dir.path();
            write(
                root,
                "proc/stat",
                "cpu  1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n",
            );
            let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
            let mut collector = CpuUtilCollector::new(platform);
            let records = collector.tick();
            assert!(values(&records).iter().all(|(_, _, c)| !c));
            assert!(!records.is_empty(), "host cores");
            assert_eq!(collector.error_count(), 1, "missing cpu.stat");
        }
    }
}
