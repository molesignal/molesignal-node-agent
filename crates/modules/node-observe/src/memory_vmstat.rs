//! `memory_vmstat` metric collector: host `/proc/vmstat` and
//! per-container cgroup `memory.stat` counters, emitted as one Gauge per
//! kernel-defined key. Keys pass separate host and container include/exclude
//! filters (`MS_VMSTAT_{INCLUDED,EXCLUDED}_ON_{HOST,CONTAINER}`). A host
//! read failure still emits the container slice.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::ValueFilter;
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const VMSTAT_PREFIX: &str = "molesignal_host_memory_vmstat_";

/// Emits a Gauge per `/proc/vmstat` key every tick.
pub struct MemoryVmstatCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Host key include/exclude filter.
    host_keys: ValueFilter,
    /// Container key include/exclude filter.
    container_keys: ValueFilter,
    error_count: u64,
}

impl std::fmt::Debug for MemoryVmstatCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryVmstatCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemoryVmstatCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("memory_vmstat"),
            platform,
            host_keys: ValueFilter::default(),
            container_keys: ValueFilter::default(),
            error_count: 0,
        }
    }

    /// Restrict the keys reported for the host and for containers.
    pub fn with_key_filters(mut self, host: ValueFilter, container: ValueFilter) -> Self {
        self.host_keys = host;
        self.container_keys = container;
        self
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. Each slice is best-effort: a host read failure
    /// or a per-container read failure is counted but never drops the
    /// other records (the container slice is still returned when
    /// `/proc/vmstat` fails).
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let host_resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();

        // Host slice: /proc/vmstat.
        let host_entries = self.platform.vmstat().unwrap_or_else(|_| {
            self.error_count += 1;
            Vec::new()
        });
        for entry in host_entries {
            if !self.host_keys.matches(&entry.key) {
                continue;
            }
            records.push(
                MetricRecord::gauge(
                    format!("{VMSTAT_PREFIX}{}", entry.key),
                    format!("/proc/vmstat {}", entry.key),
                    MetricValue::Int(entry.value),
                    now,
                    host_resource.clone(),
                )
                .into(),
            );
        }

        // Container slice: cgroup memory.stat passthrough.
        match self.platform.containers() {
            Ok(containers) => {
                for container in containers {
                    let stat = match self
                        .platform
                        .cgroup_memory_stat(&container.cgroup_path, container.version)
                    {
                        Ok(stat) => stat,
                        Err(_) => {
                            self.error_count += 1;
                            continue;
                        }
                    };
                    let (container_ctx, k8s_ctx) = container.to_host_contexts();
                    let mut resource = host_resource.clone();
                    resource.container = container_ctx;
                    resource.kubernetes = k8s_ctx;
                    for (key, value) in stat {
                        if !self.container_keys.matches(&key) {
                            continue;
                        }
                        records.push(
                            MetricRecord::gauge(
                                format!("{VMSTAT_PREFIX}{key}"),
                                format!("cgroup memory.stat {key}"),
                                MetricValue::Int(value),
                                now,
                                resource.clone(),
                            )
                            .into(),
                        );
                    }
                }
            }
            Err(_) => self.error_count += 1,
        }

        Ok(records)
    }
}

impl Collector for MemoryVmstatCollector {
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
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/vmstat"),
            "pgfault 123456\npgmajfault 42\nnr_free_pages 100000\n",
        )
        .expect("vmstat");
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
    fn emits_one_gauge_per_vmstat_key() {
        let (_dir, platform) = fixture_platform();
        let mut collector = MemoryVmstatCollector::new(platform);
        assert_eq!(collector.id().as_str(), "memory_vmstat");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(records.len(), 3);
        assert_eq!(collector.error_count(), 0);

        assert_eq!(
            find(&records, "molesignal_host_memory_vmstat_pgfault")
                .expect("pgfault")
                .value,
            MetricValue::Int(123456)
        );
        assert_eq!(
            find(&records, "molesignal_host_memory_vmstat_pgmajfault")
                .expect("pgmajfault")
                .value,
            MetricValue::Int(42)
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("vmstat emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn host_and_container_filters_and_host_failure_keeps_containers() {
        use crate::netns_scope::fixture::{self, CONTAINER_ID, container_of};
        let dir = fixture::host_with_container();
        let root = dir.path();
        fixture::write(
            root,
            "sys/fs/cgroup/system.slice/docker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope/memory.stat",
            "active_anon 1\ntotal_active_anon 2\nfile 3\n",
        );
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
        let host = ValueFilter::new("nr_free_pages", "total").unwrap();
        let container = ValueFilter::new("active_anon|file", "total").unwrap();
        let mut collector =
            MemoryVmstatCollector::new(platform.clone()).with_key_filters(host, container);

        // No /proc/vmstat: the container slice still comes through.
        let records = collector.tick();
        assert_eq!(collector.error_count(), 1);
        let got: Vec<(Option<&str>, &str)> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some((container_of(m), m.name.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    Some(CONTAINER_ID),
                    "molesignal_host_memory_vmstat_active_anon"
                ),
                (Some(CONTAINER_ID), "molesignal_host_memory_vmstat_file"),
            ]
        );

        fixture::write(root, "proc/vmstat", "nr_free_pages 9\npgfault 1\n");
        let records = collector.tick();
        assert!(find(&records, "molesignal_host_memory_vmstat_nr_free_pages").is_some());
        assert!(find(&records, "molesignal_host_memory_vmstat_pgfault").is_none());
        assert_eq!(records.len(), 3);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            MemoryVmstatCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }

    #[test]
    fn emits_container_memory_stat_with_resource_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(dir.path().join("proc/vmstat"), "pgfault 1\n").expect("vmstat");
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

        // cgroup v2 tree with one running docker container.
        let root = dir.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&root).expect("cgroup root");
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").expect("controllers");
        let scope = root.join(
            "system.slice/docker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
        );
        std::fs::create_dir_all(&scope).expect("scope");
        std::fs::write(scope.join("cgroup.procs"), "7\n").expect("procs");
        std::fs::write(scope.join("memory.stat"), "anon 4096\nfile 8192\n").expect("memory.stat");

        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(dir.path()));
        let mut collector = MemoryVmstatCollector::new(platform);
        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);

        let anon = find(&records, "molesignal_host_memory_vmstat_anon").expect("anon");
        assert_eq!(anon.value, MetricValue::Int(4096));
        assert_eq!(
            anon.resource
                .container
                .as_ref()
                .and_then(|c| c.id.as_deref()),
            Some("aaaaaaaaaaaa")
        );

        let host_pgfault = find(&records, "molesignal_host_memory_vmstat_pgfault").expect("host");
        assert_eq!(host_pgfault.value, MetricValue::Int(1));
        assert!(host_pgfault.resource.container.is_none());
    }
}
