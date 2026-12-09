//! `memory_events` metric collector: per-container cgroup
//! `memory.events` counters, emitted as one Gauge per kernel-defined key
//! (`low`, `high`, `max`, `oom`, `oom_kill`, ...) with a container resource
//! context. Keys pass the include/exclude filter
//! (`MS_MEMORY_EVENTS_INCLUDED` / `MS_MEMORY_EVENTS_EXCLUDED`).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::ValueFilter;
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const MEMORY_EVENTS_PREFIX: &str = "molesignal_host_memory_events_";

/// Emits a Gauge per cgroup `memory.events` key for every running container.
pub struct MemoryEventsCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Key include/exclude filter.
    keys: ValueFilter,
    error_count: u64,
}

impl std::fmt::Debug for MemoryEventsCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryEventsCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemoryEventsCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("memory_events"),
            platform,
            keys: ValueFilter::default(),
            error_count: 0,
        }
    }

    /// Restrict the keys reported (include/exclude filters).
    pub fn with_key_filter(mut self, keys: ValueFilter) -> Self {
        self.keys = keys;
        self
    }

    /// Number of per-container reads that failed (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass; a per-container read failure is counted and that
    /// container is skipped, never failing the whole tick.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let containers = self.platform.containers()?;
        let host_resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for container in containers {
            let events = match self
                .platform
                .cgroup_memory_events(&container.cgroup_path, container.version)
            {
                Ok(events) => events,
                Err(_) => {
                    self.error_count += 1;
                    continue;
                }
            };
            let (container_ctx, k8s_ctx) = container.to_host_contexts();
            let mut resource = host_resource.clone();
            resource.container = container_ctx;
            resource.kubernetes = k8s_ctx;
            for (key, value) in events {
                if !self.keys.matches(&key) {
                    continue;
                }
                records.push(
                    MetricRecord::gauge(
                        format!("{MEMORY_EVENTS_PREFIX}{key}"),
                        format!("memory events {key}"),
                        MetricValue::Int(value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
        }
        Ok(records)
    }
}

impl Collector for MemoryEventsCollector {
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
        std::fs::write(
            scope.join("memory.events"),
            "low 0\nhigh 0\nmax 3\noom_kill 1\n",
        )
        .expect("events");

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
    fn emits_one_gauge_per_memory_event_key() {
        let (_dir, platform) = fixture_platform();
        let mut collector = MemoryEventsCollector::new(platform);
        assert_eq!(collector.id().as_str(), "memory_events");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(records.len(), 4);
        assert_eq!(collector.error_count(), 0);

        let max = find(&records, "molesignal_host_memory_events_max").expect("max");
        assert_eq!(max.value, MetricValue::Int(3));
        assert_eq!(
            max.resource
                .container
                .as_ref()
                .and_then(|c| c.id.as_deref()),
            Some("aaaaaaaaaaaa")
        );
        assert_eq!(
            find(&records, "molesignal_host_memory_events_oom_kill")
                .expect("oom_kill")
                .value,
            MetricValue::Int(1)
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("memory_events emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn key_filter() {
        let (_dir, platform) = fixture_platform();
        let filter = ValueFilter::new("max|oom", "oom_kill").unwrap();
        let mut collector = MemoryEventsCollector::new(platform).with_key_filter(filter);
        let names: Vec<String> = collector
            .tick()
            .into_iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m.name),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["molesignal_host_memory_events_max"]);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            MemoryEventsCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
