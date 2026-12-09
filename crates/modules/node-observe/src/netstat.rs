//! `netstat` metric collector: `Tcp`/`TcpExt` counters from
//! `/proc/net/netstat` and `/proc/net/snmp` of the host and of every
//! container's network namespace, emitted as Gauges. Keys
//! (`<protocol>_<name>`, e.g. `TcpExt_ListenDrops`) pass a key
//! include/exclude filter.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use host_observe::resource::HostResource;
use node_platform::{NetstatSection, Platform, PlatformError};

use crate::ValueFilter;
use crate::netns_scope::container_netns;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const NETSTAT_PREFIX: &str = "molesignal_host_netstat_";

/// Emits a Gauge per `{Tcp,TcpExt}_{name}` counter every tick.
pub struct NetstatCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Key include/exclude filter over `<protocol>_<name>`.
    keys: ValueFilter,
    error_count: u64,
}

impl std::fmt::Debug for NetstatCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetstatCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetstatCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netstat"),
            platform,
            keys: ValueFilter::default(),
            error_count: 0,
        }
    }

    /// Restrict the counters reported (key include/exclude).
    pub fn with_key_filter(mut self, keys: ValueFilter) -> Self {
        self.keys = keys;
        self
    }

    /// Failed host ticks plus skipped containers (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. A host read failure fails the tick; a container
    /// read failure skips that container and counts as an error.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let sections = self.platform.netstat()?;
        let host = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        self.emit(&mut records, sections, &host, now);
        for netns in container_netns(self.platform.as_ref(), &host, &mut self.error_count) {
            match self.platform.netstat_of(netns.pid) {
                Ok(sections) => self.emit(&mut records, sections, &netns.resource, now),
                Err(_) => self.error_count += 1,
            }
        }
        Ok(records)
    }

    fn emit(
        &self,
        records: &mut Vec<CollectedRecord>,
        sections: Vec<NetstatSection>,
        resource: &HostResource,
        now: i64,
    ) {
        for section in sections {
            for (name, value) in section.fields {
                let key = format!("{}_{}", section.protocol, name);
                if !self.keys.matches(&key) {
                    continue;
                }
                records.push(
                    MetricRecord::gauge(
                        format!("{NETSTAT_PREFIX}{key}"),
                        format!("statistic {}{}.", section.protocol, name),
                        MetricValue::Int(value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
        }
    }
}

impl Collector for NetstatCollector {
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
        std::fs::create_dir_all(dir.path().join("proc/net")).expect("mkdir net");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/net/netstat"),
            "TcpExt: SyncookiesSent SyncookiesRecv\nTcpExt: 1 2\nIpExt: InNoRoutes\nIpExt: 0\n",
        )
        .expect("netstat");
        std::fs::write(
            dir.path().join("proc/net/snmp"),
            "Tcp: RtoAlgorithm MaxConn\nTcp: 1 -1\nUdp: InDatagrams\nUdp: 0\n",
        )
        .expect("snmp");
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
    fn emits_tcp_and_tcpext_gauges() {
        let (_dir, platform) = fixture_platform();
        let mut collector = NetstatCollector::new(platform);
        assert_eq!(collector.id().as_str(), "netstat");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // TcpExt(2) + Tcp(2) = 4; IpExt and Udp are filtered out.
        assert_eq!(records.len(), 4);
        assert_eq!(collector.error_count(), 0);

        assert_eq!(
            find(&records, "molesignal_host_netstat_TcpExt_SyncookiesSent")
                .expect("SyncookiesSent")
                .value,
            MetricValue::Int(1)
        );
        // Negative MaxConn is preserved.
        assert_eq!(
            find(&records, "molesignal_host_netstat_Tcp_MaxConn")
                .expect("MaxConn")
                .value,
            MetricValue::Int(-1)
        );
        assert!(find(&records, "molesignal_host_netstat_Udp_InDatagrams").is_none());

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("netstat emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Gauge);
            m.validate().expect("valid gauge");
        }
    }

    #[test]
    fn container_netns_and_key_filter() {
        use crate::netns_scope::fixture::{self, CONTAINER_ID, CONTAINER_PID, container_of};
        let dir = fixture::host_with_container();
        let root = dir.path();
        for prefix in ["proc".to_string(), format!("proc/{CONTAINER_PID}")] {
            let v = if prefix == "proc" { 1 } else { 9 };
            fixture::write(
                root,
                &format!("{prefix}/net/netstat"),
                &format!("TcpExt: ListenDrops ListenOverflows\nTcpExt: {v} {v}\n"),
            );
            fixture::write(
                root,
                &format!("{prefix}/net/snmp"),
                &format!("Tcp: RetransSegs\nTcp: {v}\n"),
            );
        }
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
        let filter = ValueFilter::new("Listen|Retrans", "Overflows").unwrap();
        let mut collector = NetstatCollector::new(platform).with_key_filter(filter);
        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);
        let mut got: Vec<(Option<&str>, &str, &MetricValue)> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some((container_of(m), m.name.as_str(), &m.value)),
                _ => None,
            })
            .collect();
        got.sort_by_key(|(c, n, _)| (*c, *n));
        assert_eq!(
            got,
            vec![
                (
                    None,
                    "molesignal_host_netstat_TcpExt_ListenDrops",
                    &MetricValue::Int(1)
                ),
                (
                    None,
                    "molesignal_host_netstat_Tcp_RetransSegs",
                    &MetricValue::Int(1)
                ),
                (
                    Some(CONTAINER_ID),
                    "molesignal_host_netstat_TcpExt_ListenDrops",
                    &MetricValue::Int(9)
                ),
                (
                    Some(CONTAINER_ID),
                    "molesignal_host_netstat_Tcp_RetransSegs",
                    &MetricValue::Int(9)
                ),
            ]
        );
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector = NetstatCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
