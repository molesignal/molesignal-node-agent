//! `netdev` metric collector: per-interface network traffic counters
//! from `/proc/net/dev` of the host and of every container's network
//! namespace (`/proc/<init pid>/net/dev`), emitted as cumulative Sums.
//! Devices pass a device include/exclude filter.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use host_observe::resource::HostResource;
use node_platform::{NetDevEntry, Platform, PlatformError};

use crate::ValueFilter;
use crate::netns_scope::container_netns;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric names.
const RECEIVE_BYTES: &str = "molesignal_host_netdev_receive_bytes_total";
const RECEIVE_PACKETS: &str = "molesignal_host_netdev_receive_packets_total";
const RECEIVE_ERRORS: &str = "molesignal_host_netdev_receive_errors_total";
const RECEIVE_DROPPED: &str = "molesignal_host_netdev_receive_dropped_total";
const RECEIVE_FIFO: &str = "molesignal_host_netdev_receive_fifo_total";
const RECEIVE_FRAME: &str = "molesignal_host_netdev_receive_frame_total";
const RECEIVE_COMPRESSED: &str = "molesignal_host_netdev_receive_compressed_total";
const RECEIVE_MULTICAST: &str = "molesignal_host_netdev_receive_multicast_total";
const TRANSMIT_BYTES: &str = "molesignal_host_netdev_transmit_bytes_total";
const TRANSMIT_PACKETS: &str = "molesignal_host_netdev_transmit_packets_total";
const TRANSMIT_ERRORS: &str = "molesignal_host_netdev_transmit_errors_total";
const TRANSMIT_DROPPED: &str = "molesignal_host_netdev_transmit_dropped_total";
const TRANSMIT_FIFO: &str = "molesignal_host_netdev_transmit_fifo_total";
const TRANSMIT_COLLS: &str = "molesignal_host_netdev_transmit_colls_total";
const TRANSMIT_CARRIER: &str = "molesignal_host_netdev_transmit_carrier_total";
const TRANSMIT_COMPRESSED: &str = "molesignal_host_netdev_transmit_compressed_total";

/// Emits 16 cumulative Sums per interface every tick.
pub struct NetdevCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Device include/exclude filter.
    devices: ValueFilter,
    /// Cumulative interval start for the per-interface counters.
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for NetdevCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netdev"),
            platform,
            devices: ValueFilter::default(),
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    /// Restrict the interfaces reported (device include/exclude).
    pub fn with_device_filter(mut self, devices: ValueFilter) -> Self {
        self.devices = devices;
        self
    }

    /// Failed host ticks plus skipped containers (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass: 16 cumulative Sums per interface. A host read
    /// failure fails the tick; a container read failure skips that
    /// container.
    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let entries = self.platform.netdev()?;
        let host = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::with_capacity(entries.len() * 16);
        self.emit(&mut records, entries, &host, now);
        for netns in container_netns(self.platform.as_ref(), &host, &mut self.error_count) {
            match self.platform.netdev_of(netns.pid) {
                Ok(entries) => self.emit(&mut records, entries, &netns.resource, now),
                Err(_) => self.error_count += 1,
            }
        }
        Ok(records)
    }

    fn emit(
        &self,
        records: &mut Vec<CollectedRecord>,
        entries: Vec<NetDevEntry>,
        resource: &HostResource,
        now: i64,
    ) {
        for entry in entries {
            if !self.devices.matches(&entry.device) {
                continue;
            }
            for (name, value) in device_metrics(&entry) {
                let mut record = MetricRecord::cumulative_sum(
                    name,
                    "Network device statistic.",
                    MetricValue::Int(value as i64),
                    true,
                    now,
                    self.started_unix_nano,
                    resource.clone(),
                );
                record
                    .labels
                    .insert("device".to_string(), entry.device.clone());
                records.push(record.into());
            }
        }
    }
}

impl Collector for NetdevCollector {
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

/// Map one interface's counters to its 16 `(metric name, value)` pairs.
fn device_metrics(entry: &NetDevEntry) -> [(&'static str, u64); 16] {
    [
        (RECEIVE_BYTES, entry.rx_bytes),
        (RECEIVE_PACKETS, entry.rx_packets),
        (RECEIVE_ERRORS, entry.rx_errors),
        (RECEIVE_DROPPED, entry.rx_dropped),
        (RECEIVE_FIFO, entry.rx_fifo),
        (RECEIVE_FRAME, entry.rx_frame),
        (RECEIVE_COMPRESSED, entry.rx_compressed),
        (RECEIVE_MULTICAST, entry.rx_multicast),
        (TRANSMIT_BYTES, entry.tx_bytes),
        (TRANSMIT_PACKETS, entry.tx_packets),
        (TRANSMIT_ERRORS, entry.tx_errors),
        (TRANSMIT_DROPPED, entry.tx_dropped),
        (TRANSMIT_FIFO, entry.tx_fifo),
        (TRANSMIT_COLLS, entry.tx_colls),
        (TRANSMIT_CARRIER, entry.tx_carrier),
        (TRANSMIT_COMPRESSED, entry.tx_compressed),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::{MetricKind, Temporality};

    /// Returns the platform plus the tempdir that must outlive it.
    fn fixture_platform() -> (tempfile::TempDir, Arc<dyn Platform>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random")).expect("mkdir boot");
        std::fs::create_dir_all(dir.path().join("proc/net")).expect("mkdir net");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(
            dir.path().join("proc/net/dev"),
            "Inter-|   Receive                                                |  Transmit\n\
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                lo:  1000       10    0    0    0     0          0         0      1000       10    0    0    0     0       0          0\n\
              eth0: 2000       20    1    2    3     4          5         6      3000       30    7    8    9    10      11         12\n",
        )
        .expect("netdev");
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
        name: &str,
        device: &str,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => {
                (m.labels.get("device") == Some(&device.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn emits_per_interface_counters() {
        let (_dir, platform) = fixture_platform();
        let mut collector = NetdevCollector::new(platform);
        assert_eq!(collector.id().as_str(), "netdev");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // 2 interfaces x 16 = 32 records.
        assert_eq!(
            records.len(),
            32,
            "collect error: {:?}",
            collector.collect().err()
        );
        assert_eq!(collector.error_count(), 0);

        let eth0_rx_bytes = find(&records, RECEIVE_BYTES, "eth0").expect("eth0 rx bytes");
        assert_eq!(eth0_rx_bytes.value, MetricValue::Int(2000));
        assert_eq!(eth0_rx_bytes.kind, MetricKind::Sum);
        assert_eq!(eth0_rx_bytes.temporality, Some(Temporality::Cumulative));
        assert_eq!(eth0_rx_bytes.monotonic, Some(true));

        assert_eq!(
            find(&records, RECEIVE_MULTICAST, "eth0")
                .expect("eth0 rx multicast")
                .value,
            MetricValue::Int(6)
        );
        assert_eq!(
            find(&records, TRANSMIT_COLLS, "eth0")
                .expect("eth0 tx colls")
                .value,
            MetricValue::Int(10)
        );
        assert_eq!(
            find(&records, TRANSMIT_COMPRESSED, "lo")
                .expect("lo tx compressed")
                .value,
            MetricValue::Int(0)
        );

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("netdev emits metrics only")
            };
            m.validate().expect("valid cumulative sum");
        }
    }

    const NETDEV_HEADER: &str = "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n";

    fn netdev_line(dev: &str, rx_bytes: u64) -> String {
        format!("{dev}: {rx_bytes} 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n")
    }

    #[test]
    fn container_netns_and_device_filter() {
        use crate::netns_scope::fixture::{self, CONTAINER_ID, CONTAINER_PID, container_of};
        let dir = fixture::host_with_container();
        let root = dir.path();
        let host = [("lo", 1), ("eth0", 100), ("docker0", 2), ("veth12ab", 3)]
            .iter()
            .map(|(d, b)| netdev_line(d, *b))
            .collect::<String>();
        fixture::write(root, "proc/net/dev", &format!("{NETDEV_HEADER}{host}"));
        fixture::write(
            root,
            &format!("proc/{CONTAINER_PID}/net/dev"),
            &format!(
                "{NETDEV_HEADER}{}{}",
                netdev_line("lo", 5),
                netdev_line("eth0", 200)
            ),
        );
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(root));
        let filter =
            ValueFilter::new("", crate::value_filter::defaults::NETDEV_DEVICE_EXCLUDED).unwrap();
        let mut collector = NetdevCollector::new(platform).with_device_filter(filter);
        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);

        let rx: Vec<(Option<&str>, &str, &MetricValue)> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) if m.name == RECEIVE_BYTES => {
                    Some((container_of(m), m.labels["device"].as_str(), &m.value))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            rx,
            vec![
                (None, "eth0", &MetricValue::Int(100)),
                (Some(CONTAINER_ID), "eth0", &MetricValue::Int(200)),
            ],
            "lo/docker*/veth* dropped in both namespaces"
        );
    }

    #[test]
    fn unreadable_container_is_skipped_not_fatal() {
        use crate::netns_scope::fixture;
        let dir = fixture::host_with_container();
        fixture::write(
            dir.path(),
            "proc/net/dev",
            &format!("{NETDEV_HEADER}{}", netdev_line("eth0", 100)),
        );
        // No proc/<pid>/net/dev: the container exited after discovery.
        let platform = Arc::new(node_platform::LinuxProcfsPlatform::with_root(dir.path()));
        let mut collector = NetdevCollector::new(platform);
        assert_eq!(collector.tick().len(), 16);
        assert_eq!(collector.error_count(), 1);
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector = NetdevCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
