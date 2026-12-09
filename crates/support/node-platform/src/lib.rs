//! node-platform: read-only platform port (procfs/sysfs/cgroup/container/
//! symbols).
//!
//! Platform data access only — no metric naming or event business rules.
//! `node-observe` consumes this crate through the `Platform` trait; the
//! implementation can be pointed at an alternate root (test root prefix).

pub mod cache;
pub mod cgroup;
pub mod cgroupstats;
pub mod clock;
pub mod container;
pub mod container_netns;
pub mod cpu;
pub mod cpu_sample;
pub mod dcb;
pub mod disk;
pub mod kmsg;
pub mod ksym;
pub mod linkstatus;
pub mod memory;
pub mod mount;
pub mod net;
pub mod netlink;
pub mod process;
pub mod procfs;
pub mod qdisc;
pub mod rdma;
pub mod runtime_meta;
pub mod sysfs;
pub mod tasks;
pub mod usym;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use host_observe::resource::HostResource;
use thiserror::Error;

pub use cache::TtlCache;
pub use cgroup::{CgroupContext, ContainerRuntime};
pub use cgroupstats::CgroupLoad;
pub use container::{CgroupMemoryUsage, CgroupVersion, Container};
pub use container_netns::NetnsIdentity;
pub use cpu::CpuTimes;
pub use cpu_sample::ContainerCpuSample;
pub use dcb::DcbPfc;
pub use disk::{DiskstatsEntry, SECTOR_SIZE};
pub use linkstatus::{LinkStatusChange, LinkUpdate, changed};
pub use memory::{BuddyInfoEntry, MemInfoEntry, VmstatEntry};
pub use mount::MountEntry;
pub use net::{ArpStats, NetDevEntry, NetstatSection, PAGE_SIZE, Sockstat};
pub use process::ProcessRss;
pub use qdisc::QdiscStats;
pub use rdma::{RdmaPortStat, RdmaStats};
pub use sysfs::NetInterface;
pub use tasks::{StackScope, TaskStates};

/// Version the agent reports everywhere (`version`, `--version`, `service.version`,
/// `agent.version`): the MoleSignal product version a release build passes in
/// `PRODUCT_VERSION`, otherwise the crate version.
pub const AGENT_VERSION: &str = match option_env!("PRODUCT_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Platform access error.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("platform feature `{0}` is not implemented yet")]
    Unimplemented(&'static str),
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("malformed content in {path}: {detail}")]
    Malformed { path: PathBuf, detail: String },
}

/// `/proc/loadavg` reading (1/5/15-minute load, runnable/thread counts and
/// the pid of the most recently created process).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Loadavg {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub running_threads: u64,
    pub total_threads: u64,
    pub last_pid: u64,
}

/// TCP memory usage and limit (pages/bytes) from `/proc/net/sockstat` and the
/// `net.ipv4.tcp_mem` sysctl.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMemory {
    /// Current TCP protocol memory allocation, in pages.
    pub usage_pages: u64,
    /// Same allocation in bytes (`usage_pages * PAGE_SIZE`).
    pub usage_bytes: u64,
    /// `tcp_mem` high watermark, in pages.
    pub limit_pages: u64,
}

/// Read-only platform port.
///
/// Each capability is added as its own trait method; implementations can be
/// pointed at an alternate root for fixture tests.
pub trait Platform: Send + Sync {
    /// v1 resource contract for this host (stable `host.id` and
    /// `service.version`).
    fn host_resource(&self) -> Result<HostResource, PlatformError>;

    /// Stable id of the current boot; changes on node reboot and is used to
    /// detect counter resets.
    fn boot_id(&self) -> Result<Option<String>, PlatformError>;

    /// Current load average.
    fn loadavg(&self) -> Result<Loadavg, PlatformError>;

    /// cgroup entity context for a process (container/Pod/systemd/bare-metal).
    fn cgroup(&self, pid: u32) -> Result<CgroupContext, PlatformError>;

    /// cgroup v1 runnable/uninterruptible task counts via generic netlink
    /// (Linux-only; cgroup v2 has no equivalent).
    fn cgroup_load(&self, path: &str) -> Result<CgroupLoad, PlatformError>;

    /// Running containers discovered from the cgroup filesystem (v1/v2).
    fn containers(&self) -> Result<Vec<Container>, PlatformError>;

    /// `cpu.stat` key/value counters for a container cgroup.
    fn cgroup_cpu_stat(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError>;

    /// Total CPU usage of a container cgroup in nanoseconds.
    fn cgroup_cpu_usage_ns(&self, path: &str, version: CgroupVersion)
    -> Result<i64, PlatformError>;

    /// `memory.stat` key/value counters for a container cgroup.
    fn cgroup_memory_stat(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError>;

    /// `memory.events` key/value counters for a container cgroup.
    fn cgroup_memory_events(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError>;

    /// Current/limit memory usage of a container cgroup, in bytes (`max` is
    /// `None` when unlimited).
    fn cgroup_memory_usage(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<container::CgroupMemoryUsage, PlatformError>;

    /// OOM host-memory snapshot keys from `/proc/meminfo` (whitelisted,
    /// bytes).
    fn oom_meminfo(&self) -> Result<Vec<memory::MemInfoEntry>, PlatformError>;

    /// Whole-node cumulative CPU times.
    fn cpu_stat(&self) -> Result<CpuTimes, PlatformError>;

    /// Logical CPU count.
    fn cpu_cores(&self) -> Result<usize, PlatformError>;

    /// TCP memory usage and limit.
    fn tcp_memory(&self) -> Result<TcpMemory, PlatformError>;

    /// Free page blocks per node/zone/order from `/proc/buddyinfo`.
    fn buddyinfo(&self) -> Result<Vec<BuddyInfoEntry>, PlatformError>;

    /// Kernel-defined counters from `/proc/vmstat` (key/value pairs).
    fn vmstat(&self) -> Result<Vec<VmstatEntry>, PlatformError>;

    /// Per-device cumulative I/O counters from `/proc/diskstats`.
    fn diskstats(&self) -> Result<Vec<DiskstatsEntry>, PlatformError>;

    /// Per-interface network counters from `/proc/net/dev`.
    fn netdev(&self) -> Result<Vec<NetDevEntry>, PlatformError>;

    /// Socket usage from `/proc/net/sockstat`.
    fn sockstat(&self) -> Result<Sockstat, PlatformError>;

    /// `Tcp`/`TcpExt` counters from `/proc/net/netstat` + `/proc/net/snmp`.
    fn netstat(&self) -> Result<Vec<NetstatSection>, PlatformError>;

    /// ARP table/cache statistics.
    fn arp(&self) -> Result<ArpStats, PlatformError>;

    /// Mount points and read-only flags from `/proc/self/mountinfo`.
    fn mounts(&self) -> Result<Vec<MountEntry>, PlatformError>;

    /// Network interfaces from `/sys/class/net`.
    fn net_interfaces(&self) -> Result<Vec<NetInterface>, PlatformError>;

    /// One per-interface statistic counter (`statistics/<stat>`).
    fn net_stat(&self, iface: &str, stat: &str) -> Result<u64, PlatformError>;

    /// Queuing discipline statistics via rtnetlink (Linux-only).
    fn qdisc(&self) -> Result<Vec<QdiscStats>, PlatformError>;

    /// DCB PFC counters via rtnetlink (Linux-only).
    fn dcb(&self) -> Result<Vec<DcbPfc>, PlatformError>;

    /// RDMA port statistics via the RDMA netlink family (Linux-only).
    fn rdma(&self) -> Result<Vec<RdmaStats>, PlatformError>;

    /// First process of a container's cgroup; its `/proc/<pid>/net/*` files
    /// describe the container's network namespace.
    fn container_init_pid(&self, _container: &Container) -> Result<u32, PlatformError> {
        Err(PlatformError::Unimplemented("container_init_pid"))
    }

    /// `/proc/<pid>/net/dev`: interfaces of that process's network namespace.
    fn netdev_of(&self, _pid: u32) -> Result<Vec<NetDevEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("netdev_of"))
    }

    /// `/proc/<pid>/net/sockstat`.
    fn sockstat_of(&self, _pid: u32) -> Result<Sockstat, PlatformError> {
        Err(PlatformError::Unimplemented("sockstat_of"))
    }

    /// `/proc/<pid>/net/{netstat,snmp}` `Tcp`/`TcpExt` sections.
    fn netstat_of(&self, _pid: u32) -> Result<Vec<NetstatSection>, PlatformError> {
        Err(PlatformError::Unimplemented("netstat_of"))
    }

    /// ARP table entries of `/proc/<pid>/net/arp`.
    fn arp_entries_of(&self, _pid: u32) -> Result<u64, PlatformError> {
        Err(PlatformError::Unimplemented("arp_entries_of"))
    }

    /// Network namespace (inum + cookie) of a running container, for
    /// attributing kernel events that only carry netns identity.
    fn container_netns(&self, _container: &Container) -> Result<NetnsIdentity, PlatformError> {
        Err(PlatformError::Unimplemented("container_netns"))
    }

    /// Read the container's css sync files so an attached css probe
    /// reports its cgroup subsystem-state addresses; returns how many
    /// files were read.
    fn trigger_container_css_sync(&self, _container: &Container) -> Result<usize, PlatformError> {
        Err(PlatformError::Unimplemented("trigger_container_css_sync"))
    }

    /// The `n` processes with the largest resident memory, descending.
    fn top_rss_processes(&self, _n: usize) -> Result<Vec<ProcessRss>, PlatformError> {
        Err(PlatformError::Unimplemented("top_rss_processes"))
    }

    /// Task state counts of a container cgroup.
    fn container_task_states(&self, _container: &Container) -> Result<TaskStates, PlatformError> {
        Err(PlatformError::Unimplemented("container_task_states"))
    }

    /// D-state kernel stacks in a container or on the host (the `dload`
    /// stack-dump format; empty when none).
    fn uninterruptible_stacks(&self, _scope: StackScope) -> Result<String, PlatformError> {
        Err(PlatformError::Unimplemented("uninterruptible_stacks"))
    }

    /// Kernel comm of a process (`None`: gone or unreadable).
    fn process_comm(&self, _pid: u32) -> Option<String> {
        None
    }

    /// Hostname in a process's UTS namespace (container hostname).
    fn process_hostname(&self, _pid: u32) -> Option<String> {
        None
    }

    /// Kernel name of block device `major:minor`.
    fn block_device_name(&self, _major: u32, _minor: u32) -> Option<String> {
        None
    }

    /// CPU usage and capacity of a container cgroup.
    fn container_cpu_sample(
        &self,
        _container: &Container,
    ) -> Result<ContainerCpuSample, PlatformError> {
        Err(PlatformError::Unimplemented("container_cpu_sample"))
    }

    /// Inode (kernfs id) of a container's cpu cgroup directory.
    fn container_cgroup_ino(&self, _container: &Container) -> Result<u64, PlatformError> {
        Err(PlatformError::Unimplemented("container_cgroup_ino"))
    }
}

/// Production platform implementation reading the real `/proc`, `/etc` and
/// `/sys` (prefix-swappable for tests).
#[derive(Debug, Clone)]
pub struct LinuxProcfsPlatform {
    /// Filesystem root prefix; production uses `/`.
    root: PathBuf,
}

impl LinuxProcfsPlatform {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// Point the platform at an alternate root (fixture tests).
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl Default for LinuxProcfsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxProcfsPlatform {
    /// Read a file under the root, trimmed, with the size cap applied.
    fn read_trimmed(&self, rel: &str) -> Result<String, PlatformError> {
        procfs::read_procfs_file(&self.root, rel).map(|s| s.trim().to_string())
    }

    // Network-namespace reads under `proc` (the agent's own netns) or
    // `proc/<pid>` (that process's netns).

    fn netdev_in(&self, dir: &str) -> Result<Vec<NetDevEntry>, PlatformError> {
        let content = procfs::read_procfs_file_capped(
            &self.root,
            &format!("{dir}/net/dev"),
            net::NETDEV_FILE_CAP,
        )?;
        net::parse_netdev(&content)
    }

    fn sockstat_in(&self, dir: &str) -> Result<Sockstat, PlatformError> {
        let content = procfs::read_procfs_file(&self.root, &format!("{dir}/net/sockstat"))?;
        net::parse_sockstat(&content)
    }

    fn netstat_in(&self, dir: &str) -> Result<Vec<NetstatSection>, PlatformError> {
        let netstat = procfs::read_procfs_file_capped(
            &self.root,
            &format!("{dir}/net/netstat"),
            net::NETSTAT_FILE_CAP,
        )?;
        let snmp = procfs::read_procfs_file_capped(
            &self.root,
            &format!("{dir}/net/snmp"),
            net::NETSTAT_FILE_CAP,
        )?;
        let mut sections = net::parse_netstat_sectioned("/proc/net/netstat", &netstat)?;
        sections.extend(net::parse_netstat_sectioned("/proc/net/snmp", &snmp)?);
        Ok(sections)
    }

    fn arp_entries_in(&self, dir: &str) -> Result<u64, PlatformError> {
        let table = procfs::read_procfs_file_capped(
            &self.root,
            &format!("{dir}/net/arp"),
            net::ARP_FILE_CAP,
        )?;
        Ok(net::arp_entries_from_table(&table))
    }
}

impl Platform for LinuxProcfsPlatform {
    fn host_resource(&self) -> Result<HostResource, PlatformError> {
        // `host.id` is /etc/machine-id: stable across agent restarts and
        // reinstalls, unique per install. `host.boot.id` is
        // /proc/sys/kernel/random/boot_id: regenerated on every node boot,
        // so a change marks a new cumulative run. Both are read
        // fresh each call — no persistence in the platform layer.
        let host_id = self.read_trimmed("etc/machine-id")?;
        let host_name = self.read_trimmed("etc/hostname")?;
        let os_version = os_release_pretty_name(&self.root)?;
        let kernel_version = self.read_trimmed("proc/sys/kernel/osrelease")?;
        let host_boot_id = Some(self.read_trimmed("proc/sys/kernel/random/boot_id")?);
        Ok(HostResource {
            host_id,
            host_name,
            host_arch: std::env::consts::ARCH.to_string(),
            os_type: "linux".to_string(),
            os_version,
            kernel_version,
            host_boot_id,
            cloud_region: None,
            kubernetes: None,
            container: None,
            process: None,
            agent: host_observe::resource::AgentContext::new(AGENT_VERSION),
        })
    }

    fn boot_id(&self) -> Result<Option<String>, PlatformError> {
        Ok(Some(self.read_trimmed("proc/sys/kernel/random/boot_id")?))
    }

    fn loadavg(&self) -> Result<Loadavg, PlatformError> {
        let content = procfs::read_procfs_file(&self.root, "proc/loadavg")?;
        procfs::parse_loadavg(&content)
    }

    fn cgroup(&self, pid: u32) -> Result<CgroupContext, PlatformError> {
        let path = cgroup::cgroup_path_of(&self.root, pid)?;
        Ok(cgroup::classify_cgroup_path(&path))
    }

    #[cfg(target_os = "linux")]
    fn cgroup_load(&self, path: &str) -> Result<CgroupLoad, PlatformError> {
        cgroupstats::read_cgroup_load(path)
    }

    #[cfg(not(target_os = "linux"))]
    fn cgroup_load(&self, _path: &str) -> Result<CgroupLoad, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_load"))
    }

    fn containers(&self) -> Result<Vec<Container>, PlatformError> {
        let mut containers = container::enumerate_containers(&self.root)?;
        // Enrich with mutable name/pod identity; the resolver is best-effort,
        // so an unreachable runtime simply leaves the fields `None`.
        let meta = runtime_meta::resolve_container_meta();
        for c in &mut containers {
            if let Some((_full_id, m)) = meta.iter().find(|(id, _)| id.starts_with(c.id.as_str())) {
                c.name = m.name.clone();
                c.pod_name = m.pod_name.clone();
                c.namespace = m.namespace.clone();
                if m.pod_uid.is_some() {
                    c.pod_uid = m.pod_uid.clone();
                }
            }
        }
        Ok(containers)
    }

    fn cgroup_cpu_stat(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        container::cgroup_cpu_stat(&self.root, path, version)
    }

    fn cgroup_cpu_usage_ns(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<i64, PlatformError> {
        container::cgroup_cpu_usage_ns(&self.root, path, version)
    }

    fn cgroup_memory_stat(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        container::cgroup_memory_stat(&self.root, path, version)
    }

    fn cgroup_memory_events(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        container::cgroup_memory_events(&self.root, path, version)
    }

    fn cgroup_memory_usage(
        &self,
        path: &str,
        version: CgroupVersion,
    ) -> Result<container::CgroupMemoryUsage, PlatformError> {
        container::cgroup_memory_usage(&self.root, path, version)
    }

    fn oom_meminfo(&self) -> Result<Vec<memory::MemInfoEntry>, PlatformError> {
        let content = self.read_trimmed("proc/meminfo")?;
        let required: std::collections::BTreeSet<&str> =
            memory::OOM_MEMINFO_KEYS.iter().copied().collect();
        Ok(memory::parse_meminfo(&content, &required))
    }

    fn cpu_stat(&self) -> Result<CpuTimes, PlatformError> {
        cpu::cpu_stat_of(&self.root)
    }

    fn cpu_cores(&self) -> Result<usize, PlatformError> {
        cpu::cpu_cores_of(&self.root)
    }

    fn tcp_memory(&self) -> Result<TcpMemory, PlatformError> {
        let sysctl = procfs::read_procfs_file(&self.root, "proc/sys/net/ipv4/tcp_mem")?;
        let limit_pages = net::parse_tcp_mem_limit(&sysctl)?;
        let sockstat = procfs::read_procfs_file(&self.root, "proc/net/sockstat")?;
        let usage_pages = net::parse_sockstat_tcp_mem(&sockstat)?;
        Ok(TcpMemory {
            usage_pages,
            usage_bytes: usage_pages * net::PAGE_SIZE,
            limit_pages,
        })
    }

    fn buddyinfo(&self) -> Result<Vec<BuddyInfoEntry>, PlatformError> {
        let content = procfs::read_procfs_file(&self.root, "proc/buddyinfo")?;
        memory::parse_buddyinfo(&content)
    }

    fn vmstat(&self) -> Result<Vec<VmstatEntry>, PlatformError> {
        let content =
            procfs::read_procfs_file_capped(&self.root, "proc/vmstat", memory::VMSTAT_FILE_CAP)?;
        memory::parse_vmstat(&content)
    }

    fn diskstats(&self) -> Result<Vec<DiskstatsEntry>, PlatformError> {
        let content = procfs::read_procfs_file_capped(
            &self.root,
            "proc/diskstats",
            disk::DISKSTATS_FILE_CAP,
        )?;
        disk::parse_diskstats(&content)
    }

    fn netdev(&self) -> Result<Vec<NetDevEntry>, PlatformError> {
        self.netdev_in("proc")
    }

    fn sockstat(&self) -> Result<Sockstat, PlatformError> {
        self.sockstat_in("proc")
    }

    fn netstat(&self) -> Result<Vec<NetstatSection>, PlatformError> {
        self.netstat_in("proc")
    }

    fn arp(&self) -> Result<ArpStats, PlatformError> {
        let cache = procfs::read_procfs_file(&self.root, "proc/net/stat/arp_cache")?;
        Ok(ArpStats {
            entries: self.arp_entries_in("proc")?,
            total: net::parse_arp_cache_entries(&cache)?,
        })
    }

    fn container_init_pid(&self, container: &Container) -> Result<u32, PlatformError> {
        container_netns::container_init_pid(&self.root, container)
    }

    fn netdev_of(&self, pid: u32) -> Result<Vec<NetDevEntry>, PlatformError> {
        self.netdev_in(&format!("proc/{pid}"))
    }

    fn sockstat_of(&self, pid: u32) -> Result<Sockstat, PlatformError> {
        self.sockstat_in(&format!("proc/{pid}"))
    }

    fn netstat_of(&self, pid: u32) -> Result<Vec<NetstatSection>, PlatformError> {
        self.netstat_in(&format!("proc/{pid}"))
    }

    fn arp_entries_of(&self, pid: u32) -> Result<u64, PlatformError> {
        self.arp_entries_in(&format!("proc/{pid}"))
    }

    fn mounts(&self) -> Result<Vec<MountEntry>, PlatformError> {
        let content = procfs::read_procfs_file_capped(
            &self.root,
            "proc/self/mountinfo",
            mount::MOUNTINFO_FILE_CAP,
        )?;
        mount::parse_mountinfo(&content)
    }

    fn net_interfaces(&self) -> Result<Vec<NetInterface>, PlatformError> {
        sysfs::list_net_interfaces(&self.root)
    }

    fn net_stat(&self, iface: &str, stat: &str) -> Result<u64, PlatformError> {
        sysfs::read_net_stat(&self.root, iface, stat)
    }

    #[cfg(target_os = "linux")]
    fn qdisc(&self) -> Result<Vec<QdiscStats>, PlatformError> {
        qdisc::read_qdisc_stats()
    }

    #[cfg(not(target_os = "linux"))]
    fn qdisc(&self) -> Result<Vec<QdiscStats>, PlatformError> {
        Err(PlatformError::Unimplemented("qdisc"))
    }

    #[cfg(target_os = "linux")]
    fn dcb(&self) -> Result<Vec<DcbPfc>, PlatformError> {
        dcb::read_dcb_stats()
    }

    #[cfg(not(target_os = "linux"))]
    fn dcb(&self) -> Result<Vec<DcbPfc>, PlatformError> {
        Err(PlatformError::Unimplemented("dcb"))
    }

    #[cfg(target_os = "linux")]
    fn rdma(&self) -> Result<Vec<RdmaStats>, PlatformError> {
        rdma::read_rdma_stats()
    }

    #[cfg(not(target_os = "linux"))]
    fn rdma(&self) -> Result<Vec<RdmaStats>, PlatformError> {
        Err(PlatformError::Unimplemented("rdma"))
    }

    #[cfg(target_os = "linux")]
    fn container_netns(&self, container: &Container) -> Result<NetnsIdentity, PlatformError> {
        container_netns::container_netns(&self.root, container)
    }

    fn trigger_container_css_sync(&self, container: &Container) -> Result<usize, PlatformError> {
        container_netns::trigger_css_sync(&self.root, container)
    }

    fn top_rss_processes(&self, n: usize) -> Result<Vec<ProcessRss>, PlatformError> {
        process::top_rss(&self.root, n)
    }

    fn container_task_states(&self, container: &Container) -> Result<TaskStates, PlatformError> {
        tasks::container_task_states(&self.root, container)
    }

    fn uninterruptible_stacks(&self, scope: StackScope) -> Result<String, PlatformError> {
        tasks::uninterruptible_stacks(&self.root, scope)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        process::process_comm(&self.root, pid)
    }

    fn process_hostname(&self, pid: u32) -> Option<String> {
        process::uts_hostname_of_pid(&self.root, pid)
    }

    fn block_device_name(&self, major: u32, minor: u32) -> Option<String> {
        disk::block_device_name(&self.root, major, minor)
    }

    fn container_cpu_sample(
        &self,
        container: &Container,
    ) -> Result<ContainerCpuSample, PlatformError> {
        let host = cpu::cpu_cores_of(&self.root).unwrap_or(0) as u64;
        cpu_sample::container_cpu_sample(&self.root, container, host)
    }

    fn container_cgroup_ino(&self, container: &Container) -> Result<u64, PlatformError> {
        cpu_sample::container_cgroup_ino(&self.root, container)
    }
}

/// Extract one `KEY=VALUE` field from `/etc/os-release`, stripping the
/// surrounding quotes. Matches only the exact key (not `KEY_suffix`).
fn os_release_field<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|value| value.trim_matches('"'))
    })
}

/// `os.version` for the resource contract: `PRETTY_NAME` when present (e.g.
/// `AlmaLinux 10`), falling back to `NAME`, then a generic `linux` — minimal
/// container images often omit `PRETTY_NAME`, and identity must not fail on
/// that.
fn os_release_pretty_name(root: &Path) -> Result<String, PlatformError> {
    let content = procfs::read_procfs_file(root, "etc/os-release")?;
    if let Some(value) = os_release_field(&content, "PRETTY_NAME") {
        return Ok(value.to_string());
    }
    if let Some(value) = os_release_field(&content, "NAME") {
        return Ok(value.to_string());
    }
    Ok("linux".to_string())
}

/// Placeholder implementation: reads no platform files, used for contract
/// tests and assembly in unprivileged environments.
#[derive(Debug, Clone, Default)]
pub struct NoopPlatform {
    /// Test root prefix; production uses `/`.
    pub root: PathBuf,
}

impl NoopPlatform {
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl Platform for NoopPlatform {
    fn host_resource(&self) -> Result<HostResource, PlatformError> {
        Err(PlatformError::Unimplemented("host_resource"))
    }

    fn boot_id(&self) -> Result<Option<String>, PlatformError> {
        Err(PlatformError::Unimplemented("boot_id"))
    }

    fn loadavg(&self) -> Result<Loadavg, PlatformError> {
        Err(PlatformError::Unimplemented("loadavg"))
    }

    fn cgroup(&self, _pid: u32) -> Result<CgroupContext, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup"))
    }

    fn cgroup_load(&self, _path: &str) -> Result<CgroupLoad, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_load"))
    }

    fn containers(&self) -> Result<Vec<Container>, PlatformError> {
        Err(PlatformError::Unimplemented("containers"))
    }

    fn cgroup_cpu_stat(
        &self,
        _path: &str,
        _version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_cpu_stat"))
    }

    fn cgroup_cpu_usage_ns(
        &self,
        _path: &str,
        _version: CgroupVersion,
    ) -> Result<i64, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_cpu_usage_ns"))
    }

    fn cgroup_memory_stat(
        &self,
        _path: &str,
        _version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_memory_stat"))
    }

    fn cgroup_memory_events(
        &self,
        _path: &str,
        _version: CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_memory_events"))
    }

    fn cgroup_memory_usage(
        &self,
        _path: &str,
        _version: CgroupVersion,
    ) -> Result<container::CgroupMemoryUsage, PlatformError> {
        Err(PlatformError::Unimplemented("cgroup_memory_usage"))
    }

    fn oom_meminfo(&self) -> Result<Vec<memory::MemInfoEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("oom_meminfo"))
    }

    fn cpu_stat(&self) -> Result<CpuTimes, PlatformError> {
        Err(PlatformError::Unimplemented("cpu_stat"))
    }

    fn cpu_cores(&self) -> Result<usize, PlatformError> {
        Err(PlatformError::Unimplemented("cpu_cores"))
    }

    fn tcp_memory(&self) -> Result<TcpMemory, PlatformError> {
        Err(PlatformError::Unimplemented("tcp_memory"))
    }

    fn buddyinfo(&self) -> Result<Vec<BuddyInfoEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("buddyinfo"))
    }

    fn vmstat(&self) -> Result<Vec<VmstatEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("vmstat"))
    }

    fn diskstats(&self) -> Result<Vec<DiskstatsEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("diskstats"))
    }

    fn netdev(&self) -> Result<Vec<NetDevEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("netdev"))
    }

    fn sockstat(&self) -> Result<Sockstat, PlatformError> {
        Err(PlatformError::Unimplemented("sockstat"))
    }

    fn netstat(&self) -> Result<Vec<NetstatSection>, PlatformError> {
        Err(PlatformError::Unimplemented("netstat"))
    }

    fn arp(&self) -> Result<ArpStats, PlatformError> {
        Err(PlatformError::Unimplemented("arp"))
    }

    fn mounts(&self) -> Result<Vec<MountEntry>, PlatformError> {
        Err(PlatformError::Unimplemented("mounts"))
    }

    fn net_interfaces(&self) -> Result<Vec<NetInterface>, PlatformError> {
        Err(PlatformError::Unimplemented("net_interfaces"))
    }

    fn net_stat(&self, _iface: &str, _stat: &str) -> Result<u64, PlatformError> {
        Err(PlatformError::Unimplemented("net_stat"))
    }

    fn qdisc(&self) -> Result<Vec<QdiscStats>, PlatformError> {
        Err(PlatformError::Unimplemented("qdisc"))
    }

    fn dcb(&self) -> Result<Vec<DcbPfc>, PlatformError> {
        Err(PlatformError::Unimplemented("dcb"))
    }

    fn rdma(&self) -> Result<Vec<RdmaStats>, PlatformError> {
        Err(PlatformError::Unimplemented("rdma"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_root() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel/random"))
            .expect("mkdir boot_id path");
        std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir proc");
        std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        std::fs::write(dir.path().join("etc/machine-id"), "machine-42\n").expect("machine-id");
        std::fs::write(dir.path().join("etc/hostname"), "node-a\n").expect("hostname");
        std::fs::write(
            dir.path().join("etc/os-release"),
            "PRETTY_NAME=\"AlmaLinux 10 (Cerulean Leopard)\"\nID=\"almalinux\"\n",
        )
        .expect("os-release");
        std::fs::write(
            dir.path().join("proc/sys/kernel/osrelease"),
            "6.12.0-124.el10\n",
        )
        .expect("osrelease");
        std::fs::write(
            dir.path().join("proc/sys/kernel/random/boot_id"),
            "boot-boot-1234\n",
        )
        .expect("boot_id");
        std::fs::write(
            dir.path().join("proc/loadavg"),
            "0.52 0.58 0.59 1/1375 31112\n",
        )
        .expect("loadavg");
        dir
    }

    #[test]
    fn linux_platform_reads_host_identity_and_loadavg() {
        let dir = fixture_root();
        let platform = LinuxProcfsPlatform::with_root(dir.path());

        let resource = platform.host_resource().expect("host resource");
        assert_eq!(resource.host_id, "machine-42");
        assert_eq!(resource.host_name, "node-a");
        assert_eq!(resource.host_arch, std::env::consts::ARCH);
        assert_eq!(resource.os_type, "linux");
        assert_eq!(resource.os_version, "AlmaLinux 10 (Cerulean Leopard)");
        assert_eq!(resource.kernel_version, "6.12.0-124.el10");
        assert_eq!(resource.host_boot_id.as_deref(), Some("boot-boot-1234"));

        assert_eq!(
            platform.boot_id().expect("boot id").as_deref(),
            Some("boot-boot-1234")
        );

        let loadavg = platform.loadavg().expect("loadavg");
        assert_eq!(loadavg.load1, 0.52);
        assert_eq!(loadavg.running_threads, 1);
        assert_eq!(loadavg.total_threads, 1375);
    }

    #[test]
    fn missing_file_is_a_read_error() {
        let platform = LinuxProcfsPlatform::with_root("/nonexistent-agent-root");
        assert!(matches!(
            platform.loadavg(),
            Err(PlatformError::Read { .. })
        ));
    }

    #[test]
    fn noop_platform_reports_unimplemented() {
        let platform = NoopPlatform::default();
        assert!(matches!(
            platform.host_resource(),
            Err(PlatformError::Unimplemented(_))
        ));
        assert!(matches!(
            platform.loadavg(),
            Err(PlatformError::Unimplemented(_))
        ));
    }

    /// Kernel-version / distro variance: minimal os-release files still yield
    /// a usable os.version instead of failing identity.
    #[test]
    fn os_release_falls_back_to_name_then_generic() {
        let dir = fixture_root();

        // PRETTY_NAME wins when present.
        std::fs::write(
            dir.path().join("etc/os-release"),
            "PRETTY_NAME=\"AlmaLinux 10\"\nNAME=\"almalinux\"\n",
        )
        .expect("os-release");
        let platform = LinuxProcfsPlatform::with_root(dir.path());
        assert_eq!(
            platform.host_resource().expect("resource").os_version,
            "AlmaLinux 10"
        );

        // Missing PRETTY_NAME: fall back to NAME.
        std::fs::write(
            dir.path().join("etc/os-release"),
            "ID=almalinux\nNAME=\"AlmaLinux\"\n",
        )
        .expect("os-release");
        let platform = LinuxProcfsPlatform::with_root(dir.path());
        assert_eq!(
            platform.host_resource().expect("resource").os_version,
            "AlmaLinux"
        );

        // Bare file: generic fallback.
        std::fs::write(dir.path().join("etc/os-release"), "ID=scratch\n").expect("os-release");
        let platform = LinuxProcfsPlatform::with_root(dir.path());
        assert_eq!(
            platform.host_resource().expect("resource").os_version,
            "linux"
        );
    }

    /// A file present but unreadable is a `Read` error, not a panic or a
    /// silently-empty identity.
    #[cfg(unix)]
    #[test]
    fn unreadable_file_is_a_read_error() {
        use std::os::unix::fs::PermissionsExt;
        // Root bypasses file permission bits, so a 000-permission file is
        // still readable and this assertion cannot hold. The permission-error
        // path is only observable by an unprivileged process.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP: root bypasses file permission bits");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir proc");
        let loadavg = dir.path().join("proc/loadavg");
        std::fs::write(&loadavg, "0.52 0.58 0.59 1/1375 31112\n").expect("loadavg");
        std::fs::set_permissions(&loadavg, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let platform = LinuxProcfsPlatform::with_root(dir.path());
        assert!(matches!(
            platform.loadavg(),
            Err(PlatformError::Read { .. })
        ));
    }
}
