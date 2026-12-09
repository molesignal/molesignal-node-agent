//! Shared in-crate test platform: a configurable `FakePlatform` for
//! collector unit tests (only `host_resource` succeeds by default; the
//! rest stay `Unimplemented` so each test states exactly what it needs).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use host_observe::resource::HostResource;

/// Fake platform for collector tests. Every method except `host_resource`
/// (and whatever the constructor configures) returns `Unimplemented`.
pub struct FakePlatform {
    pub resource: HostResource,
    /// Running containers (mutable so tests can model churn).
    pub containers: Mutex<Vec<node_platform::Container>>,
    /// `/proc/meminfo` snapshot (mutable: tests step it over time).
    pub meminfo: Mutex<Option<Vec<node_platform::MemInfoEntry>>>,
    /// Processes for `top_rss_processes` (already in any order).
    pub processes: Vec<node_platform::ProcessRss>,
    /// Container id -> task states (mutable: tests step load over time).
    pub task_states: Mutex<BTreeMap<String, node_platform::TaskStates>>,
    /// `"host"` or a container id -> D-state stack dump.
    pub stacks: BTreeMap<String, String>,
    /// Container id -> netns identity (`container_netns`).
    pub netns: BTreeMap<String, node_platform::NetnsIdentity>,
    /// Container ids passed to `trigger_container_css_sync`.
    pub css_sync_calls: Mutex<Vec<String>>,
    /// Per-cgroup-path memory snapshot (usage/stat/events) for OOM tests.
    pub memory: BTreeMap<String, FakeCgroupMemory>,
    /// `/proc/diskstats` snapshot (mutable: tests step it over time).
    pub diskstats: Mutex<Option<Vec<node_platform::DiskstatsEntry>>>,
    /// `/proc/stat` CPU line (mutable: tests step it over time).
    pub cpu_times: Mutex<Option<node_platform::CpuTimes>>,
    /// Container id -> CPU sample (mutable: tests step usage over time).
    pub cpu_samples: Mutex<BTreeMap<String, node_platform::ContainerCpuSample>>,
    /// Per-pid cgroup context (`cgroup`); unknown pids are `Unimplemented`.
    pub cgroups: BTreeMap<u32, node_platform::CgroupContext>,
}

/// Canned cgroup memory files for one container cgroup.
#[derive(Clone)]
pub struct FakeCgroupMemory {
    pub usage: node_platform::CgroupMemoryUsage,
    pub stat: BTreeMap<String, i64>,
    pub events: BTreeMap<String, i64>,
}

impl FakePlatform {
    /// Platform with a fixed host resource and everything else
    /// `Unimplemented`.
    pub fn new() -> Self {
        Self {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            containers: Mutex::new(Vec::new()),
            meminfo: Mutex::new(Some(Vec::new())),
            processes: Vec::new(),
            task_states: Mutex::new(BTreeMap::new()),
            stacks: BTreeMap::new(),
            netns: BTreeMap::new(),
            css_sync_calls: Mutex::new(Vec::new()),
            memory: BTreeMap::new(),
            diskstats: Mutex::new(None),
            cpu_times: Mutex::new(None),
            cpu_samples: Mutex::new(BTreeMap::new()),
            cgroups: BTreeMap::new(),
        }
    }

    /// `Arc<dyn Platform>` ready to inject.
    pub fn arc() -> Arc<dyn node_platform::Platform> {
        Arc::new(Self::new())
    }
}

impl Default for FakePlatform {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! unimplemented_stub {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty),* $(,)?) => {
        $(
            fn $name(&self, $($arg: $ty),*) -> $ret {
                Err(node_platform::PlatformError::Unimplemented(stringify!($name)))
            }
        )*
    };
}

impl node_platform::Platform for FakePlatform {
    fn host_resource(&self) -> Result<HostResource, node_platform::PlatformError> {
        Ok(self.resource.clone())
    }

    fn cgroup(
        &self,
        pid: u32,
    ) -> Result<node_platform::CgroupContext, node_platform::PlatformError> {
        self.cgroups
            .get(&pid)
            .cloned()
            .ok_or(node_platform::PlatformError::Unimplemented("cgroup"))
    }

    fn containers(&self) -> Result<Vec<node_platform::Container>, node_platform::PlatformError> {
        Ok(self.containers.lock().unwrap().clone())
    }

    fn container_netns(
        &self,
        container: &node_platform::Container,
    ) -> Result<node_platform::NetnsIdentity, node_platform::PlatformError> {
        self.netns
            .get(&container.id)
            .copied()
            .ok_or(node_platform::PlatformError::Unimplemented(
                "container_netns",
            ))
    }

    fn trigger_container_css_sync(
        &self,
        container: &node_platform::Container,
    ) -> Result<usize, node_platform::PlatformError> {
        self.css_sync_calls
            .lock()
            .unwrap()
            .push(container.id.clone());
        Ok(1)
    }

    fn container_task_states(
        &self,
        container: &node_platform::Container,
    ) -> Result<node_platform::TaskStates, node_platform::PlatformError> {
        self.task_states
            .lock()
            .unwrap()
            .get(&container.id)
            .copied()
            .ok_or(node_platform::PlatformError::Unimplemented(
                "container_task_states",
            ))
    }

    fn uninterruptible_stacks(
        &self,
        scope: node_platform::StackScope,
    ) -> Result<String, node_platform::PlatformError> {
        let key = match scope {
            node_platform::StackScope::Container(c) => c.id.clone(),
            node_platform::StackScope::Host => "host".to_string(),
        };
        Ok(self.stacks.get(&key).cloned().unwrap_or_default())
    }

    fn top_rss_processes(
        &self,
        n: usize,
    ) -> Result<Vec<node_platform::ProcessRss>, node_platform::PlatformError> {
        let mut processes = self.processes.clone();
        processes.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes).then(a.pid.cmp(&b.pid)));
        processes.truncate(n);
        Ok(processes)
    }

    fn cgroup_memory_usage(
        &self,
        path: &str,
        _version: node_platform::CgroupVersion,
    ) -> Result<node_platform::CgroupMemoryUsage, node_platform::PlatformError> {
        self.memory
            .get(path)
            .map(|m| m.usage)
            .ok_or(node_platform::PlatformError::Unimplemented(
                "cgroup_memory_usage",
            ))
    }

    fn cgroup_memory_stat(
        &self,
        path: &str,
        _version: node_platform::CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, node_platform::PlatformError> {
        self.memory.get(path).map(|m| m.stat.clone()).ok_or(
            node_platform::PlatformError::Unimplemented("cgroup_memory_stat"),
        )
    }

    fn cgroup_memory_events(
        &self,
        path: &str,
        _version: node_platform::CgroupVersion,
    ) -> Result<BTreeMap<String, i64>, node_platform::PlatformError> {
        self.memory.get(path).map(|m| m.events.clone()).ok_or(
            node_platform::PlatformError::Unimplemented("cgroup_memory_events"),
        )
    }

    fn oom_meminfo(
        &self,
    ) -> Result<Vec<node_platform::MemInfoEntry>, node_platform::PlatformError> {
        match &*self.meminfo.lock().unwrap() {
            Some(entries) => Ok(entries.clone()),
            None => Err(node_platform::PlatformError::Unimplemented("oom_meminfo")),
        }
    }

    fn cpu_stat(&self) -> Result<node_platform::CpuTimes, node_platform::PlatformError> {
        (*self.cpu_times.lock().unwrap())
            .ok_or(node_platform::PlatformError::Unimplemented("cpu_stat"))
    }

    fn container_cpu_sample(
        &self,
        container: &node_platform::Container,
    ) -> Result<node_platform::ContainerCpuSample, node_platform::PlatformError> {
        self.cpu_samples
            .lock()
            .unwrap()
            .get(&container.id)
            .copied()
            .ok_or(node_platform::PlatformError::Unimplemented(
                "container_cpu_sample",
            ))
    }

    fn diskstats(
        &self,
    ) -> Result<Vec<node_platform::DiskstatsEntry>, node_platform::PlatformError> {
        match &*self.diskstats.lock().unwrap() {
            Some(entries) => Ok(entries.clone()),
            None => Err(node_platform::PlatformError::Unimplemented("diskstats")),
        }
    }

    unimplemented_stub! {
        boot_id() -> Result<Option<String>, node_platform::PlatformError>,
        loadavg() -> Result<node_platform::Loadavg, node_platform::PlatformError>,
        cgroup_load(_path: &str) -> Result<node_platform::CgroupLoad, node_platform::PlatformError>,
        cgroup_cpu_stat(_path: &str, _version: node_platform::CgroupVersion) -> Result<BTreeMap<String, i64>, node_platform::PlatformError>,
        cgroup_cpu_usage_ns(_path: &str, _version: node_platform::CgroupVersion) -> Result<i64, node_platform::PlatformError>,
        cpu_cores() -> Result<usize, node_platform::PlatformError>,
        tcp_memory() -> Result<node_platform::TcpMemory, node_platform::PlatformError>,
        buddyinfo() -> Result<Vec<node_platform::BuddyInfoEntry>, node_platform::PlatformError>,
        vmstat() -> Result<Vec<node_platform::VmstatEntry>, node_platform::PlatformError>,
        netdev() -> Result<Vec<node_platform::NetDevEntry>, node_platform::PlatformError>,
        sockstat() -> Result<node_platform::Sockstat, node_platform::PlatformError>,
        netstat() -> Result<Vec<node_platform::NetstatSection>, node_platform::PlatformError>,
        arp() -> Result<node_platform::ArpStats, node_platform::PlatformError>,
        mounts() -> Result<Vec<node_platform::MountEntry>, node_platform::PlatformError>,
        net_interfaces() -> Result<Vec<node_platform::NetInterface>, node_platform::PlatformError>,
        net_stat(_iface: &str, _stat: &str) -> Result<u64, node_platform::PlatformError>,
        qdisc() -> Result<Vec<node_platform::QdiscStats>, node_platform::PlatformError>,
        dcb() -> Result<Vec<node_platform::DcbPfc>, node_platform::PlatformError>,
        rdma() -> Result<Vec<node_platform::RdmaStats>, node_platform::PlatformError>,
    }
}
