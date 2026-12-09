//! Kernel-identity -> container attribution shared by the event tracers
//!
//! Kernel events carry cgroup subsystem-state (css) addresses and network
//! namespace identity, never container ids. This module keeps:
//! - a css map fed by the cgroup css probe (mkdir/rmdir lifecycle records
//!   plus sync records triggered for containers discovered from cgroupfs);
//! - the running-container list with each container's netns inum/cookie.
//!
//! Lookup priority: memory css, then netns cookie, then
//! netns inum. Containers sharing the host network namespace
//! (`--net=host`, hostNetwork Pods) are never matched by netns — host
//! traffic would otherwise be pinned on an arbitrary one of them. A miss
//! never drops an event — the caller emits it without container identity.
//!
//! Lookups resolve **as of the event's kernel time** (`ktime_ns`, 0 = now):
//! tracers drain once per collection interval rather than resolving each
//! event on arrival, so a container that exits before the drain (an
//! OOM-killed container, a short job) must still own the events it caused.
//! Each css address therefore keeps its ownership spans, opened by an
//! upsert record and closed by the rmdir record at their kernel times (a
//! reused address closes the previous owner's span where the new one
//! starts), and a vanished container stays resolvable, together with its
//! closed spans, for [`RETAIN`]. Live-state queries (`css_containers`, the
//! metric collectors) still see only running containers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use host_observe::resource::HostResource;
use node_ebpf::abi::{CgroupCssEvent, CgroupCssOp, CgroupCssProbeStats};
use node_platform::{Container, NetnsIdentity, Platform};

/// Narrow port over the cgroup css probe.
pub trait CgroupCssSource: Send {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<CgroupCssEvent>;
    fn stats(&self) -> CgroupCssProbeStats;
}

#[cfg(target_os = "linux")]
impl CgroupCssSource for node_ebpf::linux::CgroupCssProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<CgroupCssEvent> {
        node_ebpf::linux::CgroupCssProbe::take_events(self)
    }
    fn stats(&self) -> CgroupCssProbeStats {
        node_ebpf::linux::CgroupCssProbe::stats(self)
    }
}

/// cgroup controller whose css address an event carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CssSubsys {
    Cpu,
    Cpuacct,
    Io,
    Memory,
}

/// Kernel identity carried by an event; zero means "not carried".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventCgroupNetns {
    pub memory_css: u64,
    pub netns_cookie: u64,
    pub netns_inum: u32,
    /// The event's kernel time (`bpf_ktime_get_ns`); 0 resolves as of now.
    pub ktime_ns: u64,
}

/// A resolved container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedContainer {
    pub container: Container,
    /// Full 64-hex runtime id when the css probe reported it; the 12-hex
    /// cgroupfs id otherwise.
    pub runtime_id: String,
}

impl AttributedContainer {
    /// The `container_hostname` field: Pod hostname (Pod name) for
    /// Kubernetes workloads, else the container name, else the short id
    /// (Docker's default hostname).
    pub fn hostname(&self) -> String {
        self.container
            .pod_name
            .clone()
            .or_else(|| self.container.name.clone())
            .unwrap_or_else(|| self.container.id.clone())
    }

    /// Stamp the container/Kubernetes contexts onto an event resource.
    pub fn apply_to(&self, resource: &mut HostResource) {
        let (container, kubernetes) = self.container.to_host_contexts();
        resource.container = container;
        resource.kubernetes = kubernetes;
    }
}

/// How long a vanished container and its closed css spans stay resolvable
/// for events that happened while it ran (far beyond any drain interval).
pub const RETAIN: Duration = Duration::from_secs(300);

struct Tracked {
    container: Container,
    netns: Option<NetnsIdentity>,
    /// Monotonic ns at which the container was found gone (None: running).
    gone_ns: Option<u64>,
}

/// One owner of a css address over a kernel-time interval.
#[derive(Debug, Clone)]
struct CssSpan {
    /// 12-hex container id.
    id: String,
    subsys: CssSubsys,
    /// Owned from this monotonic ns (0: since before the agent saw it).
    from_ns: u64,
    /// Owned until this monotonic ns (None: still owned).
    until_ns: Option<u64>,
}

impl CssSpan {
    fn covers(&self, at_ns: u64) -> bool {
        self.from_ns <= at_ns && self.until_ns.is_none_or(|u| at_ns <= u)
    }
}

fn monotonic_now_ns() -> u64 {
    node_platform::clock::MonotonicToWall::sample().now_monotonic_ns()
}

struct Inner {
    platform: Arc<dyn Platform>,
    source: Option<Box<dyn CgroupCssSource>>,
    /// css address -> ownership spans, oldest first.
    css: HashMap<u64, Vec<CssSpan>>,
    /// 12-hex id -> full runtime id, learned from css knode names.
    runtime_ids: HashMap<String, String>,
    /// 12-hex id -> identity derived from the css knode name, for a
    /// container that came and went between two container refreshes.
    knode_identity: HashMap<String, Container>,
    containers: HashMap<String, Tracked>,
    /// See [`RETAIN`] (tests shorten it).
    retain: Duration,
    refreshed_at: Option<Instant>,
    refresh_interval: Duration,
    miss_refresh_interval: Duration,
    /// Host network namespace inum (0: unknown, no exclusion).
    host_netns: u32,
    lost_samples: u64,
}

/// Shared attribution state (one per agent; tracers hold an `Arc`).
pub struct ContainerAttribution {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for ContainerAttribution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap();
        f.debug_struct("ContainerAttribution")
            .field("css_entries", &inner.css.len())
            .field("containers", &inner.containers.len())
            .finish()
    }
}

/// Container id from a css record's knode name (`docker-<id>.scope`,
/// `cri-containerd-<id>.scope`, `crio-<id>.scope`, bare `<id>`): the
/// 12-hex cgroupfs id and the full runtime id.
fn knode_container_id(knode: &str) -> Option<(String, String)> {
    let short = node_platform::cgroup::classify_cgroup_path(&format!("/{knode}")).container_id?;
    let full = knode
        .trim_end_matches(".scope")
        .rsplit('-')
        .next()
        .filter(|id| id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string)
        .unwrap_or_else(|| short.clone());
    Some((short, full))
}

fn css_slots(event: &CgroupCssEvent) -> [(u64, CssSubsys); 4] {
    [
        (event.css_cpu, CssSubsys::Cpu),
        (event.css_cpuacct, CssSubsys::Cpuacct),
        (event.css_io, CssSubsys::Io),
        (event.css_memory, CssSubsys::Memory),
    ]
}

impl Inner {
    /// Drain css records into the span map.
    fn pump(&mut self) {
        let Some(source) = self.source.as_mut() else {
            return;
        };
        let _ = source.poll();
        let events = source.take_events();
        self.lost_samples = source.stats().lost_samples;
        for event in events {
            let knode = event.knode_name_str();
            let Some((short, full)) = knode_container_id(&knode) else {
                continue;
            };
            // A record without a kernel time (old probe) counts as now.
            let at = if event.ktime_ns == 0 {
                monotonic_now_ns()
            } else {
                event.ktime_ns
            };
            match event.op() {
                Some(CgroupCssOp::Upsert) => {
                    for (css, subsys) in css_slots(&event) {
                        if css == 0 {
                            continue;
                        }
                        let spans = self.css.entry(css).or_default();
                        match spans.last_mut() {
                            Some(last)
                                if last.until_ns.is_none()
                                    && last.id == short
                                    && last.subsys == subsys => {}
                            last => {
                                // First sighting: owned since before we saw
                                // it; otherwise the address was reused and
                                // the previous owner's span ends here.
                                let from_ns = match last {
                                    None => 0,
                                    Some(prev) => {
                                        prev.until_ns.get_or_insert(at);
                                        at
                                    }
                                };
                                spans.push(CssSpan {
                                    id: short.clone(),
                                    subsys,
                                    from_ns,
                                    until_ns: None,
                                });
                            }
                        }
                    }
                    if let Some(runtime) =
                        node_platform::cgroup::classify_cgroup_path(&format!("/{knode}")).runtime
                    {
                        self.knode_identity
                            .entry(short.clone())
                            .or_insert(Container {
                                id: short.clone(),
                                runtime,
                                cgroup_path: knode.to_string(),
                                version: node_platform::CgroupVersion::V2,
                                pod_uid: None,
                                qos_class: None,
                                name: None,
                                pod_name: None,
                                namespace: None,
                            });
                    }
                    self.runtime_ids.insert(short, full);
                }
                Some(CgroupCssOp::Remove) => {
                    for (css, _) in css_slots(&event) {
                        if let Some(last) = self.css.get_mut(&css).and_then(|s| s.last_mut())
                            && last.until_ns.is_none()
                            && last.id == short
                        {
                            last.until_ns = Some(at.max(last.from_ns));
                        }
                    }
                }
                None => {}
            }
        }
    }

    /// Re-read the container list: track new containers (netns + css
    /// sync), mark vanished ones gone (closing their open css spans), and
    /// forget whatever has been gone longer than the retention.
    fn refresh(&mut self) {
        self.refreshed_at = Some(Instant::now());
        let Ok(list) = self.platform.containers() else {
            return;
        };
        let now = monotonic_now_ns();
        let live: HashMap<String, Container> =
            list.into_iter().map(|c| (c.id.clone(), c)).collect();

        for (id, tracked) in &mut self.containers {
            if !live.contains_key(id) && tracked.gone_ns.is_none() {
                tracked.gone_ns = Some(now);
            }
        }
        // Open spans of containers no longer running (a lost rmdir record,
        // or a container that came and went between refreshes) end now.
        for spans in self.css.values_mut() {
            if let Some(last) = spans.last_mut()
                && last.until_ns.is_none()
                && !live.contains_key(&last.id)
            {
                last.until_ns = Some(now.max(last.from_ns));
            }
        }
        let retain_ns = u64::try_from(self.retain.as_nanos()).unwrap_or(u64::MAX);
        let expired = |ns: u64| now.saturating_sub(ns) > retain_ns;
        self.containers
            .retain(|_, t| t.gone_ns.is_none_or(|g| !expired(g)));
        for spans in self.css.values_mut() {
            spans.retain(|span| span.until_ns.is_none_or(|u| !expired(u)));
        }
        self.css.retain(|_, spans| !spans.is_empty());
        let referenced: std::collections::HashSet<String> = self
            .css
            .values()
            .flatten()
            .map(|span| span.id.clone())
            .chain(self.containers.keys().cloned())
            .collect();
        self.runtime_ids.retain(|id, _| referenced.contains(id));
        self.knode_identity.retain(|id, _| referenced.contains(id));

        let mut synced = false;
        for (id, container) in live {
            match self.containers.get_mut(&id) {
                // Known: refresh mutable metadata (names, Pod fields).
                Some(tracked) => {
                    tracked.container = container;
                    tracked.gone_ns = None;
                }
                None => {
                    let netns = self
                        .platform
                        .container_netns(&container)
                        .ok()
                        .filter(|n| self.host_netns == 0 || n.inum != self.host_netns);
                    if self.source.is_some() {
                        synced |= self.platform.trigger_container_css_sync(&container).is_ok();
                    }
                    self.containers.insert(
                        id,
                        Tracked {
                            container,
                            netns,
                            gone_ns: None,
                        },
                    );
                }
            }
        }
        if synced {
            self.pump();
        }
    }

    fn sync(&mut self) {
        self.pump();
        let stale = self
            .refreshed_at
            .is_none_or(|at| at.elapsed() >= self.refresh_interval);
        if stale {
            self.refresh();
        }
    }

    /// A miss may be a container started since the last refresh; refresh
    /// early, but no more often than `miss_refresh_interval`.
    fn refresh_after_miss(&mut self) -> bool {
        let due = self
            .refreshed_at
            .is_none_or(|at| at.elapsed() >= self.miss_refresh_interval);
        if due {
            self.refresh();
        }
        due
    }

    fn attributed(&self, id: &str) -> Option<AttributedContainer> {
        let container = match self.containers.get(id) {
            Some(tracked) => tracked.container.clone(),
            // Came and went between refreshes: identity from its knode.
            None => self.knode_identity.get(id)?.clone(),
        };
        Some(AttributedContainer {
            runtime_id: self
                .runtime_ids
                .get(id)
                .cloned()
                .unwrap_or_else(|| container.id.clone()),
            container,
        })
    }

    /// Owner of `css` at kernel time `at_ns` (`None`: right now).
    fn by_css(
        &self,
        css: u64,
        subsys: CssSubsys,
        at_ns: Option<u64>,
    ) -> Option<AttributedContainer> {
        if css == 0 {
            return None;
        }
        let spans = self.css.get(&css)?;
        let span = match at_ns {
            None => spans.last().filter(|s| s.until_ns.is_none())?,
            Some(at) => spans.iter().rev().find(|s| s.covers(at))?,
        };
        if span.subsys != subsys {
            return None;
        }
        if at_ns.is_none()
            && self
                .containers
                .get(&span.id)
                .is_none_or(|t| t.gone_ns.is_some())
        {
            return None;
        }
        self.attributed(&span.id)
    }

    /// Container whose netns matches, running at kernel time `at_ns`.
    fn by_netns(&self, cookie: u64, inum: u32, at_ns: Option<u64>) -> Option<AttributedContainer> {
        let alive = |t: &Tracked| match (t.gone_ns, at_ns) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(gone), Some(at)) => at <= gone,
        };
        let find = |pred: &dyn Fn(&NetnsIdentity) -> bool| {
            self.containers
                .iter()
                .find(|(_, t)| alive(t) && t.netns.as_ref().is_some_and(pred))
                .and_then(|(id, _)| self.attributed(id))
        };
        if cookie != 0
            && let Some(found) = find(&|n| n.cookie == Some(cookie))
        {
            return Some(found);
        }
        if inum != 0 {
            return find(&|n| n.inum == inum);
        }
        None
    }

    fn resolve(&self, ids: EventCgroupNetns) -> Option<AttributedContainer> {
        let at = (ids.ktime_ns != 0).then_some(ids.ktime_ns);
        self.by_css(ids.memory_css, CssSubsys::Memory, at)
            .or_else(|| self.by_netns(ids.netns_cookie, ids.netns_inum, at))
    }
}

impl ContainerAttribution {
    /// Attribution over `platform`'s containers; `source` is the attached
    /// css probe (`None`: netns-only attribution).
    pub fn new(platform: Arc<dyn Platform>, source: Option<Box<dyn CgroupCssSource>>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                platform,
                source,
                css: HashMap::new(),
                runtime_ids: HashMap::new(),
                knode_identity: HashMap::new(),
                containers: HashMap::new(),
                retain: RETAIN,
                refreshed_at: None,
                refresh_interval: Duration::from_secs(30),
                miss_refresh_interval: Duration::from_secs(2),
                host_netns: crate::net_rx_latency::host_netns_inum(),
                lost_samples: 0,
            }),
        }
    }

    /// Override the periodic container refresh and the early refresh on a
    /// lookup miss (tests use zero).
    pub fn with_intervals(self, refresh: Duration, miss_refresh: Duration) -> Self {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.refresh_interval = refresh;
            inner.miss_refresh_interval = miss_refresh;
        }
        self
    }

    /// Override how long vanished containers stay resolvable (tests).
    pub fn with_retention(self, retain: Duration) -> Self {
        self.inner.lock().unwrap().retain = retain;
        self
    }

    /// Override the host network namespace inum (tests).
    pub fn with_host_netns(self, inum: u32) -> Self {
        self.inner.lock().unwrap().host_netns = inum;
        self
    }

    /// Drain css records and refresh the container list when stale. Called
    /// at the start of every tracer tick; cheap when nothing changed.
    pub fn sync(&self) {
        self.inner.lock().unwrap().sync();
    }

    /// Whether css records are available (a css probe is attached).
    pub fn css_available(&self) -> bool {
        self.inner.lock().unwrap().source.is_some()
    }

    /// Number of css addresses currently owned by a container.
    pub fn css_entries(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        inner
            .css
            .values()
            .filter(|spans| spans.last().is_some_and(|s| s.until_ns.is_none()))
            .count()
    }

    /// Lost css-probe samples so far (a lost rmdir is healed by refresh).
    pub fn lost_samples(&self) -> u64 {
        self.inner.lock().unwrap().lost_samples
    }

    /// Every css address of one controller currently owned by a running
    /// container, with that container.
    pub fn css_containers(&self, subsys: CssSubsys) -> HashMap<u64, AttributedContainer> {
        let inner = self.inner.lock().unwrap();
        inner
            .css
            .keys()
            .filter_map(|css| inner.by_css(*css, subsys, None).map(|hit| (*css, hit)))
            .collect()
    }

    /// Container owning a css address of the given controller right now.
    pub fn by_css(&self, css: u64, subsys: CssSubsys) -> Option<AttributedContainer> {
        self.lookup_css(css, subsys, None)
    }

    /// Container that owned a css address at kernel time `ktime_ns` (the
    /// event's `bpf_ktime_get_ns`; 0 means now), even if it is gone since.
    pub fn by_css_at(
        &self,
        css: u64,
        subsys: CssSubsys,
        ktime_ns: u64,
    ) -> Option<AttributedContainer> {
        self.lookup_css(css, subsys, (ktime_ns != 0).then_some(ktime_ns))
    }

    fn lookup_css(
        &self,
        css: u64,
        subsys: CssSubsys,
        at: Option<u64>,
    ) -> Option<AttributedContainer> {
        let mut inner = self.inner.lock().unwrap();
        let found = inner.by_css(css, subsys, at);
        if found.is_none() && css != 0 && inner.refresh_after_miss() {
            return inner.by_css(css, subsys, at);
        }
        found
    }

    /// Container for an event's kernel identity (priority: memory css,
    /// netns cookie, netns inum).
    pub fn resolve(&self, ids: EventCgroupNetns) -> Option<AttributedContainer> {
        if ids.memory_css == 0 && ids.netns_cookie == 0 && ids.netns_inum == 0 {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        let found = inner.resolve(ids);
        if found.is_none() && inner.refresh_after_miss() {
            return inner.resolve(ids);
        }
        found
    }
}

/// `base` stamped with the container an event's kernel identity resolves
/// to; unchanged on a miss or without attribution (the event is never
/// dropped for lack of container identity).
pub fn attributed_resource(
    attribution: Option<&ContainerAttribution>,
    ids: EventCgroupNetns,
    base: &HostResource,
) -> HostResource {
    let mut resource = base.clone();
    if let Some(hit) = attribution.and_then(|a| a.resolve(ids)) {
        hit.apply_to(&mut resource);
    }
    resource
}

#[cfg(test)]
#[path = "container_attribution_tests.rs"]
mod tests;
