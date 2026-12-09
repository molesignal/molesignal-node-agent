//! RAII-owned native memory profiler: anonymous mmap bytes, sampled new anonymous pages, or pages still
//! mapped, aggregated in the kernel per (pid, user stack, kernel stack);
//! dumped with its stacks after [`MemprofProbe::detach`].

use std::collections::{HashMap, HashSet};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject};

use super::{map_attach_err, map_load_err, memprof_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{MemprofKey, MemprofValue};

/// What to measure (`--memory-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemprofMode {
    /// Anonymous `mmap` lengths (bytes).
    #[default]
    VirtualAlloc,
    /// New anonymous pages (sampled).
    PhysicalAlloc,
    /// New anonymous pages minus the ones unmapped again (sampled).
    PhysicalUsage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemprofConfig {
    pub mode: MemprofMode,
    /// Percent of new pages sampled in the physical modes (1..=100).
    pub probability: u32,
    /// Only this process (tgid); 0: all.
    pub tgid: u32,
    /// Only tasks in this cgroup (inode of its cpu cgroup directory); 0: all.
    pub cgroup_ino: u64,
    pub cgroup_v2: bool,
}

impl Default for MemprofConfig {
    fn default() -> Self {
        Self {
            mode: MemprofMode::VirtualAlloc,
            probability: 100,
            tgid: 0,
            cgroup_ino: 0,
            cgroup_v2: false,
        }
    }
}

/// One dumped aggregate with its stacks (innermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemprofSample {
    pub key: MemprofKey,
    pub value: MemprofValue,
    pub user_stack: Vec<u64>,
    pub kernel_stack: Vec<u64>,
}

/// Self-monitoring counters (summed over CPUs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemprofStats {
    pub stack_failures: u64,
    pub counts_full: u64,
    /// Pages not tracked (physical_usage): the page table was full.
    pub pages_full: u64,
}

/// Kernel functions the hooks may attach to.
const DO_MMAP: &str = "do_mmap";
const FOLIO_ADD_NEW_ANON_RMAP: &str = "folio_add_new_anon_rmap";
const PAGE_ADD_NEW_ANON_RMAP: &str = "page_add_new_anon_rmap";
const FOLIO_REMOVE_RMAP_PTES: &str = "folio_remove_rmap_ptes";
const FOLIO_REMOVE_RMAP_PMD: &str = "folio_remove_rmap_pmd";
const PAGE_REMOVE_RMAP: &str = "page_remove_rmap";

/// Text symbols of the running kernel among `wanted` (`/proc/kallsyms`).
fn kernel_functions(wanted: &[&str]) -> HashSet<String> {
    let text = std::fs::read_to_string("/proc/kallsyms").unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (_, kind, name) = (it.next()?, it.next()?, it.next()?);
            (matches!(kind, "T" | "t") && wanted.contains(&name)).then(|| name.to_string())
        })
        .collect()
}

/// The hooks of a mode: (alloc symbol, free symbol, the free hook counts
/// folio pages). Newest hooks first.
pub fn select_hooks(
    mode: MemprofMode,
    have: &HashSet<String>,
) -> Result<(&'static str, Option<&'static str>, bool), BpfError> {
    let has = |s: &str| have.contains(s);
    let missing = |detail: String| BpfError::KernelFeatureMissing { detail };
    match mode {
        MemprofMode::VirtualAlloc => {
            if has(DO_MMAP) {
                Ok((DO_MMAP, None, false))
            } else {
                Err(missing(format!("memprof: no {DO_MMAP}")))
            }
        }
        // v6.8+ (where folio_remove_rmap_ptes exists) has a folio layout
        // whose base pages can be read: a huge page counts all of them
        // instead of one page per hook hit.
        MemprofMode::PhysicalAlloc => [FOLIO_ADD_NEW_ANON_RMAP, PAGE_ADD_NEW_ANON_RMAP]
            .into_iter()
            .find(|s| has(s))
            .map(|s| {
                (
                    s,
                    None,
                    s == FOLIO_ADD_NEW_ANON_RMAP && has(FOLIO_REMOVE_RMAP_PTES),
                )
            })
            .ok_or_else(|| {
                missing(format!(
                    "memprof: no {FOLIO_ADD_NEW_ANON_RMAP} / {PAGE_ADD_NEW_ANON_RMAP}"
                ))
            }),
        MemprofMode::PhysicalUsage => [
            (FOLIO_ADD_NEW_ANON_RMAP, FOLIO_REMOVE_RMAP_PTES, true),
            (FOLIO_ADD_NEW_ANON_RMAP, PAGE_REMOVE_RMAP, false),
            (PAGE_ADD_NEW_ANON_RMAP, PAGE_REMOVE_RMAP, false),
        ]
        .into_iter()
        .find(|(a, f, _)| has(a) && has(f))
        .map(|(a, f, folio)| (a, Some(f), folio))
        .ok_or_else(|| missing("memprof: no supported anon rmap alloc / free pair".into())),
    }
}

pub struct MemprofProbe {
    links: Vec<Link>,
    skel: memprof_skel::MemprofSkel<'static>,
    hooks: Vec<&'static str>,
    malformed_entries: u64,
}

impl MemprofProbe {
    /// Load `bpf/memprof.bpf.o` with the filters patched in and attach the
    /// programs of `config.mode`.
    pub fn attach(config: &MemprofConfig) -> Result<Self, BpfError> {
        let have = kernel_functions(&[
            DO_MMAP,
            FOLIO_ADD_NEW_ANON_RMAP,
            PAGE_ADD_NEW_ANON_RMAP,
            FOLIO_REMOVE_RMAP_PTES,
            FOLIO_REMOVE_RMAP_PMD,
            PAGE_REMOVE_RMAP,
        ]);
        let (alloc, free, count_folio_pages) = select_hooks(config.mode, &have)?;
        // v6.8+ unmaps PMD-mapped THPs apart from PTE batches.
        let free_pmd = config.mode == MemprofMode::PhysicalUsage
            && count_folio_pages
            && have.contains(FOLIO_REMOVE_RMAP_PMD);
        let mut builder = memprof_skel::MemprofSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("memprof.bpf.o", e))?;
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "memprof: .rodata is not mmapped".into(),
                }
            })?;
            rodata.filter_tgid = config.tgid;
            rodata.filter_cgroup_ino = config.cgroup_ino;
            rodata.filter_cgroup_v2 = u32::from(config.cgroup_v2);
            rodata.filter_probability = config.probability.clamp(1, 100);
            rodata.count_folio_pages = u32::from(count_folio_pages);
        }
        let mode = config.mode;
        open.progs
            .memprof_mmap
            .set_autoload(mode == MemprofMode::VirtualAlloc);
        open.progs
            .memprof_page_alloc
            .set_autoload(mode == MemprofMode::PhysicalAlloc);
        open.progs
            .memprof_usage_alloc
            .set_autoload(mode == MemprofMode::PhysicalUsage);
        open.progs
            .memprof_usage_free
            .set_autoload(mode == MemprofMode::PhysicalUsage);
        open.progs.memprof_usage_free_pmd.set_autoload(free_pmd);
        let skel = open.load().map_err(|e| map_load_err("memprof.bpf.o", e))?;
        let progs = &skel.progs;
        let mut links = Vec::new();
        let mut hooks = Vec::new();
        let mut plan = match mode {
            MemprofMode::VirtualAlloc => vec![(&progs.memprof_mmap, "memprof_mmap", alloc)],
            MemprofMode::PhysicalAlloc => {
                vec![(&progs.memprof_page_alloc, "memprof_page_alloc", alloc)]
            }
            MemprofMode::PhysicalUsage => vec![
                // Free first: no page is remembered before its free hook runs.
                (
                    &progs.memprof_usage_free,
                    "memprof_usage_free",
                    free.expect("usage has a free hook"),
                ),
                (&progs.memprof_usage_alloc, "memprof_usage_alloc", alloc),
            ],
        };
        if free_pmd {
            plan.insert(
                0,
                (
                    &progs.memprof_usage_free_pmd,
                    "memprof_usage_free_pmd",
                    FOLIO_REMOVE_RMAP_PMD,
                ),
            );
        }
        for (prog, name, symbol) in plan {
            links.push(
                prog.attach_kprobe(false, symbol)
                    .map_err(|e| map_attach_err(name, &format!("kprobe/{symbol}"), e))?,
            );
            hooks.push(symbol);
        }
        Ok(Self {
            links,
            skel,
            hooks,
            malformed_entries: 0,
        })
    }

    /// Kernel functions hooked.
    pub fn hooks(&self) -> &[&'static str] {
        &self.hooks
    }

    /// Stop profiling.
    pub fn detach(&mut self) {
        self.links.clear();
    }

    fn stack(&self, id: i32, cache: &mut HashMap<i32, Vec<u64>>) -> Vec<u64> {
        if id < 0 {
            return Vec::new();
        }
        cache
            .entry(id)
            .or_insert_with(|| {
                let bytes = self
                    .skel
                    .maps
                    .memprof_stacks
                    .lookup(&id.to_le_bytes(), MapFlags::ANY)
                    .ok()
                    .flatten();
                bytes
                    .map(|b| {
                        b.chunks_exact(8)
                            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                            .take_while(|&a| a != 0)
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .clone()
    }

    /// Dump the aggregates with their stacks (call after `detach`).
    pub fn dump(&mut self) -> Result<Vec<MemprofSample>, BpfError> {
        let map = &self.skel.maps.memprof_counts;
        let mut entries = Vec::new();
        for key in map.keys() {
            let Some(value) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("memprof_counts", e))?
            else {
                continue;
            };
            match (
                MemprofKey::from_le_bytes(&key),
                MemprofValue::from_le_bytes(&value),
            ) {
                (Ok(k), Ok(v)) => entries.push((k, v)),
                _ => self.malformed_entries += 1,
            }
        }
        let mut cache = HashMap::new();
        Ok(entries
            .into_iter()
            .map(|(key, value)| MemprofSample {
                user_stack: self.stack(key.user_stack_id, &mut cache),
                kernel_stack: self.stack(key.kernel_stack_id, &mut cache),
                key,
                value,
            })
            .collect())
    }

    /// Counters summed over CPUs.
    pub fn stats(&self) -> MemprofStats {
        let map = &self.skel.maps.memprof_stats;
        let sum = |idx: u32| -> u64 {
            map.lookup_percpu(&idx.to_le_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .map(|per_cpu| {
                    per_cpu
                        .iter()
                        .filter_map(|v| v.get(..8))
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .sum()
                })
                .unwrap_or(0)
        };
        MemprofStats {
            stack_failures: sum(0),
            counts_full: sum(1),
            pages_full: sum(2),
        }
    }

    /// Pages remembered for physical_usage (`memprof_pages` entries):
    /// pages unmapped again, including at process exit, are forgotten.
    pub fn tracked_pages(&self) -> usize {
        self.skel.maps.memprof_pages.keys().count()
    }

    pub fn malformed_entries(&self) -> u64 {
        self.malformed_entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn have(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn hooks_follow_the_preference_order() {
        let v68 = have(&[DO_MMAP, FOLIO_ADD_NEW_ANON_RMAP, FOLIO_REMOVE_RMAP_PTES]);
        assert_eq!(
            select_hooks(MemprofMode::PhysicalUsage, &v68).unwrap(),
            (FOLIO_ADD_NEW_ANON_RMAP, Some(FOLIO_REMOVE_RMAP_PTES), true)
        );
        let v63 = have(&[FOLIO_ADD_NEW_ANON_RMAP, PAGE_REMOVE_RMAP]);
        assert_eq!(
            select_hooks(MemprofMode::PhysicalUsage, &v63).unwrap(),
            (FOLIO_ADD_NEW_ANON_RMAP, Some(PAGE_REMOVE_RMAP), false)
        );
        let v510 = have(&[PAGE_ADD_NEW_ANON_RMAP, PAGE_REMOVE_RMAP]);
        assert_eq!(
            select_hooks(MemprofMode::PhysicalUsage, &v510).unwrap(),
            (PAGE_ADD_NEW_ANON_RMAP, Some(PAGE_REMOVE_RMAP), false)
        );
        assert_eq!(
            select_hooks(MemprofMode::PhysicalAlloc, &v510).unwrap(),
            (PAGE_ADD_NEW_ANON_RMAP, None, false)
        );
        assert_eq!(
            select_hooks(MemprofMode::PhysicalAlloc, &v68).unwrap(),
            (FOLIO_ADD_NEW_ANON_RMAP, None, true),
            "v6.8+ counts folio base pages"
        );
        assert!(select_hooks(MemprofMode::VirtualAlloc, &v510).is_err());
        assert!(select_hooks(MemprofMode::PhysicalUsage, &have(&[PAGE_REMOVE_RMAP])).is_err());
    }
}
