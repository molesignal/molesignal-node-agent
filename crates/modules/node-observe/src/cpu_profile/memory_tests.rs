use std::sync::Mutex;

use prost::Message;

use super::super::tests::{FakeKernel, FakeUser};
use super::*;

pub(crate) fn agg(
    pid: u32,
    comm: &str,
    user: &[u64],
    kernel: &[u64],
    amount: i64,
    events: u64,
) -> MemAggregate {
    MemAggregate {
        pid,
        comm: comm.into(),
        user_stack: user.to_vec(),
        kernel_stack: kernel.to_vec(),
        amount,
        events,
    }
}

pub(crate) fn fixture() -> Vec<MemAggregate> {
    vec![
        // Innermost first, as the kernel stores stacks.
        agg(10, "redis", &[0x2, 0x1], &[0xb, 0xa], 300, 3),
        agg(10, "redis", &[0x3, 0x1], &[], 100, 1),
        // Fully unmapped (usage) or a free-only stack: dropped.
        agg(11, "java", &[0x4], &[], 0, 2),
        agg(12, "java", &[0x5], &[], -4, 1),
    ]
}

#[test]
fn modes_parse_and_map_to_profile_types() {
    for mode in [
        MemoryMode::VirtualAlloc,
        MemoryMode::PhysicalAlloc,
        MemoryMode::PhysicalUsage,
    ] {
        assert_eq!(MemoryMode::parse(mode.as_str()), Some(mode));
        assert_eq!(
            super::super::ProfileMode::parse(mode.as_str()),
            Some(super::super::ProfileMode::Memory(mode))
        );
    }
    assert_eq!(
        MemoryMode::PhysicalUsage.profile_type().as_str(),
        "physical_usage"
    );
    assert!(!MemoryMode::VirtualAlloc.is_physical());
}

#[test]
fn virtual_alloc_folds_bytes_root_first() {
    let folded = fold(
        &fixture(),
        MemoryMode::VirtualAlloc,
        4096,
        100,
        &FakeKernel,
        &FakeUser,
    );
    let paths: Vec<(Vec<&str>, (u64, u64))> = folded
        .iter()
        .map(|(p, v)| (p.iter().map(String::as_str).collect(), *v))
        .collect();
    assert_eq!(
        paths,
        vec![
            (vec!["redis", "u1", "u2", "ka_[k]", "kb_[k]"], (3, 300)),
            (vec!["redis", "u1", "u3"], (1, 100)),
        ]
    );
}

#[test]
fn physical_modes_scale_pages_by_page_size_and_probability() {
    let folded = fold(
        &fixture(),
        MemoryMode::PhysicalAlloc,
        4096,
        25,
        &FakeKernel,
        &FakeUser,
    );
    let total: (u64, u64) = folded.values().fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1));
    // 400 sampled pages at 25 %: 1600 pages of 4 KiB; 4 events -> 16.
    assert_eq!(total, (16, 400 * 4096 * 4));
}

struct Fixed(Vec<MemAggregate>, Arc<Mutex<bool>>);

impl MemSource for Fixed {
    fn finish(&mut self) -> Result<Vec<MemAggregate>, String> {
        *self.1.lock().unwrap() = true;
        Ok(std::mem::take(&mut self.0))
    }
}

#[test]
fn session_builds_byte_flame_graph_and_pprof() {
    let finished = Arc::new(Mutex::new(false));
    let profile = MemSession::new(
        Box::new(Fixed(fixture(), finished.clone())),
        MemoryMode::PhysicalUsage,
        100,
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    )
    .finish()
    .unwrap();
    assert!(*finished.lock().unwrap());
    let page = page_size();
    assert_eq!(profile.bytes, 400 * page);
    assert_eq!(profile.events, 4);
    assert_eq!(
        profile.graph.rows[0]["value"],
        400 * page,
        "root valued in bytes"
    );

    let usage =
        crate::pprof::Profile::decode(profile.pprof(1, Duration::from_secs(5)).as_slice()).unwrap();
    let types: Vec<&str> = usage
        .sample_type
        .iter()
        .map(|t| usage.string_table[t.r#type as usize].as_str())
        .collect();
    assert_eq!(types, vec!["inuse_space"]);
    let total: i64 = usage.sample.iter().map(|s| s.value[0]).sum();
    assert_eq!(total, (400 * page) as i64);

    let alloc = crate::pprof::memory_profile(&profile.folded, false, 1, 5);
    let types: Vec<&str> = alloc
        .sample_type
        .iter()
        .map(|t| alloc.string_table[t.r#type as usize].as_str())
        .collect();
    assert_eq!(types, vec!["alloc_objects", "alloc_space"]);
    assert_eq!(
        alloc.string_table[alloc.default_sample_type as usize],
        "alloc_space"
    );
}
