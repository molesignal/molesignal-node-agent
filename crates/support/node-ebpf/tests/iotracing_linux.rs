//! Linux integration test: the iotracing probe on a real kernel.
//!
//! Writes a file with `fsync` (buffered: page-cache + block IO with the
//! file's inode) and reads one back with `O_DIRECT` (block IO without the
//! page cache) while the probe is attached, then detaches and dumps
//! `io_source_map`: the written file appears with its path, write bytes
//! at both layers and block latency samples.
//!
//! Requires root with BTF and a file-backed filesystem the probe hooks
//! (ext4 or xfs) under the temp dir; skips with a printed reason.
//!
//!   cargo test -p node-ebpf --test iotracing_linux

#![cfg(target_os = "linux")]

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use node_ebpf::linux::{IotracingConfig, IotracingProbe};

#[test]
fn attributes_file_io_to_the_writer() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: requires root");
        return;
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!("SKIP: kernel BTF not available");
        return;
    }
    let mut probe = IotracingProbe::attach(&IotracingConfig {
        devices: Vec::new(),
        schedule_threshold_ns: 1_000_000,
    })
    .expect("attach iotracing");
    eprintln!(
        "filesystems hooked: {:?}, block hooks: {:?}",
        probe.filesystems(),
        probe.block_hooks()
    );
    if probe.filesystems().is_empty() {
        eprintln!("SKIP: neither ext4 nor xfs is registered");
        return;
    }

    // Under /var/tmp: /tmp may be tmpfs (no block IO).
    let dir =
        std::path::Path::new("/var/tmp").join(format!("iotracing-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let chunk = vec![0x5au8; 1 << 20];
    {
        let mut f = std::fs::File::create(&path).unwrap();
        for _ in 0..8 {
            f.write_all(&chunk).unwrap();
        }
        f.sync_all().unwrap();
    }
    // O_DIRECT read: aligned buffer.
    {
        use std::io::Read;
        let layout = std::alloc::Layout::from_size_align(1 << 20, 4096).unwrap();
        let buf = unsafe { std::slice::from_raw_parts_mut(std::alloc::alloc(layout), 1 << 20) };
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(&path)
            .unwrap();
        let _ = f.read(buf);
        unsafe { std::alloc::dealloc(buf.as_mut_ptr(), layout) };
    }
    for _ in 0..5 {
        probe.poll(50).unwrap();
    }
    probe.detach();
    let stalls = probe.take_stalls();
    let records = probe.dump().expect("dump io_source_map");
    let _ = std::fs::remove_dir_all(&dir);

    let me = std::process::id();
    let ours: Vec<_> = records
        .iter()
        .filter(|r| r.path_name().ends_with("payload.bin"))
        .collect();
    eprintln!(
        "{} records, {} for the payload, {} stalls; payload: {:?}",
        records.len(),
        ours.len(),
        stalls.len(),
        ours.iter()
            .map(|r| (
                r.pid,
                r.path_name(),
                r.fs_write_bytes,
                r.block_write_bytes,
                r.block_read_bytes,
                r.latency.cnt
            ))
            .collect::<Vec<_>>()
    );
    assert!(!ours.is_empty(), "the written file is attributed");
    let total_fs_write: u64 = ours.iter().map(|r| r.fs_write_bytes).sum();
    assert!(
        total_fs_write >= 8 << 20,
        "page-cache writes counted: {total_fs_write}"
    );
    assert!(
        ours.iter().any(|r| r.pid == me),
        "attributed to this process"
    );
    let block: u64 = ours
        .iter()
        .map(|r| r.block_write_bytes + r.block_read_bytes)
        .sum();
    assert!(block > 0, "block IO of the file counted (fsync / O_DIRECT)");
    assert!(
        ours.iter().any(|r| r.latency.cnt > 0),
        "block latency sampled"
    );
    let direct: Vec<_> = records
        .iter()
        .filter(|r| r.inode == 0 && r.pid == me)
        .collect();
    eprintln!(
        "direct IO of this process: {:?}",
        direct
            .iter()
            .map(|r| (r.block_read_bytes, r.is_direct(), r.major_minor()))
            .collect::<Vec<_>>()
    );
    assert!(
        direct
            .iter()
            .any(|r| r.block_read_bytes >= 1 << 20 && r.is_direct()),
        "the O_DIRECT read is attributed to the process (no inode)"
    );
    for r in &ours {
        let (major, _minor) = r.major_minor();
        assert!(major > 0, "device recorded");
    }
    assert_eq!(probe.stats().malformed_samples, 0);
    assert_eq!(probe.malformed_entries(), 0);
}
