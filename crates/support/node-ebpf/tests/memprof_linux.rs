//! Linux integration test: the native memory profiler on a real kernel,
//! filtered to this process:
//!   - virtual_alloc: anonymous mmaps are summed in bytes with user stacks;
//!   - physical_alloc: touching every page of a mapping counts its pages;
//!   - physical_usage: unmapping half of the touched pages leaves half.
//!
//! Requires root with BTF; skips with a printed reason.
//!
//!   cargo test -p node-ebpf --test memprof_linux

#![cfg(target_os = "linux")]

use node_ebpf::linux::{MemprofConfig, MemprofMode, MemprofProbe, MemprofSample};

/// The tests filter on this process: run them one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

const MIB: usize = 1 << 20;

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    None
}

fn page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// An anonymous private mapping without transparent huge pages.
fn map(len: usize) -> *mut u8 {
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        libc::madvise(p, len, libc::MADV_NOHUGEPAGE);
        p as *mut u8
    }
}

#[inline(never)]
fn touch(p: *mut u8, len: usize) {
    for off in (0..len).step_by(page_size()) {
        unsafe { std::ptr::write_volatile(p.add(off), 1) };
    }
}

fn profile(mode: MemprofMode, work: impl FnOnce()) -> Vec<MemprofSample> {
    let mut probe = MemprofProbe::attach(&MemprofConfig {
        mode,
        tgid: std::process::id(),
        ..MemprofConfig::default()
    })
    .expect("attach memprof");
    eprintln!("{mode:?} hooks {:?}", probe.hooks());
    work();
    probe.detach();
    let samples = probe.dump().expect("dump");
    assert_eq!(probe.malformed_entries(), 0);
    eprintln!("{mode:?} stats {:?}", probe.stats());
    samples
}

fn total(samples: &[MemprofSample]) -> i64 {
    samples.iter().map(|s| s.value.amount).sum()
}

#[test]
fn virtual_alloc_sums_anonymous_mmap_bytes() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let me = std::process::id();
    let mut maps = Vec::new();
    let samples = profile(MemprofMode::VirtualAlloc, || {
        for _ in 0..4 {
            maps.push(map(16 * MIB));
        }
    });
    for p in maps {
        unsafe { libc::munmap(p as *mut libc::c_void, 16 * MIB) };
    }
    let bytes = total(&samples);
    eprintln!("virtual_alloc: {} keys, {bytes} bytes", samples.len());
    assert!(samples.iter().all(|s| s.key.pid == me), "only this process");
    assert!(bytes >= (64 * MIB) as i64, "four 16 MiB mappings");
    assert!(bytes < (80 * MIB) as i64, "little else: {bytes}");
    // User stacks come from frame-pointer unwinding of *this* test binary;
    // release builds omit frame pointers, so only a debug build (which
    // keeps them) can assert the call site. Production unwinds the
    // profiled workload, not the agent.
    if cfg!(debug_assertions) {
        assert!(
            samples
                .iter()
                .any(|s| s.value.amount >= (64 * MIB) as i64 && !s.user_stack.is_empty()),
            "the mmap call site has a user stack"
        );
    } else {
        eprintln!("release build without frame pointers: user stack not asserted");
    }
}

#[test]
fn physical_alloc_counts_touched_pages() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let len = 32 * MIB;
    let p = map(len);
    let samples = profile(MemprofMode::PhysicalAlloc, || touch(p, len));
    unsafe { libc::munmap(p as *mut libc::c_void, len) };
    let pages = total(&samples);
    let expected = (len / page_size()) as i64;
    eprintln!(
        "physical_alloc: {} keys, {pages} pages (touched {expected})",
        samples.len()
    );
    assert!(pages >= expected, "every touched page counted");
    assert!(pages < expected + expected / 4, "little else: {pages}");
    assert!(
        samples.iter().any(|s| !s.kernel_stack.is_empty()),
        "page-fault kernel stacks"
    );
}

#[test]
fn physical_usage_nets_out_unmapped_pages() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let len = 32 * MIB;
    let p = map(len);
    let samples = profile(MemprofMode::PhysicalUsage, || {
        touch(p, len);
        unsafe { libc::munmap(p as *mut libc::c_void, len / 2) };
    });
    unsafe { libc::munmap(p.add(len / 2) as *mut libc::c_void, len / 2) };
    let pages = total(&samples);
    let expected = (len / 2 / page_size()) as i64;
    eprintln!(
        "physical_usage: {} keys, {pages} pages still mapped (expected {expected})",
        samples.len()
    );
    assert!(pages >= expected, "the half still mapped is counted");
    assert!(
        pages < expected + expected / 4,
        "the unmapped half is netted out: {pages}"
    );
}

/// Transparent huge pages count their base pages (v6.8+ folios), so a
/// THP-backed mapping is not undercounted; without THP it is page by page.
#[test]
fn physical_alloc_counts_huge_page_base_pages() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let len = 64 * MIB;
    let p = unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        libc::madvise(p, len, libc::MADV_HUGEPAGE);
        p as *mut u8
    };
    let samples = profile(MemprofMode::PhysicalAlloc, || touch(p, len));
    unsafe { libc::munmap(p as *mut libc::c_void, len) };
    let pages = total(&samples);
    let events: u64 = samples.iter().map(|s| s.value.events).sum();
    let expected = (len / page_size()) as i64;
    eprintln!("THP physical_alloc: {pages} pages from {events} faults (mapping {expected} pages)");
    // The unaligned head / tail of the mapping may fault as small pages.
    assert!(
        pages >= expected - 1024,
        "huge pages count their base pages"
    );
    assert!(pages < expected + expected / 4, "little else: {pages}");
}

/// Unmapping PMD-mapped transparent huge pages nets them out too.
#[test]
fn physical_usage_nets_out_unmapped_huge_pages() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let huge = 2 * MIB;
    let len = 64 * MIB;
    // Over-map and align so every 2 MiB region can be a PMD mapping.
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len + huge,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(raw, libc::MAP_FAILED);
    let p = ((raw as usize + huge - 1) & !(huge - 1)) as *mut u8;
    unsafe { libc::madvise(p as *mut libc::c_void, len, libc::MADV_HUGEPAGE) };
    let samples = profile(MemprofMode::PhysicalUsage, || {
        touch(p, len);
        // Unmap the first half on 2 MiB boundaries: whole PMDs go away.
        unsafe { libc::munmap(p as *mut libc::c_void, len / 2) };
    });
    unsafe { libc::munmap(raw, len + huge) };
    let pages = total(&samples);
    let expected = (len / 2 / page_size()) as i64;
    eprintln!("THP physical_usage: {pages} pages still mapped (expected {expected})");
    assert!(pages >= expected - 1024, "the mapped half is counted");
    assert!(
        pages < expected + expected / 4,
        "unmapped huge pages are netted out: {pages}"
    );
}

/// Remembered pages are forgotten when unmapped, including by another
/// process exiting (the free hook is not filtered by the current task).
#[test]
fn physical_usage_forgets_pages_on_unmap_and_exit() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    // A child that allocates 32 MiB once released, then exits.
    let mut go = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(go.as_mut_ptr()) }, 0);
    let len = 32 * MIB;
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            let mut b = [0u8; 1];
            libc::read(go[0], b.as_mut_ptr() as *mut libc::c_void, 1);
            let p = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            ) as *mut u8;
            // Small pages: one hook hit per page.
            libc::madvise(p as *mut libc::c_void, len, libc::MADV_NOHUGEPAGE);
            let mut off = 0;
            while off < len {
                std::ptr::write_volatile(p.add(off), 1);
                off += 4096;
            }
            libc::_exit(0);
        }
    }
    let mut probe = MemprofProbe::attach(&MemprofConfig {
        mode: MemprofMode::PhysicalUsage,
        tgid: child as u32,
        ..MemprofConfig::default()
    })
    .expect("attach memprof");
    unsafe {
        libc::write(go[1], b"g".as_ptr() as *const libc::c_void, 1);
        let mut status = 0;
        libc::waitpid(child, &mut status, 0);
        libc::close(go[0]);
        libc::close(go[1]);
    }
    let tracked = probe.tracked_pages();
    probe.detach();
    let samples = probe.dump().expect("dump");
    let allocated: u64 = samples.iter().map(|s| s.value.events).sum();
    let net = total(&samples);
    eprintln!("exit: {allocated} page events, net {net} pages, {tracked} pages still tracked");
    assert!(
        allocated >= (len / page_size()) as u64 / 2,
        "the child's pages were seen"
    );
    assert!(tracked < 64, "exit unmapped and forgot them: {tracked}");
    assert!(net.abs() < 64, "usage nets out to about zero: {net}");
}
