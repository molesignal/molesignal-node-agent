//! Linux integration tests for container discovery and cgroup stat reads.
//!
//! These run against the real `/sys/fs/cgroup` and `/var/run/docker.sock` and
//! require root. Environments without containers still pass (empty discovery
//! is not a failure); the assertions only apply to whatever is actually
//! running. Run with:
//!
//!   cargo test -p node-platform --test containers_linux -- --nocapture

#![cfg(target_os = "linux")]

use node_platform::{LinuxProcfsPlatform, Platform};

/// None = environment is ready; Some(reason) = skip with this explanation.
fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root to read /sys/fs/cgroup and the Docker socket");
    }
    None
}

#[test]
fn discovers_containers_and_reads_cgroup_stats() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    let platform = LinuxProcfsPlatform::new();
    let containers = platform.containers().expect("enumerate containers");
    eprintln!("discovered {} container(s)", containers.len());

    for container in &containers {
        eprintln!(
            "container id={} name={:?} runtime={:?} path={} version={:?}",
            container.id,
            container.name,
            container.runtime,
            container.cgroup_path,
            container.version
        );
        let cpu = platform
            .cgroup_cpu_stat(&container.cgroup_path, container.version)
            .expect("read cpu.stat");
        let mem = platform
            .cgroup_memory_stat(&container.cgroup_path, container.version)
            .expect("read memory.stat");
        let usage = platform
            .cgroup_cpu_usage_ns(&container.cgroup_path, container.version)
            .expect("read cpu usage");
        eprintln!(
            "  cpu.stat keys={} usage_ns={} memory.stat keys={}",
            cpu.len(),
            usage,
            mem.len()
        );
    }
}
