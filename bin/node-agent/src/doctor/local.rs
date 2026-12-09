//! Local checks: state directory, spool headroom, clock (range + NTP sync).

use std::path::Path;
use std::time::SystemTime;

use super::{Check, Status, human_bytes, redact};
use crate::config::AgentConfig;

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

pub(super) fn state_dir(config: &AgentConfig, checks: &mut Vec<Check>) {
    let dir = &config.agent.state_dir;
    let probe = dir.join(".doctor-probe");
    let result = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(&probe, b"probe")?;
        std::fs::remove_file(&probe)?;
        Ok(())
    })();
    match result {
        Ok(()) => checks.push(check(
            "state_dir",
            Status::Pass,
            format!("{} writable", redact(dir)),
        )),
        Err(err) => checks.push(check(
            "state_dir",
            Status::Fail,
            format!("{} not usable: {err}", redact(dir)),
        )),
    }
}

pub(super) fn spool_headroom(config: &AgentConfig, checks: &mut Vec<Check>) {
    let dir = if config.spool.dir.as_os_str().is_empty() {
        config.agent.state_dir.join("spool")
    } else {
        config.spool.dir.clone()
    };
    // The spool directory may not exist yet: measure its nearest existing
    // ancestor (the filesystem the agent will create it on).
    let measured = dir.ancestors().find(|p| p.exists()).unwrap_or(&dir);
    let Some(free) = disk_free_bytes(measured) else {
        checks.push(check(
            "spool",
            Status::Warn,
            format!("cannot stat filesystem of {}", redact(&dir)),
        ));
        return;
    };
    if free >= config.spool.quota_bytes {
        checks.push(check(
            "spool",
            Status::Pass,
            format!(
                "{} free on {} ≥ quota {}",
                human_bytes(free),
                redact(&dir),
                human_bytes(config.spool.quota_bytes)
            ),
        ));
    } else {
        checks.push(check(
            "spool",
            Status::Warn,
            format!(
                "{} free on {} < quota {} — drop-with-health-event will engage",
                human_bytes(free),
                redact(&dir),
                human_bytes(config.spool.quota_bytes)
            ),
        ));
    }
}

/// Free bytes on the filesystem containing `dir`, via statvfs.
fn disk_free_bytes(dir: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stats) } != 0 {
        return None;
    }
    let avail = stats.f_bavail as u64;
    let frag = stats.f_frsize as u64;
    Some(avail.saturating_mul(frag))
}

/// Kernel NTP state: `Some(true)` synchronized, `Some(false)` not,
/// `None` unknown (non-Linux or adjtimex failure).
fn ntp_synchronized() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        const TIME_ERROR: libc::c_int = 5;
        const STA_UNSYNC: libc::c_int = 0x0040;
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        let state = unsafe { libc::adjtimex(&mut tx) };
        if state < 0 {
            return None;
        }
        Some(state != TIME_ERROR && tx.status & STA_UNSYNC == 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Wall clock range (events carry wall-clock occurrence time) plus the
/// kernel's NTP synchronization state.
pub(super) fn clock(checks: &mut Vec<Check>) {
    clock_with(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        ntp_synchronized(),
        checks,
    );
}

fn clock_with(now: u64, synced: Option<bool>, checks: &mut Vec<Check>) {
    const YEAR_2020: u64 = 1_577_836_800;
    const YEAR_2100: u64 = 4_102_444_800;
    if !(YEAR_2020..=YEAR_2100).contains(&now) {
        checks.push(check(
            "clock",
            Status::Fail,
            format!("system clock outside 2020..2100 (epoch {now}): timestamps would be rejected"),
        ));
        return;
    }
    match synced {
        Some(true) => checks.push(check(
            "clock",
            Status::Pass,
            format!("epoch {now}, NTP synchronized"),
        )),
        Some(false) => checks.push(check(
            "clock",
            Status::Warn,
            format!(
                "epoch {now}, kernel reports the clock unsynchronized (no NTP): \
                 metric/event timestamps may drift"
            ),
        )),
        None => checks.push(check(
            "clock",
            Status::Pass,
            format!("epoch {now} (NTP state unknown on this platform)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(now: u64, synced: Option<bool>) -> Check {
        let mut checks = Vec::new();
        clock_with(now, synced, &mut checks);
        checks.remove(0)
    }

    #[test]
    fn clock_range_and_ntp_state() {
        let now = 1_795_000_000;
        assert_eq!(run(now, Some(true)).status, Status::Pass);
        let unsynced = run(now, Some(false));
        assert_eq!(unsynced.status, Status::Warn);
        assert!(unsynced.detail.contains("unsynchronized"));
        assert_eq!(run(now, None).status, Status::Pass);
        assert_eq!(run(0, Some(true)).status, Status::Fail);
        assert_eq!(run(5_000_000_000, Some(true)).status, Status::Fail);
    }

    #[test]
    fn spool_measures_the_nearest_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = AgentConfig::default();
        config.spool.dir = dir.path().join("not/created/yet");
        config.spool.quota_bytes = 1;
        let mut checks = Vec::new();
        spool_headroom(&config, &mut checks);
        assert_eq!(checks[0].status, Status::Pass, "{}", checks[0].detail);
    }
}
