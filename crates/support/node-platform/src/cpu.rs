//! CPU time parsing from `/proc/stat`.
//!
//! The first `cpu ` line carries cumulative jiffy counters for the whole
//! node; utilization is a delta between two samples (busy vs total), which
//! the collector computes. Counters are monotonic except on reboot, so a
//! non-monotonic drop signals a reset.

use crate::PlatformError;

/// Cumulative CPU jiffy counters for the whole node (all online CPUs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    /// Total jiffies across all states.
    pub fn total(self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    /// Idle (including iowait) jiffies — the non-busy portion.
    pub fn idle_total(self) -> u64 {
        self.idle + self.iowait
    }

    /// Busy jiffies (total minus idle).
    pub fn busy(self) -> u64 {
        self.total() - self.idle_total()
    }
}

/// Parse the `cpu ` line of `/proc/stat`.
///
/// Format: `cpu  user nice system idle iowait irq softirq steal guest guest_nice`.
/// The guest counters are folded into user/nice by the kernel's own
/// accounting and are ignored here. A short or non-numeric line is
/// `Malformed`, never silently zeroed.
pub fn parse_cpu_stat(content: &str) -> Result<CpuTimes, PlatformError> {
    let line = content
        .lines()
        .find(|l| l.starts_with("cpu "))
        .ok_or_else(|| PlatformError::Malformed {
            path: "/proc/stat".into(),
            detail: "no `cpu ` line found".into(),
        })?;

    let mut fields = line.split_whitespace();
    // Drop the "cpu" label, then read the 8 counters in order (guest and
    // guest_nice are folded into user/nice by the kernel and ignored).
    fields.next();
    let mut take = |what: &str| -> Result<u64, PlatformError> {
        fields
            .next()
            .ok_or_else(|| PlatformError::Malformed {
                path: "/proc/stat".into(),
                detail: format!("missing {what}"),
            })?
            .parse::<u64>()
            .map_err(|_| PlatformError::Malformed {
                path: "/proc/stat".into(),
                detail: format!("non-numeric {what}"),
            })
    };

    Ok(CpuTimes {
        user: take("user")?,
        nice: take("nice")?,
        system: take("system")?,
        idle: take("idle")?,
        iowait: take("iowait")?,
        irq: take("irq")?,
        softirq: take("softirq")?,
        steal: take("steal")?,
    })
}

/// Number of logical CPUs: the count of `cpu<number>` lines in `/proc/stat`.
pub fn cpu_cores(content: &str) -> usize {
    content
        .lines()
        .filter(|l| {
            l.starts_with("cpu") && l[3..].chars().next().is_some_and(|c| c.is_ascii_digit())
        })
        .count()
}

/// Read the whole-node CPU times from `/proc/stat`.
pub fn cpu_stat_of(root: &std::path::Path) -> Result<CpuTimes, PlatformError> {
    let content = crate::procfs::read_procfs_file(root, "proc/stat")?;
    parse_cpu_stat(&content)
}

/// Read the logical CPU count.
pub fn cpu_cores_of(root: &std::path::Path) -> Result<usize, PlatformError> {
    let content = crate::procfs::read_procfs_file(root, "proc/stat")?;
    Ok(cpu_cores(&content))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "cpu  100 20 30 800 50 10 5 15 0 0\ncpu0 100 20 30 800 50 10 5 15 0 0\ncpu1 90 10 20 700 40 5 3 10 0 0\nintr 1234 0 1 2\n";

    #[test]
    fn parses_cpu_times_and_totals() {
        let t = parse_cpu_stat(FIXTURE).expect("valid cpu stat");
        assert_eq!(t.user, 100);
        assert_eq!(t.idle, 800);
        assert_eq!(t.steal, 15);
        // total = 100+20+30+800+50+10+5+15 = 1030
        assert_eq!(t.total(), 1030);
        // idle_total = idle + iowait = 850
        assert_eq!(t.idle_total(), 850);
        assert_eq!(t.busy(), 180);
    }

    #[test]
    fn counts_logical_cpus() {
        assert_eq!(cpu_cores(FIXTURE), 2);
    }

    #[test]
    fn rejects_malformed() {
        assert!(matches!(
            parse_cpu_stat("intr 1 2 3\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_cpu_stat("cpu  100 20 30\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }
}
