//! `/proc/diskstats` parsing.
//!
//! One line per block device (disks and partitions) with cumulative I/O
//! counters; the collector turns the first 14 fields into per-device metrics.
//! A line with fewer than 14 fields is skipped (mirrors the baseline's
//! `IoStatsCount >= 14` guard); a non-numeric field is `Malformed`.

use crate::PlatformError;

/// Linux block sector size (`SECTOR_SIZE` in the baseline), in bytes.
pub const SECTOR_SIZE: u64 = 512;

/// Size cap for `/proc/diskstats`: large hosts enumerate many block devices
/// (LVM/NVMe/loop), so the read cap is much larger than the small-procfs
/// default, but still bounded.
pub const DISKSTATS_FILE_CAP: usize = 1024 * 1024;

/// One block device's cumulative I/O counters (the fields the collector uses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskstatsEntry {
    /// Device number.
    pub major: u32,
    pub minor: u32,
    /// Device name (`sda`, `nvme0n1`, `dm-0`, ...).
    pub device: String,
    /// Reads completed successfully.
    pub reads: u64,
    /// Sectors read (multiply by [`SECTOR_SIZE`] for bytes).
    pub read_sectors: u64,
    /// Milliseconds spent reading.
    pub read_ticks: u64,
    /// Writes completed successfully.
    pub writes: u64,
    /// Sectors written (multiply by [`SECTOR_SIZE`] for bytes).
    pub write_sectors: u64,
    /// Milliseconds spent writing.
    pub write_ticks: u64,
    /// I/Os currently in flight (the only field that can decrease).
    pub in_progress: u64,
    /// Milliseconds spent doing I/Os (`io_ticks`, basis of %util).
    pub io_ticks: u64,
    /// Weighted milliseconds doing I/Os (basis of aqu-sz).
    pub weighted_io_ticks: u64,
}

/// Parse `/proc/diskstats` content.
///
/// Field layout (0-based): `major minor name reads read_merges read_sectors
/// read_ticks writes write_merges write_sectors write_ticks in_progress
/// total_ticks weighted_ticks [discard/flush fields on newer kernels]`.
pub fn parse_diskstats(content: &str) -> Result<Vec<DiskstatsEntry>, PlatformError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Lines with fewer than 14 fields are skipped (matches the baseline's
        // IoStatsCount >= 14 guard).
        if fields.len() < 14 {
            continue;
        }
        let malformed = |detail: String| PlatformError::Malformed {
            path: "/proc/diskstats".into(),
            detail,
        };
        let num = |idx: usize, what: &str| -> Result<u64, PlatformError> {
            fields[idx]
                .parse::<u64>()
                .map_err(|_| malformed(format!("non-numeric {what} `{}`", fields[idx])))
        };
        let dev_num = |idx: usize, what: &str| -> Result<u32, PlatformError> {
            fields[idx]
                .parse::<u32>()
                .map_err(|_| malformed(format!("non-numeric {what} `{}`", fields[idx])))
        };
        entries.push(DiskstatsEntry {
            major: dev_num(0, "major")?,
            minor: dev_num(1, "minor")?,
            device: fields[2].to_string(),
            reads: num(3, "reads completed")?,
            read_sectors: num(5, "sectors read")?,
            read_ticks: num(6, "ms reading")?,
            writes: num(7, "writes completed")?,
            write_sectors: num(9, "sectors written")?,
            write_ticks: num(10, "ms writing")?,
            in_progress: num(11, "ios in progress")?,
            io_ticks: num(12, "ms doing ios")?,
            weighted_io_ticks: num(13, "weighted ms doing ios")?,
        });
    }
    Ok(entries)
}

/// Kernel name of block device `major:minor` (the `/sys/dev/block/M:m`
/// link target's basename, e.g. `nvme0n1p3`, `dm-0`).
pub fn block_device_name(root: &std::path::Path, major: u32, minor: u32) -> Option<String> {
    let link = std::fs::read_link(root.join(format!("sys/dev/block/{major}:{minor}"))).ok()?;
    link.file_name().map(|n| n.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
   8       0 sda 1000 200 50000 3000 2000 400 80000 6000 0 9000 15000
 259       0 nvme0n1 5000 0 100000 7000 3000 0 50000 4000 5 8000 12000
";

    #[test]
    fn parses_device_name_and_io_fields() {
        let entries = parse_diskstats(FIXTURE).expect("valid diskstats");
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].device, "sda");
        assert_eq!(entries[0].reads, 1000);
        assert_eq!(entries[0].read_sectors, 50000);
        assert_eq!(entries[0].read_ticks, 3000);
        assert_eq!(entries[0].writes, 2000);
        assert_eq!(entries[0].write_sectors, 80000);
        assert_eq!(entries[0].write_ticks, 6000);
        assert_eq!(entries[0].in_progress, 0);

        assert_eq!((entries[0].major, entries[0].minor), (8, 0));
        assert_eq!(entries[0].io_ticks, 9000);
        assert_eq!(entries[0].weighted_io_ticks, 15000);

        assert_eq!(entries[1].device, "nvme0n1");
        assert_eq!((entries[1].major, entries[1].minor), (259, 0));
        assert_eq!(entries[1].in_progress, 5);
    }

    #[test]
    fn skips_short_lines() {
        // A 13-field line is skipped (below the 14-field minimum).
        let content = "8 0 sda 1 2 3 4 5 6 7 8 9 10\n";
        assert_eq!(parse_diskstats(content).expect("skip short"), Vec::new());
    }

    #[test]
    fn rejects_non_numeric_fields() {
        assert!(matches!(
            parse_diskstats("8 0 sda not-a-number 2 3 4 5 6 7 8 9 10 11\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }
}

#[cfg(test)]
mod name_tests {
    #[test]
    fn block_device_name_follows_the_sysfs_link() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("sys/dev/block");
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(
            "../../devices/pci0000:00/nvme/nvme0/nvme0n1/nvme0n1p3",
            dir.join("259:3"),
        )
        .unwrap();
        assert_eq!(
            super::block_device_name(root.path(), 259, 3).as_deref(),
            Some("nvme0n1p3")
        );
        assert_eq!(super::block_device_name(root.path(), 8, 0), None);
    }
}
