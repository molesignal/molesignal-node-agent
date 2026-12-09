//! `/proc/self/mountinfo` parsing.

use crate::PlatformError;

/// Size cap for `/proc/self/mountinfo`: container hosts enumerate hundreds of
/// mounts, so the read cap is larger than the small-procfs default.
pub const MOUNTINFO_FILE_CAP: usize = 1024 * 1024;

/// One mount point and whether it is read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: String,
    pub read_only: bool,
}

/// Parse `/proc/self/mountinfo` content.
///
/// Each line carries the mount point (field 4) and the mount options
/// (field 5); a mount is read-only when `ro` is among those options. Lines
/// shorter than six fields are skipped.
pub fn parse_mountinfo(content: &str) -> Result<Vec<MountEntry>, PlatformError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mount_point = unescape_mount(fields[4]);
        let read_only = fields[5].split(',').any(|opt| opt == "ro");
        entries.push(MountEntry {
            mount_point,
            read_only,
        });
    }
    Ok(entries)
}

/// Decode the octal escapes the kernel uses in mountinfo paths (`\040` for a
/// space, plus the other three the kernel emits).
fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
36 35 98:0 / / rw,noatime master:1 - ext3 /dev/root rw,errors=continue
37 36 98:0 /boot /boot ro master:1 - ext3 /dev/root ro
38 36 0:40 / /sys/fs/cgroup rw,nosuid,nodev - cgroup cgroup rw
";

    #[test]
    fn parses_mount_point_and_read_only_flag() {
        let entries = parse_mountinfo(FIXTURE).expect("valid mountinfo");
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].mount_point, "/");
        assert!(!entries[0].read_only);

        assert_eq!(entries[1].mount_point, "/boot");
        assert!(entries[1].read_only);

        assert_eq!(entries[2].mount_point, "/sys/fs/cgroup");
        assert!(!entries[2].read_only);
    }

    #[test]
    fn skips_short_lines() {
        let content = "36 35 98:0 / /\n";
        // Only 5 fields: skipped (no mount options field).
        assert_eq!(parse_mountinfo(content).expect("skip short"), Vec::new());
    }

    #[test]
    fn unescapes_mount_point_spaces() {
        let content = "36 35 0:40 /a\\040b /a\\040b ro - tmpfs tmpfs rw\n";
        let entries = parse_mountinfo(content).expect("valid");
        assert_eq!(entries[0].mount_point, "/a b");
        assert!(entries[0].read_only);
    }
}
