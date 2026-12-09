//! Read-only procfs parsing.
//!
//! Typed parsers with per-file size limits and tolerance for malformed
//! numbers; golden fixtures for known files such as `/proc/loadavg`.
//! Endpoint parsing uniformly uses the platform root-prefix semantics so
//! fixture tests never touch the real `/proc`.

use crate::{Loadavg, PlatformError};

/// Size cap for a single procfs file read (loadavg fits in < 128 bytes; the
/// cap keeps malformed/hostile content from ballooning a read).
const PROCFS_FILE_CAP: usize = 4 * 1024;

/// Parse `/proc/loadavg` content, e.g. `0.52 0.58 0.59 1/1375 31112`.
///
/// Fields: 1/5/15-minute load, running/total threads, pid of the most
/// recently created process. A short read or a non-numeric field is
/// `Malformed`, never silently zeroed.
pub fn parse_loadavg(content: &str) -> Result<Loadavg, PlatformError> {
    let mut fields = content.split_whitespace();
    let mut next_f64 = |what: &str| {
        fields
            .next()
            .ok_or_else(|| PlatformError::Malformed {
                path: "/proc/loadavg".into(),
                detail: format!("missing {what}"),
            })?
            .parse::<f64>()
            .map_err(|_| PlatformError::Malformed {
                path: "/proc/loadavg".into(),
                detail: format!("non-numeric {what}"),
            })
    };
    let load1 = next_f64("load1")?;
    let load5 = next_f64("load5")?;
    let load15 = next_f64("load15")?;

    let threads = fields.next().ok_or_else(|| PlatformError::Malformed {
        path: "/proc/loadavg".into(),
        detail: "missing running/total threads".into(),
    })?;
    let (running, total) = threads
        .split_once('/')
        .ok_or_else(|| PlatformError::Malformed {
            path: "/proc/loadavg".into(),
            detail: format!("malformed threads field `{threads}`"),
        })?;
    let running_threads = running
        .parse::<u64>()
        .map_err(|_| PlatformError::Malformed {
            path: "/proc/loadavg".into(),
            detail: format!("non-numeric running threads `{running}`"),
        })?;
    let total_threads = total.parse::<u64>().map_err(|_| PlatformError::Malformed {
        path: "/proc/loadavg".into(),
        detail: format!("non-numeric total threads `{total}`"),
    })?;

    let last_pid = fields
        .next()
        .ok_or_else(|| PlatformError::Malformed {
            path: "/proc/loadavg".into(),
            detail: "missing last pid".into(),
        })?
        .parse::<u64>()
        .map_err(|_| PlatformError::Malformed {
            path: "/proc/loadavg".into(),
            detail: "non-numeric last pid".into(),
        })?;

    if fields.next().is_some() {
        return Err(PlatformError::Malformed {
            path: "/proc/loadavg".into(),
            detail: "trailing fields after last pid".into(),
        });
    }

    Ok(Loadavg {
        load1,
        load5,
        load15,
        running_threads,
        total_threads,
        last_pid,
    })
}

/// Read a procfs file under the platform root with the size cap applied.
pub(crate) fn read_procfs_file(root: &std::path::Path, rel: &str) -> Result<String, PlatformError> {
    read_procfs_file_capped(root, rel, PROCFS_FILE_CAP)
}

/// Read a procfs file under the platform root with a caller-chosen size cap.
///
/// Most procfs files are small and use [`PROCFS_FILE_CAP`]; larger files
/// (`/proc/diskstats` on many-device hosts) pass a bigger cap so a legitimate
/// read is not rejected as malformed.
pub(crate) fn read_procfs_file_capped(
    root: &std::path::Path,
    rel: &str,
    cap: usize,
) -> Result<String, PlatformError> {
    let path = root.join(rel);
    let content = std::fs::read_to_string(&path).map_err(|source| PlatformError::Read {
        path: path.clone(),
        source,
    })?;
    if content.len() > cap {
        return Err(PlatformError::Malformed {
            path,
            detail: format!("file exceeds {cap} bytes"),
        });
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "0.52 0.58 0.59 1/1375 31112\n";

    #[test]
    fn parses_real_loadavg_layout() {
        let parsed = parse_loadavg(FIXTURE).expect("valid loadavg");
        assert_eq!(
            parsed,
            Loadavg {
                load1: 0.52,
                load5: 0.58,
                load15: 0.59,
                running_threads: 1,
                total_threads: 1375,
                last_pid: 31112,
            }
        );
    }

    #[test]
    fn rejects_malformed_content() {
        assert!(matches!(
            parse_loadavg("0.52 0.58\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_loadavg("0.52 0.58 0.59 1/1375 not-a-pid\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_loadavg("0.52 0.58 0.59 1\n"),
            Err(PlatformError::Malformed { .. })
        ));
        // Trailing garbage after the fifth field is malformed too.
        assert!(matches!(
            parse_loadavg("0.52 0.58 0.59 1/1375 31112 extra\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn read_respects_root_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("proc")).expect("mkdir proc");
        std::fs::write(dir.path().join("proc/loadavg"), FIXTURE).expect("fixture");
        let content = read_procfs_file(dir.path(), "proc/loadavg").expect("read under test root");
        assert!(parse_loadavg(&content).is_ok());
    }
}
