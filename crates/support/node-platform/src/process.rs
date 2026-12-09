//! Per-process memory from procfs: the top-N resident processes (RSS and
//! name, used by memburst).
//!
//! RSS is `/proc/<pid>/statm` resident pages × page size; the name is the
//! `Name:` line of `/proc/<pid>/status` (the kernel comm). Processes that
//! exit mid-walk or are unreadable are skipped, never fatal.

use std::path::Path;

use crate::PlatformError;

/// One process and its resident memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRss {
    pub pid: u32,
    pub name: String,
    pub rss_bytes: u64,
}

/// Size cap for the small per-process files read here.
const FILE_CAP: usize = 8 * 1024;

fn page_size() -> u64 {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 { size as u64 } else { 4096 }
}

fn read_capped(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(FILE_CAP as u64)
        .read_to_end(&mut buf)
        .ok()?;
    String::from_utf8(buf).ok()
}

/// Resident bytes from `statm` content (`size resident shared ...`).
fn parse_statm_rss(statm: &str, page: u64) -> Option<u64> {
    statm
        .split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|pages| pages.saturating_mul(page))
}

/// `Name:` from `status` content.
fn parse_status_name(status: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Name:"))
        .map(|name| name.trim().to_string())
}

/// The `n` processes with the largest RSS, descending (ties by pid).
pub fn top_rss(root: &Path, n: usize) -> Result<Vec<ProcessRss>, PlatformError> {
    let proc_dir = root.join("proc");
    let entries = std::fs::read_dir(&proc_dir).map_err(|source| PlatformError::Read {
        path: proc_dir.clone(),
        source,
    })?;
    let page = page_size();
    let mut processes: Vec<ProcessRss> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let dir = entry.path();
            let rss_bytes = parse_statm_rss(&read_capped(&dir.join("statm"))?, page)?;
            let name = parse_status_name(&read_capped(&dir.join("status"))?)?;
            Some(ProcessRss {
                pid,
                name,
                rss_bytes,
            })
        })
        .collect();
    processes.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes).then(a.pid.cmp(&b.pid)));
    processes.truncate(n);
    Ok(processes)
}

/// Kernel comm of a process (`/proc/<pid>/comm`).
pub fn process_comm(root: &Path, pid: u32) -> Option<String> {
    read_capped(&root.join(format!("proc/{pid}/comm")))
        .map(|c| c.trim_end_matches('\n').to_string())
}

/// Hostname in a process's UTS namespace (the container hostname): a
/// short-lived thread joins the namespace (`setns` moves only the calling
/// thread, which then exits instead of switching back) and reads it.
#[cfg(target_os = "linux")]
pub fn uts_hostname_of_pid(root: &Path, pid: u32) -> Option<String> {
    use std::os::fd::AsRawFd;
    let ns = std::fs::File::open(root.join(format!("proc/{pid}/ns/uts"))).ok()?;
    std::thread::Builder::new()
        .name("uts-hostname".into())
        .spawn(move || {
            if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWUTS) } != 0 {
                return None;
            }
            let mut buf = [0u8; 256];
            if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
                return None;
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            Some(String::from_utf8_lossy(&buf[..end]).into_owned())
        })
        .ok()?
        .join()
        .ok()
        .flatten()
}

#[cfg(not(target_os = "linux"))]
pub fn uts_hostname_of_pid(_root: &Path, _pid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn process(root: &Path, pid: u32, name: &str, rss_pages: u64) {
        write(
            root,
            &format!("proc/{pid}/statm"),
            &format!("9999 {rss_pages} 10 1 0 50 0\n"),
        );
        write(
            root,
            &format!("proc/{pid}/status"),
            &format!("Name:\t{name}\nUmask:\t0022\nState:\tS (sleeping)\n"),
        );
    }

    #[test]
    fn top_n_by_rss_descending() {
        let dir = tempfile::tempdir().unwrap();
        process(dir.path(), 1, "systemd", 3000);
        process(dir.path(), 42, "java", 500_000);
        process(dir.path(), 77, "mysqld", 200_000);
        process(dir.path(), 78, "redis", 200_000);
        // Not a pid directory / unreadable process: skipped.
        write(dir.path(), "proc/meminfo", "MemTotal: 1 kB\n");
        write(dir.path(), "proc/99/status", "Name:\tgone\n");

        let top = top_rss(dir.path(), 3).unwrap();
        let page = page_size();
        assert_eq!(
            top,
            vec![
                ProcessRss {
                    pid: 42,
                    name: "java".into(),
                    rss_bytes: 500_000 * page
                },
                ProcessRss {
                    pid: 77,
                    name: "mysqld".into(),
                    rss_bytes: 200_000 * page
                },
                ProcessRss {
                    pid: 78,
                    name: "redis".into(),
                    rss_bytes: 200_000 * page
                },
            ],
            "ties broken by pid"
        );
        assert_eq!(top_rss(dir.path(), 10).unwrap().len(), 4, "fewer than n");
    }

    #[test]
    fn missing_proc_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(top_rss(dir.path(), 3).is_err());
    }

    /// Real procfs (Linux): the walk sees this test process, ordered.
    #[cfg(target_os = "linux")]
    #[test]
    fn real_proc_is_walked_in_rss_order() {
        let all = top_rss(Path::new("/"), usize::MAX).unwrap();
        assert!(all.windows(2).all(|w| w[0].rss_bytes >= w[1].rss_bytes));
        let me = std::process::id();
        let own = all
            .iter()
            .find(|p| p.pid == me)
            .expect("own process listed");
        assert!(own.rss_bytes > 0);
        assert!(!own.name.is_empty());
        assert_eq!(top_rss(Path::new("/"), 3).unwrap().len(), 3.min(all.len()));
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_statm_rss("10 20 3", 4096), Some(81_920));
        assert_eq!(parse_statm_rss("10", 4096), None);
        assert_eq!(
            parse_status_name("Name:\tkworker/0:1\n"),
            Some("kworker/0:1".into())
        );
        assert_eq!(parse_status_name("State:\tR\n"), None);
    }
}
