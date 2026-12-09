//! SysRq-triggered kernel log capture.
//!
//! Writing a command to `/proc/sysrq-trigger` makes the kernel emit a
//! diagnostic to `/dev/kmsg` (e.g. `l` = all-CPU backtraces, `w` = blocked
//! (D-state) task stacks). The reader seeks `/dev/kmsg` to the end, flips
//! the fd to non-blocking, triggers the command and drains everything that
//! arrives, formatting each record as `<wall-clock time> <message>` — the
//! exact output contract the hungtask/softlockup event bodies carry.
//!
//! Linux-only (raw syscalls); the parsing/formatting half is a pure
//! function covered by fixture tests on any platform.

#[cfg(target_os = "linux")]
use crate::PlatformError;

/// All-CPU backtraces (SysRq-l).
#[cfg(target_os = "linux")]
pub fn all_cpus_backtrace() -> Result<String, PlatformError> {
    sysrq_message("l")
}

/// Blocked (D-state) process stacks (SysRq-w).
#[cfg(target_os = "linux")]
pub fn blocked_processes_backtrace() -> Result<String, PlatformError> {
    sysrq_message("w")
}

/// Trigger one SysRq command and capture the kmsg records it produced.
#[cfg(target_os = "linux")]
fn sysrq_message(command: &str) -> Result<String, PlatformError> {
    use std::io::Seek;
    use std::os::unix::io::AsRawFd;

    let err = |op: &str, e: std::io::Error| PlatformError::Read {
        path: std::path::PathBuf::from(op),
        source: e,
    };

    // /dev/kmsg reads are record-at-a-time; SEEK_END skips old records so
    // only the ones the trigger produces are captured.
    let mut kmsg = std::fs::File::open("/dev/kmsg").map_err(|e| err("/dev/kmsg", e))?;
    kmsg.seek(std::io::SeekFrom::End(0))
        .map_err(|e| err("/dev/kmsg seek", e))?;

    std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/sysrq-trigger")
        .and_then(|mut sysrq| {
            use std::io::Write;
            sysrq.write_all(command.as_bytes())
        })
        .map_err(|e| err("/proc/sysrq-trigger", e))?;

    // Flip to non-blocking and drain: the records arrive synchronously with
    // the trigger, so EAGAIN marks the end.
    let fd = kmsg.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(err("kmsg F_GETFL", std::io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(err("kmsg F_SETFL", std::io::Error::last_os_error()));
    }

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EAGAIN) {
                break;
            }
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err("/dev/kmsg read", e));
        }
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n as usize]);
    }
    Ok(format_kmsgs(
        &String::from_utf8_lossy(&buffer),
        boot_time_secs(),
    ))
}

/// Seconds since boot (CLOCK_MONOTONIC-ish, matching the kmsg timestamps'
/// reference).
#[cfg(target_os = "linux")]
fn boot_time_secs() -> u64 {
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::sysinfo(&mut info) } != 0 {
        return 0;
    }
    info.uptime as u64
}

/// Format raw kmsg records into `YYYY-MM-DD HH:MM:SS <message>` lines.
///
/// A raw record is `<prio>,<seq>,<timestamp-us>;<message>`; the timestamp
/// is microseconds since boot. `now_unix` + `uptime_secs` reconstruct the
/// wall-clock time (boot time = now - uptime). Malformed lines are
/// skipped, never fatal — a stack dump must not be lost over one bad line.
pub fn format_kmsgs(kmsgs: &str, uptime_secs: u64) -> String {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let boot_unix = now_unix.saturating_sub(uptime_secs);
    let mut out = String::new();
    for line in kmsgs.split('\n') {
        if line.is_empty() {
            continue;
        }
        if let Some(formatted) = format_kmsg_entry(line, boot_unix) {
            out.push_str(&formatted);
            out.push('\n');
        }
    }
    out
}

/// Format one `prio,seq,ts-us;message` record, or `None` when malformed.
fn format_kmsg_entry(entry: &str, boot_unix: u64) -> Option<String> {
    let (meta, message) = entry.split_once(';')?;
    let mut fields = meta.split(',');
    let _prio = fields.next()?;
    let _seq = fields.next()?;
    let ts_us: u64 = fields.next()?.parse().ok()?;
    let wall = chrono::DateTime::from_timestamp((boot_unix + ts_us / 1_000_000) as i64, 0)?;
    Some(format!("{} {}", wall.format("%Y-%m-%d %H:%M:%S"), message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_kmsg_records_with_wall_clock() {
        // One valid record with a 2.5 s boot-relative timestamp, one
        // malformed line, one empty line.
        let raw = "6,100,2500000;CPU: 0 PID: 1 Comm: systemd\nbadline\n\n7,101,3000000;hung task\n";
        // uptime 1000 s: boot + 2 s / 3 s lands in the same second window
        // relative to "now" — the formatted prefix must contain the
        // reconstructed date and the raw message.
        let formatted = format_kmsgs(raw, 1000);
        let lines: Vec<&str> = formatted.lines().collect();
        assert_eq!(lines.len(), 2, "malformed + empty lines skipped");
        assert!(lines[0].ends_with("CPU: 0 PID: 1 Comm: systemd"));
        assert!(lines[1].ends_with("hung task"));
        // Timestamp format: `YYYY-MM-DD HH:MM:SS <message>`
        // (second precision). The timestamp
        // itself contains a space, so split on the 20th byte.
        fn strip_ts(l: &str) -> &str {
            &l[20..]
        }
        assert_eq!(strip_ts(lines[0]), "CPU: 0 PID: 1 Comm: systemd");
        assert_eq!(
            &lines[0][..4],
            "2026",
            "year prefix reconstructed from boot time"
        );
        assert_eq!(lines[0].len(), 20 + "CPU: 0 PID: 1 Comm: systemd".len());
        // Both records reconstruct against the same boot time; the second
        // is one second later than the first.
        assert!(
            lines[1][..19] > lines[0][..19],
            "3 s boot ts > 2.5 s boot ts"
        );
    }

    #[test]
    fn malformed_entries_are_skipped_not_fatal() {
        let formatted = format_kmsgs("no-semicolon\n1,2\n3,4,notanumber;msg\n", 0);
        assert!(formatted.is_empty());
    }

    #[test]
    fn sub_second_timestamps_floor_to_the_second() {
        let formatted = format_kmsgs("6,1,1234567;hello\n", 0);
        let line = formatted.lines().next().expect("one line");
        assert!(line.ends_with("hello"));
        // 19-byte timestamp + space + message (boot time is derived from
        // the real clock; only the shape is stable).
        assert_eq!(line.len(), 20 + "hello".len());
        assert!(line[..4].chars().all(|c| c.is_ascii_digit()));
    }
}
