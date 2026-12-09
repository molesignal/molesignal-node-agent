//! Bounded append-only WAL with a persisted ACK cursor.
//!
//! Delivery is at-least-once: a batch is appended (and fsynced) *before* it
//! goes on the wire, and only an explicit ACK after the transport accepted
//! it advances the cursor. On restart, everything past the cursor is
//! replayed with its original batch id, so a deduplicating intake can drop
//! batches it already committed. The ACK cursor only advances after the
//! server explicitly accepts; permanent rejections stay in the WAL
//! (there is no dead-letter policy yet).
//!
//! Layout under the spool dir:
//!   wal.log     — newline-delimited JSON entries (one batch per line)
//!   wal.cursor  — acked byte offset into wal.log
//!
//! When the cursor reaches the end of the file the WAL truncates to zero.
//! The total size is bounded by `quota_bytes`; exceeding it is handled per
//! `DiskFullPolicy` (never silently: the caller is told or drops are
//! counted).

use std::io::{BufRead, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use host_observe::event::HostEvent;
use host_observe::metric::MetricRecord;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Disk-full behaviour (mirrors the `MS_SPOOL_DISK_FULL_POLICY` config).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskFullPolicy {
    /// Drop the batch, count it, report the fact (never silent).
    #[default]
    DropWithHealthEvent,
    /// Refuse the append; the caller decides (record stays in memory or is
    /// dropped by the caller with a counter).
    Reject,
}

#[derive(Debug, Error)]
pub enum WalError {
    #[error("cannot open WAL at {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("WAL append failed: {source}")]
    Append {
        #[source]
        source: std::io::Error,
    },
    #[error("WAL quota exceeded ({used}/{quota} bytes)")]
    QuotaExceeded { used: u64, quota: u64 },
    #[error("WAL entry {line} is corrupt: {detail}")]
    Corrupt { line: u64, detail: String },
    #[error("WAL ack failed: {source}")]
    Ack {
        #[source]
        source: std::io::Error,
    },
}

/// One serialized batch (metrics or events) with its stable id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WalEntry {
    Metrics {
        batch_id: Uuid,
        records: Vec<MetricRecord>,
    },
    Events {
        batch_id: Uuid,
        records: Vec<HostEvent>,
    },
}

impl WalEntry {
    pub fn batch_id(&self) -> Uuid {
        match self {
            WalEntry::Metrics { batch_id, .. } | WalEntry::Events { batch_id, .. } => *batch_id,
        }
    }
}

/// Bounded append-only WAL with a persisted ACK cursor.
pub struct Wal {
    log_path: PathBuf,
    cursor_path: PathBuf,
    quota_bytes: u64,
    policy: DiskFullPolicy,
    /// Open append handle (created lazily on first append).
    file: Option<std::fs::File>,
    /// Current wal.log length in bytes.
    len: u64,
    /// Acked prefix length (persisted in wal.cursor).
    acked: u64,
    /// Batches dropped due to quota (DropWithHealthEvent counting).
    dropped_batches: u64,
}

impl Wal {
    /// Open (or initialize) the WAL under `dir`, recovering the cursor.
    pub fn open(
        dir: impl AsRef<Path>,
        quota_bytes: u64,
        policy: DiskFullPolicy,
    ) -> Result<Self, WalError> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir).map_err(|source| WalError::Open {
            path: dir.to_path_buf(),
            source,
        })?;
        let log_path = dir.join("wal.log");
        let cursor_path = dir.join("wal.cursor");

        let len = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let acked = std::fs::read_to_string(&cursor_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
            .min(len);

        Ok(Self {
            log_path,
            cursor_path,
            quota_bytes,
            policy,
            file: None,
            len,
            acked,
            dropped_batches: 0,
        })
    }

    /// Acked-prefix length (replay starts here).
    pub fn acked_len(&self) -> u64 {
        self.acked
    }

    /// Batches past the ACK cursor are waiting (left by a failed send or a
    /// previous run).
    pub fn has_pending(&self) -> bool {
        self.len > self.acked
    }

    /// Batches dropped because of quota under DropWithHealthEvent.
    pub fn dropped_batches(&self) -> u64 {
        self.dropped_batches
    }

    /// Append one batch and fsync it. Returns the byte offset that marks
    /// this batch as durable (pass it to [`Wal::ack`] after the transport
    /// accepted the batch).
    pub fn append(&mut self, entry: &WalEntry) -> Result<u64, WalError> {
        // Line format: `<crc32:08x> <json>\n`. The CRC covers the JSON bytes
        // so a torn write (kill -9 mid-append) is detected and truncated on
        // the next read rather than replayed as a partial record.
        let json = serde_json::to_vec(entry).expect("serialize WalEntry");
        let mut line = format!("{:08x} ", crc32fast::hash(&json)).into_bytes();
        line.extend_from_slice(&json);
        line.push(b'\n');

        // The live (unacked) portion plus this entry must stay within the
        // quota: it is a hard bound on disk usage, so the write is refused
        // (or counted as dropped) before touching the file.
        let used = self.len - self.acked;
        if used + line.len() as u64 > self.quota_bytes {
            match self.policy {
                DiskFullPolicy::DropWithHealthEvent => {
                    self.dropped_batches += 1;
                }
                DiskFullPolicy::Reject => {}
            }
            return Err(WalError::QuotaExceeded {
                used,
                quota: self.quota_bytes,
            });
        }

        if self.file.is_none() {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_path)
                .map_err(|source| WalError::Append { source })?;
            self.file = Some(file);
        }
        let file = self.file.as_mut().expect("file open");
        file.write_all(&line)
            .map_err(|source| WalError::Append { source })?;
        // fsync: the batch must survive a crash before it goes on the wire.
        file.sync_all()
            .map_err(|source| WalError::Append { source })?;

        self.len += line.len() as u64;
        Ok(self.len)
    }

    /// Advance the ACK cursor to `offset` (persisted with fsync). When the
    /// whole file is acked it truncates back to zero.
    pub fn ack(&mut self, offset: u64) -> Result<(), WalError> {
        if offset <= self.acked {
            return Ok(());
        }
        self.acked = offset.min(self.len);

        std::fs::write(&self.cursor_path, format!("{}\n", self.acked))
            .map_err(|source| WalError::Ack { source })?;
        let cursor_file =
            std::fs::File::open(&self.cursor_path).map_err(|source| WalError::Ack { source })?;
        cursor_file
            .sync_all()
            .map_err(|source| WalError::Ack { source })?;

        if self.acked == self.len && self.len > 0 {
            // Everything is acked: collapse the file.
            if let Some(file) = self.file.take() {
                drop(file);
            }
            std::fs::File::create(&self.log_path).map_err(|source| WalError::Ack { source })?;
            self.len = 0;
            self.acked = 0;
        }
        Ok(())
    }

    /// Read and parse every batch past the ACK cursor (replay order is
    /// append order). Each entry carries the byte offset that marks it as
    /// durable, so the caller can `ack` it after a successful replay.
    ///
    /// A torn or corrupt trailing entry (kill -9 mid-append, or disk
    /// bit-rot) is detected via its CRC and the file is truncated back to
    /// the last good entry — so recovery never replays a partial record and
    /// never skips a durable one.
    pub fn pending(&mut self) -> Result<Vec<(u64, WalEntry)>, WalError> {
        let file = match std::fs::File::open(&self.log_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(WalError::Open {
                    path: self.log_path.clone(),
                    source,
                });
            }
        };
        let mut reader = std::io::BufReader::new(file);
        reader
            .seek(SeekFrom::Start(self.acked))
            .map_err(|source| WalError::Append { source })?;

        let mut offset = self.acked;
        let mut entries = Vec::new();
        let mut truncate_to: Option<u64> = None;
        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|source| WalError::Append { source })?;
            // Recompute each entry's end offset from the raw bytes: the
            // BufRead::lines iterator strips the newline, so account for it.
            let line_start = offset;
            offset += (line.len() + 1) as u64;
            if line.trim().is_empty() {
                continue;
            }

            // `<crc32:08x> <json>`.
            let Some((crc_hex, json)) = line.split_once(' ') else {
                truncate_to = Some(line_start);
                break;
            };
            let expected = match u32::from_str_radix(crc_hex, 16) {
                Ok(v) => v,
                Err(_) => {
                    truncate_to = Some(line_start);
                    break;
                }
            };
            if crc32fast::hash(json.as_bytes()) != expected {
                truncate_to = Some(line_start);
                break;
            }
            let entry: WalEntry = serde_json::from_str(json).map_err(|e| WalError::Corrupt {
                line: idx as u64 + 1,
                detail: e.to_string(),
            })?;
            entries.push((offset, entry));
        }

        if let Some(truncate_to) = truncate_to {
            // Drop the torn tail so future appends start clean; the append
            // handle is closed to avoid a stale file offset.
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&self.log_path)
                .map_err(|source| WalError::Append { source })?;
            file.set_len(truncate_to)
                .map_err(|source| WalError::Append { source })?;
            self.len = truncate_to;
            self.file.take();
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::resource::HostResource;

    fn metric_batch() -> WalEntry {
        let record = MetricRecord::gauge(
            "molesignal_host_loadavg_load1",
            "loadavg",
            host_observe::metric::MetricValue::Float(0.5),
            1_000,
            HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        );
        WalEntry::Metrics {
            batch_id: Uuid::now_v7(),
            records: vec![record],
        }
    }

    fn event_batch() -> WalEntry {
        use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
        WalEntry::Events {
            batch_id: Uuid::now_v7(),
            records: vec![HostEvent {
                schema_version: 1,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "oom".into(),
                kind: EventKind::Anomaly,
                severity: Severity::Error,
                time_unix_nano: 1_000,
                observed_time_unix_nano: 1_100,
                body: serde_json::json!({"victim_pid": 42}),
                collector_name: None,
                task_id: None,
                resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            }],
        }
    }

    #[test]
    fn append_ack_reopen_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");

        let first_id;
        {
            let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("open");
            let batch = metric_batch();
            first_id = batch.batch_id();
            let offset = wal.append(&batch).expect("append");
            wal.ack(offset).expect("ack");
        }

        // Reopen: everything was acked, nothing pending.
        let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("reopen");
        assert!(wal.pending().expect("pending").is_empty());
        let _ = first_id;
    }

    #[test]
    fn unacked_batches_replay_after_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");

        let first_id;
        let second_id;
        {
            let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("open");
            let a = metric_batch();
            first_id = a.batch_id();
            let offset_a = wal.append(&a).expect("append a");
            let b = event_batch();
            second_id = b.batch_id();
            let _offset_b = wal.append(&b).expect("append b");
            wal.ack(offset_a).expect("ack a only");
        }

        // Reopen: the events batch must replay (same id, same contents).
        let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("reopen");
        let pending = wal.pending().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.batch_id(), second_id);
        assert_ne!(pending[0].1.batch_id(), first_id);
    }

    #[test]
    fn quota_drop_counts_and_rejects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wal = Wal::open(dir.path(), 64, DiskFullPolicy::DropWithHealthEvent).expect("open");
        // Each metric batch is larger than the 64-byte quota.
        let _ = wal.append(&metric_batch()).expect_err("quota exceeded");
        assert_eq!(wal.dropped_batches(), 1);

        let mut reject = Wal::open(dir.path(), 64, DiskFullPolicy::Reject).expect("open");
        assert!(matches!(
            reject.append(&metric_batch()),
            Err(WalError::QuotaExceeded { .. })
        ));
        assert_eq!(reject.dropped_batches(), 0, "Reject does not count drops");
    }

    #[test]
    fn torn_tail_is_truncated_and_previous_entry_replays() {
        let dir = tempfile::tempdir().expect("tempdir");
        let batch = metric_batch();
        let first_id = batch.batch_id();
        {
            let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("open");
            let _offset = wal.append(&batch).expect("append good entry");
        }

        // Simulate kill -9 mid-append: a torn tail with no valid CRC prefix.
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("wal.log"))
            .expect("open log");
        file.write_all(b"deadbeef torn-write").expect("torn tail");

        let mut wal = Wal::open(dir.path(), 1 << 20, DiskFullPolicy::Reject).expect("reopen");
        let pending = wal.pending().expect("recover");
        assert_eq!(pending.len(), 1, "the torn tail is dropped, not replayed");
        assert_eq!(pending[0].1.batch_id(), first_id);
        // The file is truncated back to the last good entry.
        assert_eq!(wal.len, pending[0].0);
    }
}
