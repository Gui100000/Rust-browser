//! Append-only Pure-Rust JSONL file-backed [`AuditSink`] for desktop builds.
//!
//! Gated behind the `desktop-profiles` Cargo feature so `--no-default-features`
//! mobile builds (Android/iOS) remain completely free of desktop filesystem assumptions.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use browser_core::{AuditRecord, AuditSink, CoreError, DEFAULT_AUDIT_SINK_CAPACITY};

#[derive(Debug)]
struct FileAuditState {
    records: VecDeque<AuditRecord>,
    max_records: usize,
    next_sequence: u64,
}

/// Append-only Pure-Rust JSONL [`AuditSink`] backed by a desktop filesystem path.
///
/// Every recorded [`AuditRecord`] is assigned a monotonic sequence number, redacted via
/// [`AuditRecord::redacted`], appended as a single RFC 8259 JSON line using
/// [`std::fs::OpenOptions::append`], and retained in a bounded in-memory ring buffer for
/// [`AuditSink::snapshot`].
#[derive(Debug)]
pub struct FileAuditSink {
    path: PathBuf,
    state: Mutex<FileAuditState>,
}

impl FileAuditSink {
    /// Creates or opens an append-only JSONL audit log at `path` with an in-memory snapshot
    /// capacity of [`DEFAULT_AUDIT_SINK_CAPACITY`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `path` cannot be created or opened for appending.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, CoreError> {
        Self::with_capacity(path, DEFAULT_AUDIT_SINK_CAPACITY)
    }

    /// Creates or opens an append-only JSONL audit log at `path` with a custom in-memory
    /// ring-buffer snapshot capacity.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `path` cannot be created or opened for appending.
    pub fn with_capacity(path: impl Into<PathBuf>, max_records: usize) -> Result<Self, CoreError> {
        let path = path.into();
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to open audit log file `{}` for append: {err}",
                    path.display()
                ))
            })?;

        Ok(Self {
            path,
            state: Mutex::new(FileAuditState {
                records: VecDeque::with_capacity(max_records.min(DEFAULT_AUDIT_SINK_CAPACITY)),
                max_records,
                next_sequence: 1,
            }),
        })
    }

    /// Returns the filesystem path of the append-only JSONL audit log.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, mut record: AuditRecord) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if record.sequence == 0 {
            record.sequence = guard.next_sequence;
            guard.next_sequence = guard.next_sequence.saturating_add(1);
        } else {
            guard.next_sequence = guard.next_sequence.max(record.sequence.saturating_add(1));
        }

        let safe_record = record.redacted();
        let line = safe_record.to_json_line();

        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }

        if guard.max_records == 0 {
            return;
        }
        if guard.records.len() == guard.max_records {
            guard.records.pop_front();
        }
        guard.records.push_back(safe_record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.iter().cloned().collect()
    }
}
