//! Append-only Pure-Rust JSONL file-backed [`AuditSink`] for desktop builds.
//!
//! Gated behind the `desktop-profiles` Cargo feature so `--no-default-features`
//! mobile builds (Android/iOS) remain completely free of desktop filesystem assumptions.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use browser_core::{
    AuditRecord, AuditSink, CoreError, DEFAULT_AUDIT_SINK_CAPACITY, open_private_append_file,
};

#[derive(Debug)]
struct FileAuditState {
    file: File,
    records: VecDeque<AuditRecord>,
    max_records: usize,
    next_sequence: u64,
}

/// Append-only Pure-Rust JSONL [`AuditSink`] backed by a desktop filesystem path.
///
/// Every recorded [`AuditRecord`] is assigned a monotonic sequence number, redacted via
/// [`AuditRecord::redacted`], appended as a single RFC 8259 JSON line through the
/// pre-opened append-only [`std::fs::File`] handle, and retained in a bounded in-memory
/// ring buffer for [`AuditSink::snapshot`].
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
    /// Returns [`CoreError::ConfigError`] if `path` fails validation or cannot be created or
    /// opened for appending.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, CoreError> {
        Self::with_capacity(path, DEFAULT_AUDIT_SINK_CAPACITY)
    }

    /// Creates or opens an append-only JSONL audit log at `path` with a custom in-memory
    /// ring-buffer snapshot capacity.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `path` fails validation or cannot be created or
    /// opened for appending.
    pub fn with_capacity(path: impl Into<PathBuf>, max_records: usize) -> Result<Self, CoreError> {
        let path = path.into();
        let file = open_private_append_file(&path, "audit log").map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to open audit log file `{}` for append: {err}",
                path.display()
            ))
        })?;

        Ok(Self {
            path,
            state: Mutex::new(FileAuditState {
                file,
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

        let _ = writeln!(guard.file, "{line}");
        let _ = guard.file.flush();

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, TrustLevel};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-audit-file-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn sample_record(summary: &str) -> AuditRecord {
        AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            summary,
        )
    }

    #[test]
    fn with_capacity_rejects_empty_nul_and_traversal_paths() {
        for bad in [
            Path::new(""),
            Path::new("audit\0log.jsonl"),
            Path::new("nested/../audit.jsonl"),
            Path::new("../audit.jsonl"),
        ] {
            let err = FileAuditSink::with_capacity(bad, 16)
                .expect_err("invalid audit log path must be rejected");
            assert!(matches!(err, CoreError::ConfigError(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn with_capacity_rejects_symlink_target_and_symlink_parent_and_enforces_0600() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = unique_temp_dir("symlinks-and-mode");
        let real_dir = root.join("real_dir");
        fs::create_dir_all(&real_dir).expect("create real_dir");

        let decoy_file = real_dir.join("decoy.jsonl");
        fs::write(&decoy_file, b"original\n").expect("write decoy");

        let file_link = root.join("audit_link.jsonl");
        symlink(&decoy_file, &file_link).expect("create file symlink");
        assert!(FileAuditSink::with_capacity(&file_link, 16).is_err());
        assert_eq!(
            fs::read_to_string(&decoy_file).expect("read decoy"),
            "original\n"
        );

        let dir_link = root.join("link_dir");
        symlink(&real_dir, &dir_link).expect("create dir symlink");
        assert!(FileAuditSink::with_capacity(dir_link.join("audit.jsonl"), 16).is_err());

        let valid_path = real_dir.join("audit.jsonl");
        let sink = FileAuditSink::with_capacity(&valid_path, 16).expect("open valid audit log");
        sink.record(sample_record("first event"));

        let mode = fs::symlink_metadata(&valid_path)
            .expect("stat audit log")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "audit log must be created with 0600 mode, got {mode:o}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn record_keeps_writing_to_original_inode_after_symlink_swap() {
        use std::os::unix::fs::symlink;

        let root = unique_temp_dir("symlink-swap");
        let audit_path = root.join("audit.jsonl");
        let moved_path = root.join("audit_original_inode.jsonl");
        let decoy_path = root.join("decoy.jsonl");

        let sink = FileAuditSink::with_capacity(&audit_path, 16).expect("open audit log");
        sink.record(sample_record("before swap"));

        // Move the original file aside and replace `audit_path` with a symlink to `decoy_path`.
        fs::rename(&audit_path, &moved_path).expect("rename original audit file");
        symlink(&decoy_path, &audit_path).expect("swap audit path with symlink");

        sink.record(sample_record("after swap"));

        assert!(
            !decoy_path.exists(),
            "FileAuditSink::record must never reopen self.path or follow a swapped symlink"
        );
        let original_contents =
            fs::read_to_string(&moved_path).expect("read original inode contents");
        assert!(original_contents.contains("before swap"));
        assert!(original_contents.contains("after swap"));
        assert_eq!(original_contents.lines().count(), 2);

        let _ = fs::remove_dir_all(&root);
    }
}
