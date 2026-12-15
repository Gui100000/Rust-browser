//! Durable single-file ACID [`AuditSink`] backed by Pure-Rust `redb`.

use std::path::Path;
use std::sync::Mutex;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::audit::{AuditRecord, AuditSink};
use crate::error::CoreError;
use crate::persistence::{MAX_PERSISTED_JSON_BYTES, validate_store_path};

const AUDIT_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("audit_sink_meta");
const AUDIT_RECORDS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_sink_records");
const NEXT_SEQUENCE_KEY: &str = "next_sequence";

/// Thread-safe, durable [`AuditSink`] backed by Pure-Rust `redb`.
///
/// Unlike [`crate::InMemoryAuditSink`] (capped at 1,024 RAM entries), `RedbAuditSink`
/// durably persists redacted [`AuditRecord`] entries to a single ACID `redb` database
/// file with a persisted monotonic `sequence` counter across process restarts.
pub struct RedbAuditSink {
    db: Mutex<Database>,
}

impl std::fmt::Debug for RedbAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbAuditSink")
            .field("len", &self.len().ok())
            .finish_non_exhaustive()
    }
}

impl RedbAuditSink {
    /// Opens or creates a durable `redb` audit log database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        validate_store_path(path)?;
        let db = Database::create(path).map_err(|err| {
            CoreError::ConfigError(format!("failed to open redb audit store: {err}"))
        })?;

        // Ensure tables and initial sequence counter exist atomically.
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to initialize redb audit store: {err}"))
        })?;
        {
            let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open audit meta table: {err}"))
            })?;
            let has_seq = meta_table
                .get(NEXT_SEQUENCE_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read audit sequence: {err}"))
                })?
                .is_some();
            if !has_seq {
                meta_table.insert(NEXT_SEQUENCE_KEY, 1_u64).map_err(|err| {
                    CoreError::ConfigError(format!("failed to seed audit sequence: {err}"))
                })?;
            }
            let _records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open audit records table: {err}"))
            })?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit audit store init: {err}"))
        })?;

        Ok(Self { db: Mutex::new(db) })
    }

    /// Returns the number of persisted audit records.
    pub fn len(&self) -> Result<usize, CoreError> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = db
            .begin_read()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin audit read: {err}")))?;
        let table = read_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open audit records table: {err}"))
        })?;
        let count = table.len().map_err(|err| {
            CoreError::ConfigError(format!("failed to count audit records: {err}"))
        })?;
        usize::try_from(count)
            .map_err(|_| CoreError::ConfigError("audit record count overflow".to_owned()))
    }

    /// Returns `true` when no audit records are currently stored.
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        Ok(self.len()? == 0)
    }

    /// Returns the next monotonic sequence number that will be assigned on append.
    pub fn next_sequence(&self) -> Result<u64, CoreError> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = db
            .begin_read()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin audit read: {err}")))?;
        let table = read_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open audit meta table: {err}"))
        })?;
        let seq = table
            .get(NEXT_SEQUENCE_KEY)
            .map_err(|err| CoreError::ConfigError(format!("failed to read audit sequence: {err}")))?
            .map_or(1, |v| v.value());
        Ok(seq)
    }

    /// Clears all persisted audit records without resetting the monotonic sequence counter.
    pub fn clear(&self) -> Result<(), CoreError> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let write_txn = db
            .begin_write()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin audit clear: {err}")))?;
        {
            let mut table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open audit records table: {err}"))
            })?;
            let keys: Vec<u64> = table
                .iter()
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to scan audit records: {err}"))
                })?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for key in keys {
                table.remove(key).map_err(|err| {
                    CoreError::ConfigError(format!("failed to delete audit record {key}: {err}"))
                })?;
            }
        }
        write_txn
            .commit()
            .map_err(|err| CoreError::ConfigError(format!("failed to commit audit clear: {err}")))
    }

    /// Exports all persisted audit records as newline-delimited RFC 8259 JSON (`JSONL`),
    /// with sensitive tokens redacted.
    pub fn export_jsonl(&self) -> Result<String, CoreError> {
        let records = self.snapshot();
        let mut out = String::new();
        for record in records {
            out.push_str(&record.to_json_line());
            out.push('\n');
        }
        Ok(out)
    }

    /// Redacts and durably appends `record`, returning a structured error if the
    /// serialized payload exceeds [`MAX_PERSISTED_JSON_BYTES`] or the write fails.
    pub fn try_record(&self, record: AuditRecord) -> Result<(), CoreError> {
        self.append_record(record)
    }

    fn append_record(&self, record: AuditRecord) -> Result<(), CoreError> {
        let mut redacted = record.redacted();
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let write_txn = db
            .begin_write()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin audit write: {err}")))?;
        {
            let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open audit meta table: {err}"))
            })?;
            let seq = meta_table
                .get(NEXT_SEQUENCE_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read audit sequence: {err}"))
                })?
                .map_or(1, |v| v.value());

            redacted.sequence = seq;
            let encoded = serde_json::to_string(&redacted).map_err(|err| {
                CoreError::ConfigError(format!("failed to encode audit record: {err}"))
            })?;
            if encoded.len() > MAX_PERSISTED_JSON_BYTES {
                return Err(CoreError::ConfigError(
                    "persisted audit record exceeds maximum allowed size".to_owned(),
                ));
            }

            let mut records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open audit records table: {err}"))
            })?;
            records_table.insert(seq, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to insert audit record: {err}"))
            })?;

            meta_table
                .insert(NEXT_SEQUENCE_KEY, seq.saturating_add(1))
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to increment audit sequence: {err}"))
                })?;
        }
        write_txn
            .commit()
            .map_err(|err| CoreError::ConfigError(format!("failed to commit audit record: {err}")))
    }
}

impl AuditSink for RedbAuditSink {
    fn record(&self, record: AuditRecord) {
        let _ = self.append_record(record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(read_txn) = db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = read_txn.open_table(AUDIT_RECORDS_TABLE) else {
            return Vec::new();
        };
        let Ok(iter) = table.iter() else {
            return Vec::new();
        };

        let mut records = Vec::new();
        for entry in iter {
            let Ok((_, value)) = entry else {
                continue;
            };
            if value.value().len() > MAX_PERSISTED_JSON_BYTES {
                continue;
            }
            if let Ok(record) = serde_json::from_str::<AuditRecord>(value.value()) {
                records.push(record);
            }
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{ActorIdentity, AuditEventKind, AuditOutcome};
    use crate::taint::TrustLevel;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static AUDIT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_audit_path(label: &str) -> PathBuf {
        let seq = AUDIT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust-browser-redb-audit-{label}-{}-{seq}.redb",
            std::process::id()
        ))
    }

    #[test]
    fn redb_audit_sink_persists_over_1024_records_and_monotonic_sequence_across_reopen() {
        let path = temp_audit_path("over1024");
        let _ = std::fs::remove_file(&path);

        let total_before_reopen = 1_100_usize;
        {
            let sink = RedbAuditSink::open(&path).expect("open redb audit sink");
            for i in 0..total_before_reopen {
                sink.record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::Navigation,
                    AuditOutcome::Allowed,
                    format!("event {i} Bearer sk-secret-token-{i}"),
                ));
            }
            assert_eq!(sink.len().expect("len"), total_before_reopen);
        }

        // Reopen and append more entries, verifying sequence continuity and redaction.
        let reopened = RedbAuditSink::open(&path).expect("reopen redb audit sink");
        assert_eq!(reopened.len().expect("reopened len"), total_before_reopen);
        assert_eq!(
            reopened.next_sequence().expect("next seq"),
            (total_before_reopen as u64) + 1
        );

        reopened.record(AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::Navigation,
            AuditOutcome::Denied {
                reason: "blocked api_key=sk-live-secret-9999".to_owned(),
            },
            "post-reopen check",
        ));

        let snap = reopened.snapshot();
        assert_eq!(snap.len(), total_before_reopen + 1);
        assert_eq!(snap.first().map(|r| r.sequence), Some(1));
        assert_eq!(
            snap.last().map(|r| r.sequence),
            Some((total_before_reopen as u64) + 1)
        );
        for (idx, rec) in snap.iter().enumerate() {
            assert_eq!(rec.sequence, (idx as u64) + 1);
            assert!(!rec.summary.contains("sk-secret-token-"));
        }

        let jsonl = reopened.export_jsonl().expect("export jsonl");
        assert_eq!(jsonl.lines().count(), total_before_reopen + 1);
        assert!(!jsonl.contains("sk-live-secret-9999"));
        assert!(!jsonl.contains("sk-secret-token-"));

        // Clear preserves monotonic sequence.
        reopened.clear().expect("clear");
        assert!(reopened.is_empty().expect("empty after clear"));
        assert_eq!(
            reopened.next_sequence().expect("seq preserved"),
            (total_before_reopen as u64) + 2
        );

        let _ = std::fs::remove_file(&path);
    }
}
