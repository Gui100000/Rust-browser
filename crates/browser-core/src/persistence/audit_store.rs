//! Durable single-file ACID [`AuditSink`] backed by Pure-Rust `redb`.

use std::path::Path;
use std::sync::Mutex;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::audit::{
    AUDIT_RECORD_SCHEMA_VERSION, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink,
};
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY, backup_store_file, migrate_redb_store,
    open_or_create_redb_database, validate_store_path,
};
use crate::taint::TrustLevel;

/// Current supported schema version for [`RedbAuditSink`] databases.
pub const AUDIT_STORE_SCHEMA_VERSION: u32 = 1;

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

fn read_audit_schema_version(read_txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
    match read_txn.open_table(AUDIT_META_TABLE) {
        Ok(table) => {
            let has_seq = table
                .get(NEXT_SEQUENCE_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read audit sequence: {err}"))
                })?
                .is_some();
            match table.get(SCHEMA_VERSION_KEY).map_err(|err| {
                CoreError::ConfigError(format!("failed to read audit schema_version: {err}"))
            })? {
                Some(raw_ver) => {
                    let parsed = u32::try_from(raw_ver.value()).map_err(|_| {
                        CoreError::ConfigError(format!(
                            "audit store schema_version {} exceeds u32 range",
                            raw_ver.value()
                        ))
                    })?;
                    Ok(Some(parsed))
                }
                None if has_seq => Ok(Some(0)),
                None => Ok(None),
            }
        }
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to open audit meta table: {err}"
        ))),
    }
}

impl RedbAuditSink {
    /// Opens or creates a durable `redb` audit log database at `path`.
    ///
    /// Legacy unversioned stores are backed up atomically to `<path>.bak` and upgraded to
    /// [`AUDIT_STORE_SCHEMA_VERSION`] in a single write transaction while preserving monotonic
    /// `next_sequence` continuity. Stores declaring a future `schema_version` fail closed
    /// without modifying disk state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        validate_store_path(path)?;

        // Inspect existing database read-only first so unsupported future schema versions
        // fail closed without opening the file read-write or mutating a single byte on disk.
        // If an unclean prior shutdown requires redb crash repair (`RepairAborted`), defer
        // inspection until after `Database::create` completes recovery.
        let mut needs_post_open_check = false;
        let mut detected_version = if path.exists() {
            match redb::ReadOnlyDatabase::open(path) {
                Ok(ro_db) => {
                    let version = {
                        let read_txn = ro_db.begin_read().map_err(|err| {
                            CoreError::ConfigError(format!("failed to begin audit read: {err}"))
                        })?;
                        read_audit_schema_version(&read_txn)?
                    };
                    let _ = ro_db.close();
                    version
                }
                Err(redb::DatabaseError::RepairAborted) => {
                    needs_post_open_check = true;
                    None
                }
                Err(err) => {
                    return Err(CoreError::ConfigError(format!(
                        "failed to inspect redb audit store: {err}"
                    )));
                }
            }
        } else {
            None
        };

        if let Some(current_version) = detected_version
            && current_version > AUDIT_STORE_SCHEMA_VERSION
        {
            let backup = crate::config_store::backup_path_for(path);
            return Err(CoreError::ConfigError(format!(
                "unsupported future redb audit store schema_version {current_version} (maximum supported is {AUDIT_STORE_SCHEMA_VERSION}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
                path.display(),
                backup.display()
            )));
        }

        let mut pre_upgrade_backup = if let Some(current_version) = detected_version
            && current_version < AUDIT_STORE_SCHEMA_VERSION
        {
            Some(backup_store_file(path)?)
        } else {
            None
        };

        let mut db = open_or_create_redb_database(path, "redb audit store")?;
        crate::secure_fs::harden_file_permissions(path, "redb audit store")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;

        if needs_post_open_check {
            detected_version = {
                let read_txn = db.begin_read().map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to begin audit read after repair: {err}"
                    ))
                })?;
                read_audit_schema_version(&read_txn)?
            };
            if let Some(current_version) = detected_version
                && current_version < AUDIT_STORE_SCHEMA_VERSION
            {
                drop(db);
                pre_upgrade_backup = Some(backup_store_file(path)?);
                db = open_or_create_redb_database(path, "redb audit store")?;
                crate::secure_fs::harden_file_permissions(path, "redb audit store")
                    .map_err(|err| CoreError::ConfigError(err.to_string()))?;
            }
        }

        if let Some(current_version) = detected_version {
            migrate_redb_store(
                path,
                &db,
                "redb audit store",
                current_version,
                AUDIT_STORE_SCHEMA_VERSION,
                pre_upgrade_backup,
                |write_txn, from_version| match from_version {
                    0 => {
                        let mut records_table =
                            write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to open audit records table during migration: {err}"
                                ))
                            })?;
                        let upgraded_rows: Vec<(u64, String)> = records_table
                            .iter()
                            .map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to iterate audit records during migration: {err}"
                                ))
                            })?
                            .map(|entry| {
                                let (seq, value) = entry.map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to read audit row during migration: {err}"
                                    ))
                                })?;
                                let mut record =
                                    decode_persisted_audit_record(seq.value(), value.value())?;
                                record.schema_version = AUDIT_RECORD_SCHEMA_VERSION;
                                let encoded = serde_json::to_string(&record).map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to encode migrated audit record {}: {err}",
                                        seq.value()
                                    ))
                                })?;
                                Ok((seq.value(), encoded))
                            })
                            .collect::<Result<Vec<_>, CoreError>>()?;
                        for (seq, encoded) in upgraded_rows {
                            records_table.insert(seq, encoded.as_str()).map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to store migrated audit record {seq}: {err}"
                                ))
                            })?;
                        }
                        Ok(())
                    }
                    other => Err(CoreError::ConfigError(format!(
                        "missing audit store migrator for v{other} -> v{}",
                        other + 1
                    ))),
                },
                |write_txn, next_version| {
                    let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open audit meta table to write schema_version: {err}"
                        ))
                    })?;
                    meta_table
                        .insert(SCHEMA_VERSION_KEY, u64::from(next_version))
                        .map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to write audit schema_version: {err}"
                            ))
                        })?;
                    Ok(())
                },
            )?;
        } else {
            // Brand-new store: seed tables, initial sequence counter, and schema_version atomically.
            let write_txn = db.begin_write().map_err(|err| {
                CoreError::ConfigError(format!("failed to initialize redb audit store: {err}"))
            })?;
            {
                let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
                    CoreError::ConfigError(format!("failed to open audit meta table: {err}"))
                })?;
                meta_table.insert(NEXT_SEQUENCE_KEY, 1_u64).map_err(|err| {
                    CoreError::ConfigError(format!("failed to seed audit sequence: {err}"))
                })?;
                meta_table
                    .insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to seed audit schema_version: {err}"
                        ))
                    })?;
                let _records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                    CoreError::ConfigError(format!("failed to open audit records table: {err}"))
                })?;
            }
            write_txn.commit().map_err(|err| {
                CoreError::ConfigError(format!("failed to commit audit store init: {err}"))
            })?;
        }

        Ok(Self { db: Mutex::new(db) })
    }

    /// Returns the persisted `schema_version` recorded in `AUDIT_META_TABLE`.
    pub fn schema_version(&self) -> Result<u32, CoreError> {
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
        let raw = table
            .get(SCHEMA_VERSION_KEY)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to read audit schema_version: {err}"))
            })?
            .ok_or_else(|| {
                CoreError::ConfigError("audit meta table missing schema_version key".to_owned())
            })?;
        u32::try_from(raw.value()).map_err(|_| {
            CoreError::ConfigError(format!(
                "audit store schema_version {} exceeds u32 range",
                raw.value()
            ))
        })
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

    /// Reads and validates all persisted audit records, returning an explicit [`CoreError`]
    /// if any stored row is unreadable, oversized, corrupted, or uses an unsupported future
    /// [`AuditRecord::schema_version`].
    pub fn try_snapshot(&self) -> Result<Vec<AuditRecord>, CoreError> {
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
        let iter = table.iter().map_err(|err| {
            CoreError::ConfigError(format!("failed to iterate audit records: {err}"))
        })?;

        let mut records = Vec::new();
        for entry in iter {
            let (seq, value) = entry.map_err(|err| {
                CoreError::ConfigError(format!("failed to read persisted audit record row: {err}"))
            })?;
            let record = decode_persisted_audit_record(seq.value(), value.value())?;
            records.push(record);
        }
        Ok(records)
    }

    /// Exports all persisted audit records as newline-delimited RFC 8259 JSON (`JSONL`),
    /// with sensitive tokens redacted. Fails closed if any persisted row cannot be decoded.
    pub fn export_jsonl(&self) -> Result<String, CoreError> {
        let records = self.try_snapshot()?;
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

            redacted.schema_version = AUDIT_RECORD_SCHEMA_VERSION;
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
        let read_txn = match db.begin_read() {
            Ok(txn) => txn,
            Err(err) => {
                return vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to begin audit read: {err}"),
                )];
            }
        };
        let table = match read_txn.open_table(AUDIT_RECORDS_TABLE) {
            Ok(tbl) => tbl,
            Err(err) => {
                return vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to open audit records table: {err}"),
                )];
            }
        };
        let iter = match table.iter() {
            Ok(it) => it,
            Err(err) => {
                return vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to iterate audit records: {err}"),
                )];
            }
        };

        let mut records = Vec::new();
        for entry in iter {
            match entry {
                Ok((seq, value)) => {
                    match decode_persisted_audit_record(seq.value(), value.value()) {
                        Ok(record) => records.push(record),
                        Err(err) => {
                            records.push(corrupted_audit_placeholder(seq.value(), &err.to_string()))
                        }
                    }
                }
                Err(err) => {
                    records.push(corrupted_audit_placeholder(
                        0,
                        &format!("failed to read audit row: {err}"),
                    ));
                }
            }
        }
        records
    }
}

fn decode_persisted_audit_record(sequence: u64, raw: &str) -> Result<AuditRecord, CoreError> {
    if raw.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "persisted audit record sequence={sequence} exceeds maximum allowed size ({MAX_PERSISTED_JSON_BYTES} bytes)"
        )));
    }
    let record: AuditRecord = serde_json::from_str(raw).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to decode persisted audit record sequence={sequence}: {err}"
        ))
    })?;
    if record.schema_version > AUDIT_RECORD_SCHEMA_VERSION {
        return Err(CoreError::ConfigError(format!(
            "audit record sequence={sequence} declares unsupported future schema_version {} (maximum supported is {AUDIT_RECORD_SCHEMA_VERSION})",
            record.schema_version
        )));
    }
    Ok(record)
}

fn corrupted_audit_placeholder(sequence: u64, reason: &str) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Denied {
            reason: format!("audit_record_decode_error: {reason}"),
        },
        format!("unreadable persisted audit record at sequence={sequence}"),
    );
    record.sequence = sequence;
    record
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

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_unversioned_audit_store_backs_up_migrates_and_preserves_sequence() {
        let path = temp_audit_path("legacy-v0");
        let backup = crate::config_store::backup_path_for(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);

        // Seed a legacy v0 audit.redb without schema_version key or field.
        {
            let db = Database::create(&path).expect("create legacy audit db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, 4_u64).expect("seed seq");

                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                let legacy_json = r#"{"sequence":3,"timestamp_utc_ms":1700000000000,"actor":{"kind":"human"},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{"status":"allowed"},"summary":"legacy entry"}"#;
                records
                    .insert(3_u64, legacy_json)
                    .expect("insert legacy record");
            }
            write_txn.commit().expect("commit");
        }

        let reopened = RedbAuditSink::open(&path).expect("legacy audit store should migrate");
        assert!(backup.exists(), "pre-upgrade .bak snapshot must be created");
        assert_eq!(
            reopened.schema_version().expect("schema version"),
            AUDIT_STORE_SCHEMA_VERSION
        );
        assert_eq!(reopened.next_sequence().expect("next seq preserved"), 4);

        let rows = reopened.try_snapshot().expect("try_snapshot succeeds");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].sequence, 3);
        assert_eq!(rows[0].schema_version, AUDIT_RECORD_SCHEMA_VERSION);
        assert_eq!(rows[0].summary, "legacy entry");

        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);
    }

    #[test]
    fn audit_store_fails_closed_on_future_schema_and_surfaces_corrupted_rows() {
        let future_path = temp_audit_path("future-v99");
        let future_backup = crate::config_store::backup_path_for(&future_path);
        let _ = std::fs::remove_file(&future_path);
        let _ = std::fs::remove_file(&future_backup);

        {
            let db = Database::create(&future_path).expect("create future audit db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, 1_u64).expect("seq");
                meta.insert(SCHEMA_VERSION_KEY, 99_u64).expect("future ver");
            }
            write_txn.commit().expect("commit");
        }

        let before = std::fs::read(&future_path).expect("read before");
        let err = RedbAuditSink::open(&future_path)
            .expect_err("future audit schema_version must fail closed");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("99"));
        assert!(!future_backup.exists());
        assert_eq!(std::fs::read(&future_path).expect("read after"), before);
        let _ = std::fs::remove_file(&future_path);

        // Corrupted record must fail closed in try_snapshot()/export_jsonl() and surface in snapshot().
        let corrupt_path = temp_audit_path("corrupt-row");
        let _ = std::fs::remove_file(&corrupt_path);
        let sink = RedbAuditSink::open(&corrupt_path).expect("open clean store");
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "valid row",
        ));
        drop(sink);

        // Inject a corrupted JSON row directly into the v1 database.
        {
            let db = Database::create(&corrupt_path).expect("reopen raw db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                records
                    .insert(2_u64, "{not-valid-json")
                    .expect("insert corrupt row");
            }
            write_txn.commit().expect("commit");
        }

        let reopened = RedbAuditSink::open(&corrupt_path).expect("reopen v1 store");
        let err = reopened
            .try_snapshot()
            .expect_err("try_snapshot must fail on corrupted row");
        assert!(err.to_string().contains("sequence=2"));
        assert!(reopened.export_jsonl().is_err());

        // Infallible AuditSink::snapshot must surface an explicit error entry instead of silently dropping row 2.
        let snap = reopened.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[1].sequence, 2);
        assert!(matches!(
            snap[1].outcome,
            AuditOutcome::Denied { ref reason } if reason.contains("audit_record_decode_error")
        ));

        drop(reopened);
        let _ = std::fs::remove_file(&corrupt_path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_audit_store_creates_and_tightens_database_to_owner_only_0600_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let path = temp_audit_path("unix-perm-0600");
        let _ = std::fs::remove_file(&path);

        let sink = RedbAuditSink::open(&path).expect("open new audit store");
        let created_mode = std::fs::symlink_metadata(&path)
            .expect("stat created audit.redb")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            created_mode, 0o600,
            "new audit.redb must be created with mode 0600, got {created_mode:o}"
        );
        drop(sink);

        // Relax permissions to 0644 and verify reopening tightens them back to 0600.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("relax permissions to 0644");
        let reopened = RedbAuditSink::open(&path).expect("reopen audit store");
        let tightened_mode = std::fs::symlink_metadata(&path)
            .expect("stat reopened audit.redb")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            tightened_mode, 0o600,
            "reopening audit.redb must tighten mode to 0600, got {tightened_mode:o}"
        );
        drop(reopened);

        let _ = std::fs::remove_file(&path);
    }
}
