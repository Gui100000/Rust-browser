//! Durable single-file ACID [`AuditSink`] backed by Pure-Rust `redb`.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::audit::{
    AUDIT_RECORD_SCHEMA_VERSION, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord,
    AuditSink, redact_sensitive_text,
};
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_AUDIT_ROWS, MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY, backup_store_file,
    migrate_redb_store, open_or_create_redb_database, validate_store_path,
};
use crate::taint::TrustLevel;

/// Current supported schema version for [`RedbAuditSink`] databases.
pub const AUDIT_STORE_SCHEMA_VERSION: u32 = 1;

const AUDIT_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("audit_sink_meta");
const AUDIT_RECORDS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_sink_records");
const NEXT_SEQUENCE_KEY: &str = "next_sequence";
const FALLBACK_SUMMARY_MAX_BYTES: usize = 1024;
const FALLBACK_OUTCOME_MAX_BYTES: usize = 512;
const FALLBACK_IDENTIFIER_MAX_BYTES: usize = 256;
const FALLBACK_SUMMARY_SUFFIX: &str = " [truncated: oversized audit record]";
const FALLBACK_FIELD_SUFFIX: &str = " [truncated]";

enum AppendRecordError {
    Oversized(CoreError),
    Other(CoreError),
}

impl AppendRecordError {
    fn into_core_error(self) -> CoreError {
        match self {
            Self::Oversized(err) | Self::Other(err) => err,
        }
    }
}

/// Thread-safe, durable [`AuditSink`] backed by Pure-Rust `redb`.
///
/// Unlike [`crate::InMemoryAuditSink`] (capped at 1,024 RAM entries), `RedbAuditSink`
/// durably persists redacted [`AuditRecord`] entries to a single ACID `redb` database
/// file with a persisted monotonic `sequence` counter across process restarts.
pub struct RedbAuditSink {
    db: Mutex<Database>,
    dropped_record_count: AtomicU64,
}

impl std::fmt::Debug for RedbAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbAuditSink")
            .field("len", &self.len().ok())
            .field("dropped_record_count", &self.dropped_record_count())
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
            Some(backup_store_file(path, current_version)?)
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
                pre_upgrade_backup = Some(backup_store_file(path, current_version)?);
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
                        let row_count = records_table.len().map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to count audit records during migration: {err}"
                            ))
                        })?;
                        if row_count > MAX_PERSISTED_AUDIT_ROWS as u64 {
                            return Err(CoreError::ConfigError(format!(
                                "persisted audit record count ({row_count}) exceeds maximum allowed rows ({MAX_PERSISTED_AUDIT_ROWS})"
                            )));
                        }
                        let mut upgraded_rows = Vec::new();
                        {
                            let iter = records_table.iter().map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to iterate audit records during migration: {err}"
                                ))
                            })?;
                            for entry in iter {
                                if upgraded_rows.len() >= MAX_PERSISTED_AUDIT_ROWS {
                                    return Err(CoreError::ConfigError(format!(
                                        "persisted audit record count exceeds maximum allowed rows ({MAX_PERSISTED_AUDIT_ROWS})"
                                    )));
                                }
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
                                upgraded_rows.push((seq.value(), encoded));
                            }
                        }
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

        Ok(Self {
            db: Mutex::new(db),
            dropped_record_count: AtomicU64::new(0),
        })
    }

    /// Returns the number of audit records dropped after both primary and fallback persistence failed.
    #[must_use]
    pub fn dropped_record_count(&self) -> u64 {
        self.dropped_record_count.load(Ordering::Relaxed)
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
    /// if the store exceeds [`MAX_PERSISTED_AUDIT_ROWS`] or if any stored row is unreadable,
    /// oversized, corrupted, sequence-mismatched, or uses an unsupported future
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
        let row_count = table.len().map_err(|err| {
            CoreError::ConfigError(format!("failed to count audit records: {err}"))
        })?;
        if row_count > MAX_PERSISTED_AUDIT_ROWS as u64 {
            return Err(CoreError::ConfigError(format!(
                "persisted audit record count ({row_count}) exceeds maximum allowed rows ({MAX_PERSISTED_AUDIT_ROWS})"
            )));
        }
        let iter = table.iter().map_err(|err| {
            CoreError::ConfigError(format!("failed to iterate audit records: {err}"))
        })?;

        let mut records = Vec::new();
        for entry in iter {
            if records.len() >= MAX_PERSISTED_AUDIT_ROWS {
                return Err(CoreError::ConfigError(format!(
                    "persisted audit record count exceeds maximum allowed rows ({MAX_PERSISTED_AUDIT_ROWS})"
                )));
            }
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
        let mut redacted = record.redacted();
        self.append_redacted_record(&mut redacted)
            .map_err(AppendRecordError::into_core_error)
    }

    fn append_redacted_record(&self, redacted: &mut AuditRecord) -> Result<(), AppendRecordError> {
        self.append_redacted_record_with_cap(redacted, MAX_PERSISTED_AUDIT_ROWS)
    }

    fn append_redacted_record_with_cap(
        &self,
        redacted: &mut AuditRecord,
        max_rows: usize,
    ) -> Result<(), AppendRecordError> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            AppendRecordError::Other(CoreError::ConfigError(format!(
                "failed to begin audit write: {err}"
            )))
        })?;
        {
            let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to open audit meta table: {err}"
                )))
            })?;
            let seq = meta_table
                .get(NEXT_SEQUENCE_KEY)
                .map_err(|err| {
                    AppendRecordError::Other(CoreError::ConfigError(format!(
                        "failed to read audit sequence: {err}"
                    )))
                })?
                .map_or(1, |v| v.value());

            redacted.schema_version = AUDIT_RECORD_SCHEMA_VERSION;
            redacted.sequence = seq;
            let encoded = serde_json::to_string(&redacted).map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to encode audit record: {err}"
                )))
            })?;
            if encoded.len() > MAX_PERSISTED_JSON_BYTES {
                return Err(AppendRecordError::Oversized(CoreError::ConfigError(
                    "persisted audit record exceeds maximum allowed size".to_owned(),
                )));
            }

            let mut records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to open audit records table: {err}"
                )))
            })?;
            records_table.insert(seq, encoded.as_str()).map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to insert audit record: {err}"
                )))
            })?;

            // Enforce bounded FIFO ring buffer atomically within the same write transaction,
            // also self-healing any pre-existing store seeded above `max_rows`.
            let max_rows_u64 = u64::try_from(max_rows).unwrap_or(u64::MAX);
            let mut row_count = records_table.len().map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to count audit records: {err}"
                )))
            })?;
            while row_count > max_rows_u64 {
                let popped = records_table.pop_first().map_err(|err| {
                    AppendRecordError::Other(CoreError::ConfigError(format!(
                        "failed to evict oldest audit record: {err}"
                    )))
                })?;
                if popped.is_none() {
                    break;
                }
                row_count = row_count.saturating_sub(1);
            }

            meta_table
                .insert(NEXT_SEQUENCE_KEY, seq.saturating_add(1))
                .map_err(|err| {
                    AppendRecordError::Other(CoreError::ConfigError(format!(
                        "failed to increment audit sequence: {err}"
                    )))
                })?;
        }
        write_txn.commit().map_err(|err| {
            AppendRecordError::Other(CoreError::ConfigError(format!(
                "failed to commit audit record: {err}"
            )))
        })
    }
}

impl AuditSink for RedbAuditSink {
    fn record(&self, record: AuditRecord) {
        let mut redacted = record.redacted();
        match self.append_redacted_record(&mut redacted) {
            Ok(()) => {}
            Err(AppendRecordError::Oversized(_)) => {
                let mut fallback = build_truncated_fallback_record(&redacted);
                if self.append_redacted_record(&mut fallback).is_err() {
                    self.dropped_record_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(AppendRecordError::Other(_)) => {
                self.dropped_record_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        let dropped = self.dropped_record_count();
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = match db.begin_read() {
            Ok(txn) => txn,
            Err(err) => {
                let mut out = vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to begin audit read: {err}"),
                )];
                if dropped > 0 {
                    out.push(dropped_records_placeholder(0, dropped));
                }
                return out;
            }
        };
        let table = match read_txn.open_table(AUDIT_RECORDS_TABLE) {
            Ok(tbl) => tbl,
            Err(err) => {
                let mut out = vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to open audit records table: {err}"),
                )];
                if dropped > 0 {
                    out.push(dropped_records_placeholder(0, dropped));
                }
                return out;
            }
        };
        let iter = match table.iter() {
            Ok(it) => it,
            Err(err) => {
                let mut out = vec![corrupted_audit_placeholder(
                    0,
                    &format!("failed to iterate audit records: {err}"),
                )];
                if dropped > 0 {
                    out.push(dropped_records_placeholder(0, dropped));
                }
                return out;
            }
        };

        let mut records = Vec::new();
        let mut truncated = false;
        for entry in iter {
            if records.len() >= MAX_PERSISTED_AUDIT_ROWS {
                truncated = true;
                break;
            }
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
        if truncated {
            let last_seq = records.last().map_or(0, |r| r.sequence);
            records.push(truncated_snapshot_placeholder(
                last_seq,
                MAX_PERSISTED_AUDIT_ROWS,
            ));
        }
        if dropped > 0 {
            let last_seq = records.last().map_or(0, |r| r.sequence);
            records.push(dropped_records_placeholder(last_seq, dropped));
        }
        records
    }
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn bound_identifier(input: &str) -> String {
    let redacted = redact_sensitive_text(input);
    if redacted.len() <= FALLBACK_IDENTIFIER_MAX_BYTES {
        return redacted;
    }
    let prefix = truncate_utf8_bytes(&redacted, FALLBACK_IDENTIFIER_MAX_BYTES);
    format!("{prefix}{FALLBACK_FIELD_SUFFIX}")
}

fn bound_actor(actor: &ActorIdentity) -> ActorIdentity {
    match actor {
        ActorIdentity::Human => ActorIdentity::Human,
        ActorIdentity::AnonymousUntrusted => ActorIdentity::AnonymousUntrusted,
        ActorIdentity::AutonomousAgent { agent_id } => ActorIdentity::AutonomousAgent {
            agent_id: bound_identifier(agent_id),
        },
        ActorIdentity::HeadlessGrounding { client_id } => ActorIdentity::HeadlessGrounding {
            client_id: bound_identifier(client_id),
        },
    }
}

fn build_truncated_fallback_record(record: &AuditRecord) -> AuditRecord {
    let summary_prefix = truncate_utf8_bytes(&record.summary, FALLBACK_SUMMARY_MAX_BYTES);
    let summary = format!("{summary_prefix}{FALLBACK_SUMMARY_SUFFIX}");

    let outcome = match &record.outcome {
        AuditOutcome::Allowed => AuditOutcome::Allowed,
        AuditOutcome::HumanApprovalRequired => AuditOutcome::HumanApprovalRequired,
        AuditOutcome::Approved => AuditOutcome::Approved,
        AuditOutcome::Denied { reason } => {
            let prefix = truncate_utf8_bytes(reason, FALLBACK_OUTCOME_MAX_BYTES);
            AuditOutcome::Denied {
                reason: format!("{prefix}{FALLBACK_FIELD_SUFFIX}"),
            }
        }
        AuditOutcome::Error { message } => {
            let prefix = truncate_utf8_bytes(message, FALLBACK_OUTCOME_MAX_BYTES);
            AuditOutcome::Error {
                message: format!("{prefix}{FALLBACK_FIELD_SUFFIX}"),
            }
        }
    };

    AuditRecord {
        schema_version: AUDIT_RECORD_SCHEMA_VERSION,
        sequence: 0,
        timestamp_utc_ms: record.timestamp_utc_ms,
        actor: bound_actor(&record.actor),
        trust: record.trust,
        correlation_id: record.correlation_id.as_deref().map(bound_identifier),
        tab_id: record.tab_id,
        event: record.event,
        outcome,
        summary,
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
    if record.sequence != sequence {
        return Err(CoreError::ConfigError(format!(
            "persisted audit record sequence mismatch: key={sequence}, payload={}",
            record.sequence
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

fn truncated_snapshot_placeholder(sequence: u64, max_rows: usize) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Error {
            message: format!("audit_snapshot_truncated: capped at {max_rows} persisted rows"),
        },
        format!(
            "audit snapshot truncated after {max_rows} persisted records (MAX_PERSISTED_AUDIT_ROWS)"
        ),
    );
    record.sequence = sequence;
    record
}

fn dropped_records_placeholder(sequence: u64, dropped_count: u64) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Error {
            message: format!(
                "audit_records_dropped: {dropped_count} audit record(s) failed persistence"
            ),
        },
        format!("{dropped_count} audit record(s) could not be persisted after fallback"),
    );
    record.sequence = sequence;
    record
}

#[cfg(test)]
#[path = "audit_store_tests.rs"]
mod tests;
