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

    #[test]
    fn oversized_audit_record_persists_utf8_safe_redacted_fallback_even_when_all_fields_oversized()
    {
        let path = temp_audit_path("oversized-fallback-utf8");
        let _ = std::fs::remove_file(&path);

        let sink = RedbAuditSink::open(&path).expect("open audit sink");
        let utf8_chunk = "🚀日本語é";
        let huge_summary = format!(
            "Authorization: Bearer sk-secret-summary-123 {}",
            utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
        );
        let huge_reason = format!(
            "api_key=sk-secret-outcome-456 {}",
            utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
        );
        let huge_agent_id = format!(
            "token=sk-secret-agent-789 {}",
            utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
        );
        let huge_corr_id = format!(
            "password=sk-secret-corr-000 {}",
            utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
        );

        let mut oversized = AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: huge_agent_id,
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::McpToolCall,
            AuditOutcome::Denied {
                reason: huge_reason,
            },
            huge_summary,
        )
        .with_correlation_id(huge_corr_id)
        .with_tab_id(crate::tab::TabId(42));
        oversized.timestamp_utc_ms = 1_760_000_000_123;

        // Strict try_record remains fail-closed.
        let err = sink
            .try_record(oversized.clone())
            .expect_err("try_record must fail closed on oversized record");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert_eq!(sink.len().expect("len still 0"), 0);
        assert_eq!(sink.next_sequence().expect("seq still 1"), 1);

        // Infallible AuditSink::record persists a redacted, UTF-8-safe truncated fallback.
        sink.record(oversized);
        assert_eq!(sink.len().expect("fallback persisted"), 1);
        assert_eq!(sink.next_sequence().expect("seq advanced"), 2);
        assert_eq!(sink.dropped_record_count(), 0);

        let rows = sink.try_snapshot().expect("fallback row decodes cleanly");
        assert_eq!(rows.len(), 1);
        let saved = &rows[0];
        assert_eq!(saved.sequence, 1);
        assert_eq!(saved.timestamp_utc_ms, 1_760_000_000_123);
        assert_eq!(saved.trust, TrustLevel::ExternalToolOutput);
        assert_eq!(saved.event, AuditEventKind::McpToolCall);
        assert_eq!(saved.tab_id, Some(crate::tab::TabId(42)));
        assert!(
            saved
                .summary
                .contains("[truncated: oversized audit record]")
        );
        assert!(matches!(
            saved.outcome,
            AuditOutcome::Denied { ref reason } if reason.contains("[truncated]")
        ));
        assert!(matches!(
            saved.actor,
            ActorIdentity::AutonomousAgent { ref agent_id } if agent_id.contains("[truncated]")
        ));
        assert!(
            saved
                .correlation_id
                .as_deref()
                .is_some_and(|id| id.contains("[truncated]"))
        );

        let serialized = serde_json::to_string(saved).expect("serialize fallback");
        assert!(serialized.len() <= MAX_PERSISTED_JSON_BYTES);
        for (label, canary) in [
            ("summary", "sk-secret-summary-123"),
            ("outcome", "sk-secret-outcome-456"),
            ("agent", "sk-secret-agent-789"),
            ("correlation_id", "sk-secret-corr-000"),
        ] {
            assert!(
                !serialized.contains(canary),
                "fallback record must not leak {label} canary"
            );
        }

        drop(sink);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn decode_persisted_audit_record_rejects_sequence_key_mismatch() {
        let path = temp_audit_path("seq-mismatch");
        let _ = std::fs::remove_file(&path);

        let sink = RedbAuditSink::open(&path).expect("open audit sink");
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "valid entry",
        ));
        drop(sink);

        // Inject a syntactically valid record whose payload sequence disagrees with its table key.
        {
            let db = Database::create(&path).expect("open raw db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                let mismatched_json = r#"{"schema_version":1,"sequence":99,"timestamp_utc_ms":1700000000000,"actor":{"kind":"human"},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{"status":"allowed"},"summary":"tampered sequence"}"#;
                records
                    .insert(7_u64, mismatched_json)
                    .expect("insert mismatched record");
            }
            write_txn.commit().expect("commit");
        }

        let reopened = RedbAuditSink::open(&path).expect("reopen");
        let err = reopened
            .try_snapshot()
            .expect_err("try_snapshot must reject sequence mismatch");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("key=7"));
        assert!(err.to_string().contains("payload=99"));
        assert!(reopened.export_jsonl().is_err());

        let snap = reopened.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[1].sequence, 7);
        assert!(matches!(
            snap[1].outcome,
            AuditOutcome::Denied { ref reason } if reason.contains("sequence mismatch")
        ));

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_store_enforces_max_persisted_audit_rows_on_snapshot_and_v0_migration() {
        let path = temp_audit_path("row-cap-v1");
        let _ = std::fs::remove_file(&path);

        let over_cap = (MAX_PERSISTED_AUDIT_ROWS + 1) as u64;
        {
            let db = Database::create(&path).expect("create db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, over_cap + 1).expect("seq");
                meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                    .expect("ver");

                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                for seq in 1..=over_cap {
                    let row = format!(
                        r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"r{seq}"}}"#
                    );
                    records.insert(seq, row.as_str()).expect("insert row");
                }
            }
            write_txn.commit().expect("commit");
        }

        let sink = RedbAuditSink::open(&path).expect("open v1 store");
        let err = sink
            .try_snapshot()
            .expect_err("try_snapshot must fail above MAX_PERSISTED_AUDIT_ROWS");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed rows"));

        let snap = sink.snapshot();
        assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS + 1);
        let last = snap.last().expect("truncation placeholder");
        assert!(matches!(
            last.outcome,
            AuditOutcome::Error { ref message } if message.contains("audit_snapshot_truncated")
        ));
        drop(sink);
        let _ = std::fs::remove_file(&path);

        // Verify v0 migration also fails closed above MAX_PERSISTED_AUDIT_ROWS.
        let v0_path = temp_audit_path("row-cap-v0");
        let v0_backup = crate::config_store::backup_path_for(&v0_path);
        let _ = std::fs::remove_file(&v0_path);
        let _ = std::fs::remove_file(&v0_backup);
        {
            let db = Database::create(&v0_path).expect("create v0 db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, over_cap + 1).expect("seq");
                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                for seq in 1..=over_cap {
                    let row = format!(
                        r#"{{"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"v0-{seq}"}}"#
                    );
                    records.insert(seq, row.as_str()).expect("insert v0 row");
                }
            }
            write_txn.commit().expect("commit v0");
        }

        let migration_err = RedbAuditSink::open(&v0_path)
            .expect_err("v0 migration must fail closed above MAX_PERSISTED_AUDIT_ROWS");
        assert!(matches!(migration_err, CoreError::ConfigError(_)));
        assert!(migration_err.to_string().contains("maximum allowed rows"));
        let _ = std::fs::remove_file(&v0_path);
        let _ = std::fs::remove_file(&v0_backup);
    }

    #[test]
    fn dropped_record_count_surfaces_diagnostic_placeholder_in_snapshot() {
        let path = temp_audit_path("dropped-counter");
        let _ = std::fs::remove_file(&path);

        let sink = RedbAuditSink::open(&path).expect("open audit sink");
        assert_eq!(sink.dropped_record_count(), 0);
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "normal record",
        ));
        assert_eq!(sink.snapshot().len(), 1);

        sink.dropped_record_count.fetch_add(3, Ordering::Relaxed);
        assert_eq!(sink.dropped_record_count(), 3);

        let snap = sink.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(matches!(
            snap[1].outcome,
            AuditOutcome::Error { ref message } if message.contains("audit_records_dropped") && message.contains('3')
        ));

        drop(sink);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redb_audit_sink_fifo_ring_buffer_evicts_oldest_with_small_cap_and_preserves_sequence() {
        let path = temp_audit_path("fifo-small-cap");
        let _ = std::fs::remove_file(&path);

        {
            let sink = RedbAuditSink::open(&path).expect("open audit sink");
            for idx in 1..=7_u64 {
                let mut record = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::Navigation,
                    AuditOutcome::Allowed,
                    format!("event-{idx}"),
                )
                .redacted();
                sink.append_redacted_record_with_cap(&mut record, 3)
                    .map_err(AppendRecordError::into_core_error)
                    .expect("append with cap=3");
            }

            assert_eq!(sink.len().expect("len capped at 3"), 3);
            assert_eq!(sink.next_sequence().expect("next seq monotonic"), 8);

            let snap = sink.try_snapshot().expect("try_snapshot succeeds");
            let seqs: Vec<u64> = snap.iter().map(|r| r.sequence).collect();
            assert_eq!(seqs, vec![5, 6, 7]);
            assert_eq!(snap[0].summary, "event-5");
            assert_eq!(snap[2].summary, "event-7");

            let jsonl = sink.export_jsonl().expect("export_jsonl succeeds");
            assert_eq!(jsonl.lines().count(), 3);
            assert!(!jsonl.contains("event-4"));
            assert!(jsonl.contains("event-5"));
            assert!(jsonl.contains("event-7"));
        }

        // Reopen and confirm monotonic sequence never reuses evicted sequence numbers.
        let reopened = RedbAuditSink::open(&path).expect("reopen");
        assert_eq!(reopened.len().expect("len after reopen"), 3);
        assert_eq!(reopened.next_sequence().expect("next seq after reopen"), 8);
        let mut record = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "event-8",
        )
        .redacted();
        reopened
            .append_redacted_record_with_cap(&mut record, 3)
            .map_err(AppendRecordError::into_core_error)
            .expect("append post-reopen");
        let snap = reopened.try_snapshot().expect("try_snapshot post-reopen");
        let seqs: Vec<u64> = snap.iter().map(|r| r.sequence).collect();
        assert_eq!(seqs, vec![6, 7, 8]);
        assert_eq!(reopened.next_sequence().expect("next seq"), 9);

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redb_audit_sink_fifo_eviction_past_max_persisted_audit_rows_keeps_exports_working() {
        let path = temp_audit_path("fifo-max-rows");
        let _ = std::fs::remove_file(&path);

        let cap = MAX_PERSISTED_AUDIT_ROWS as u64;
        // Seed exactly MAX_PERSISTED_AUDIT_ROWS rows in one write transaction.
        {
            let db = Database::create(&path).expect("create db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, cap + 1).expect("seq");
                meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                    .expect("ver");

                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                for seq in 1..=cap {
                    let row = format!(
                        r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"seed-{seq}"}}"#
                    );
                    records.insert(seq, row.as_str()).expect("insert seed row");
                }
            }
            write_txn.commit().expect("commit seed");
        }

        let sink = RedbAuditSink::open(&path).expect("open seeded store");
        assert_eq!(sink.len().expect("len at cap"), MAX_PERSISTED_AUDIT_ROWS);

        // Append 5 more records past MAX_PERSISTED_AUDIT_ROWS via both record() and try_record().
        for extra in 1..=3_u64 {
            sink.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("extra-record-{extra}"),
            ));
        }
        for extra in 4..=5_u64 {
            sink.try_record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("extra-record-{extra}"),
            ))
            .expect("try_record past cap succeeds via FIFO eviction");
        }

        assert_eq!(
            sink.len().expect("len remains capped"),
            MAX_PERSISTED_AUDIT_ROWS
        );
        assert_eq!(
            sink.next_sequence()
                .expect("next_sequence strictly monotonic"),
            cap + 6
        );

        let snap = sink
            .try_snapshot()
            .expect("try_snapshot succeeds after FIFO eviction");
        assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS);
        assert_eq!(snap.first().map(|r| r.sequence), Some(6));
        assert_eq!(snap.last().map(|r| r.sequence), Some(cap + 5));
        assert_eq!(
            snap.last().map(|r| r.summary.as_str()),
            Some("extra-record-5")
        );

        let infallible_snap = sink.snapshot();
        assert_eq!(infallible_snap.len(), MAX_PERSISTED_AUDIT_ROWS);
        assert_eq!(infallible_snap.last().map(|r| r.sequence), Some(cap + 5));

        let jsonl = sink
            .export_jsonl()
            .expect("export_jsonl succeeds after FIFO eviction");
        assert_eq!(jsonl.lines().count(), MAX_PERSISTED_AUDIT_ROWS);
        assert!(jsonl.contains("extra-record-5"));

        drop(sink);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redb_audit_sink_self_heals_pre_seeded_oversized_store_on_next_append() {
        let path = temp_audit_path("self-heal-oversized");
        let _ = std::fs::remove_file(&path);

        let seeded_rows = (MAX_PERSISTED_AUDIT_ROWS + 5) as u64;
        {
            let db = Database::create(&path).expect("create oversized db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
                meta.insert(NEXT_SEQUENCE_KEY, seeded_rows + 1)
                    .expect("seq");
                meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                    .expect("ver");

                let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
                for seq in 1..=seeded_rows {
                    let row = format!(
                        r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"legacy-{seq}"}}"#
                    );
                    records.insert(seq, row.as_str()).expect("insert row");
                }
            }
            write_txn.commit().expect("commit oversized");
        }

        let sink = RedbAuditSink::open(&path).expect("open oversized v1 store");
        assert!(
            sink.try_snapshot().is_err(),
            "oversized store fails try_snapshot before self-heal"
        );

        // Next append atomically prunes all excess oldest rows down to MAX_PERSISTED_AUDIT_ROWS.
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "self-heal-trigger",
        ));

        assert_eq!(
            sink.len().expect("len healed to cap"),
            MAX_PERSISTED_AUDIT_ROWS
        );
        assert_eq!(
            sink.next_sequence().expect("next_sequence preserved"),
            seeded_rows + 2
        );

        let snap = sink
            .try_snapshot()
            .expect("try_snapshot recovers after self-heal");
        assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS);
        assert_eq!(snap.first().map(|r| r.sequence), Some(7));
        assert_eq!(snap.last().map(|r| r.sequence), Some(seeded_rows + 1));
        assert_eq!(
            snap.last().map(|r| r.summary.as_str()),
            Some("self-heal-trigger")
        );

        let jsonl = sink
            .export_jsonl()
            .expect("export_jsonl recovers after self-heal");
        assert_eq!(jsonl.lines().count(), MAX_PERSISTED_AUDIT_ROWS);
        assert!(jsonl.contains("self-heal-trigger"));

        drop(sink);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redb_audit_sink_and_bound_identifier_redact_all_secret_classes_across_fields() {
        let path = temp_audit_path("unified-redaction");
        let _ = std::fs::remove_file(&path);

        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sigSecret98765";
        let sk_secret = "sk-proj-secret123456789";
        let ghp_secret = "ghp_abcdef1234567890";
        let xoxb_secret = "xoxb-1234567890-abcdef";
        let aiza_secret = "AIzaSyD1234567890abcdef";
        let oauth_val = "ot_secret_value_42";
        let sess_val = "jsess_secret_99";

        // Short identifiers must also be redacted by bound_identifier.
        let short_bound = bound_identifier(&format!("id {sk_secret} oauth_token={oauth_val}"));
        assert!(!short_bound.contains(sk_secret));
        assert!(!short_bound.contains(oauth_val));
        assert!(short_bound.contains("[REDACTED]"));

        let sink = RedbAuditSink::open(&path).expect("open audit sink");

        // Construct records with raw fields (bypassing constructors to verify sink-side redaction too).
        let mut agent_rec = AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: format!("agent {sk_secret} jsessionid={sess_val}"),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::McpToolCall,
            AuditOutcome::Denied {
                reason: format!("denied {ghp_secret} oauth_token={oauth_val}"),
            },
            format!("summary {xoxb_secret} {jwt}"),
        )
        .with_correlation_id(format!("corr {aiza_secret} {jwt}"));
        // Mutate directly after construction to verify RedbAuditSink::try_record redacts all fields.
        agent_rec.correlation_id = Some(format!("late {aiza_secret} {jwt}"));
        agent_rec.actor = ActorIdentity::AutonomousAgent {
            agent_id: format!("late-agent {sk_secret}"),
        };
        sink.try_record(agent_rec).expect("try_record agent");

        let mut grounding_rec = AuditRecord::new(
            ActorIdentity::HeadlessGrounding {
                client_id: format!("client {ghp_secret} oauth_secret={oauth_val}"),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::GroundingRequest,
            AuditOutcome::Error {
                message: format!("err {aiza_secret} phpsessid={sess_val}"),
            },
            format!("grounding {sk_secret} x-api-key={oauth_val}"),
        )
        .with_correlation_id(format!("corr2 {xoxb_secret}"));
        grounding_rec.actor = ActorIdentity::HeadlessGrounding {
            client_id: format!("late-client {ghp_secret}"),
        };
        sink.record(grounding_rec);

        let snap = sink.try_snapshot().expect("try_snapshot");
        assert_eq!(snap.len(), 2);

        let jsonl = sink.export_jsonl().expect("export_jsonl");
        let debug_dump = format!("{snap:?}");
        for secret in [
            jwt,
            "eyJhbGciOiJIUzI1NiJ9",
            "sigSecret98765",
            sk_secret,
            ghp_secret,
            xoxb_secret,
            aiza_secret,
            oauth_val,
            sess_val,
        ] {
            assert!(
                !jsonl.contains(secret),
                "export_jsonl leaked secret `{secret}` in `{jsonl}`"
            );
            assert!(
                !debug_dump.contains(secret),
                "Debug leaked secret `{secret}` in `{debug_dump}`"
            );
        }
        assert!(jsonl.contains("[REDACTED]"));

        drop(sink);
        let _ = std::fs::remove_file(&path);
    }
}
