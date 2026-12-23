//! Read-only inspection, snapshot, JSONL export, and [`AuditSink`] trait implementation.

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use crate::audit::{AuditRecord, AuditSink};
use crate::error::CoreError;
use crate::persistence::audit_batcher::is_security_critical;
use crate::persistence::{MAX_PERSISTED_AUDIT_ROWS, SCHEMA_VERSION_KEY};

use super::codec::{
    corrupted_audit_placeholder, decode_persisted_audit_record, dropped_records_placeholder,
    truncated_snapshot_placeholder,
};
use super::{AUDIT_META_TABLE, AUDIT_RECORDS_TABLE, NEXT_SEQUENCE_KEY, RedbAuditSink};

impl RedbAuditSink {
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
        self.batcher.flush();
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
        self.batcher.flush();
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

    /// Reads and validates all persisted audit records, returning an explicit [`CoreError`]
    /// if the store exceeds [`MAX_PERSISTED_AUDIT_ROWS`] or if any stored row is unreadable,
    /// oversized, corrupted, sequence-mismatched, or uses an unsupported future
    /// [`AuditRecord::schema_version`].
    pub fn try_snapshot(&self) -> Result<Vec<AuditRecord>, CoreError> {
        self.batcher.flush();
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
}

impl AuditSink for RedbAuditSink {
    fn record(&self, record: AuditRecord) {
        let redacted = record.redacted();
        let critical = is_security_critical(&redacted);
        self.batcher.enqueue(redacted, critical);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        self.batcher.flush();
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
