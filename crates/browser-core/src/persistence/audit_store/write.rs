//! Synchronous write operations (`clear`, `try_record`, and bounded FIFO ring-buffer append).

use redb::{ReadableTable, ReadableTableMetadata};

use crate::audit::{AUDIT_RECORD_SCHEMA_VERSION, AuditRecord};
use crate::error::CoreError;
use crate::persistence::{MAX_PERSISTED_AUDIT_ROWS, MAX_PERSISTED_JSON_BYTES};

use super::{AUDIT_META_TABLE, AUDIT_RECORDS_TABLE, NEXT_SEQUENCE_KEY, RedbAuditSink};

pub(super) enum AppendRecordError {
    Oversized(CoreError),
    Other(CoreError),
}

impl AppendRecordError {
    pub(super) fn into_core_error(self) -> CoreError {
        match self {
            Self::Oversized(err) | Self::Other(err) => err,
        }
    }
}

impl RedbAuditSink {
    /// Clears all persisted audit records without resetting the monotonic sequence counter.
    pub fn clear(&self) -> Result<(), CoreError> {
        self.batcher.with_exclusive_db(|db, _next_seq| {
            let write_txn = db.begin_write().map_err(|err| {
                CoreError::ConfigError(format!("failed to begin audit clear: {err}"))
            })?;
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
                        CoreError::ConfigError(format!(
                            "failed to delete audit record {key}: {err}"
                        ))
                    })?;
                }
            }
            write_txn.commit().map_err(|err| {
                CoreError::ConfigError(format!("failed to commit audit clear: {err}"))
            })
        })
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

    pub(super) fn append_redacted_record_with_cap(
        &self,
        redacted: &mut AuditRecord,
        max_rows: usize,
    ) -> Result<(), AppendRecordError> {
        self.batcher.with_exclusive_db(|db, next_seq| {
            let write_txn = db.begin_write().map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to begin audit write: {err}"
                )))
            })?;
            let next_sequence_after = {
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

                let mut records_table =
                    write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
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

                let next_val = seq.saturating_add(1);
                meta_table
                    .insert(NEXT_SEQUENCE_KEY, next_val)
                    .map_err(|err| {
                        AppendRecordError::Other(CoreError::ConfigError(format!(
                            "failed to increment audit sequence: {err}"
                        )))
                    })?;
                next_val
            };
            write_txn.commit().map_err(|err| {
                AppendRecordError::Other(CoreError::ConfigError(format!(
                    "failed to commit audit record: {err}"
                )))
            })?;
            *next_seq = next_sequence_after;
            Ok(())
        })
    }
}
