//! Schema version detection, v0-to-v1 migration, and initial store seeding for `RedbAuditSink`.

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction};

use crate::audit::AUDIT_RECORD_SCHEMA_VERSION;
use crate::error::CoreError;
use crate::persistence::{MAX_PERSISTED_AUDIT_ROWS, SCHEMA_VERSION_KEY};

use super::codec::decode_persisted_audit_record;
use super::{AUDIT_META_TABLE, AUDIT_RECORDS_TABLE, AUDIT_STORE_SCHEMA_VERSION, NEXT_SEQUENCE_KEY};

pub(super) fn read_audit_schema_version(
    read_txn: &redb::ReadTransaction,
) -> Result<Option<u32>, CoreError> {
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

pub(super) fn migrate_audit_store_step(
    write_txn: &WriteTransaction,
    from_version: u32,
) -> Result<(), CoreError> {
    match from_version {
        0 => {
            let mut records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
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
                    let mut record = decode_persisted_audit_record(seq.value(), value.value())?;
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
    }
}

pub(super) fn write_audit_schema_version(
    write_txn: &WriteTransaction,
    next_version: u32,
) -> Result<(), CoreError> {
    let mut meta_table = write_txn.open_table(AUDIT_META_TABLE).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to open audit meta table to write schema_version: {err}"
        ))
    })?;
    meta_table
        .insert(SCHEMA_VERSION_KEY, u64::from(next_version))
        .map_err(|err| {
            CoreError::ConfigError(format!("failed to write audit schema_version: {err}"))
        })?;
    Ok(())
}

pub(super) fn initialize_new_audit_store(db: &Database) -> Result<(), CoreError> {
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
                CoreError::ConfigError(format!("failed to seed audit schema_version: {err}"))
            })?;
        let _records_table = write_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open audit records table: {err}"))
        })?;
    }
    write_txn
        .commit()
        .map_err(|err| CoreError::ConfigError(format!("failed to commit audit store init: {err}")))
}

pub(super) fn read_initial_next_sequence(db: &Database) -> Result<u64, CoreError> {
    let read_txn = db.begin_read().map_err(|err| {
        CoreError::ConfigError(format!("failed to read initial audit sequence: {err}"))
    })?;
    let meta_table = read_txn
        .open_table(AUDIT_META_TABLE)
        .map_err(|err| CoreError::ConfigError(format!("failed to open audit meta table: {err}")))?;
    let next_seq = meta_table
        .get(NEXT_SEQUENCE_KEY)
        .map_err(|err| CoreError::ConfigError(format!("failed to read audit sequence: {err}")))?
        .map_or(1, |v| v.value());
    Ok(next_seq)
}
