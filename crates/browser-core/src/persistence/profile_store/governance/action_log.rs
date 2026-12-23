//! Redacted action log table (`profile_action_log`) persistence operations for
//! `RedbProfileStore`.

use std::sync::PoisonError;

use redb::{ReadableDatabase, ReadableTableMetadata};

use crate::action_log::BrowserActionLogEntry;
use crate::error::CoreError;

use super::super::{
    ACTION_LOG_TABLE, MAX_PERSISTED_ACTION_LOG_ROWS, NEXT_ACTION_LOG_ID_KEY, PROFILE_META_TABLE,
    RedbProfileStore, encode_bounded_json, evict_oldest_u64_rows, read_meta_next_id,
    read_table_rows, write_meta_next_id,
};

impl RedbProfileStore {
    /// Persists a redacted [`BrowserActionLogEntry`] into `profile_action_log`, applying
    /// `BrowserActionLogEntry::redacted` (`redact_action_log_text`) prior to disk serialization.
    pub fn put_action_log_entry(
        &self,
        entry: &BrowserActionLogEntry,
    ) -> Result<BrowserActionLogEntry, CoreError> {
        let safe = entry.clone().redacted();
        let encoded = encode_bounded_json(&safe, "action log entry")?;
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin action log write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(ACTION_LOG_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open action log table: {err}"))
            })?;
            table
                .insert(safe.entry_id, encoded.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write action log entry: {err}"))
                })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_ACTION_LOG_ROWS)?;

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            write_meta_next_id(&mut meta, NEXT_ACTION_LOG_ID_KEY, safe.entry_id)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit action log write: {err}"))
        })?;
        Ok(safe)
    }

    /// Removes persisted action log entries matching `entry_ids`.
    pub fn remove_action_log_entries(&self, entry_ids: &[u64]) -> Result<usize, CoreError> {
        if entry_ids.is_empty() {
            return Ok(0);
        }
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin action log delete: {err}"))
        })?;
        let mut removed = 0usize;
        {
            let mut table = write_txn.open_table(ACTION_LOG_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open action log table: {err}"))
            })?;
            for &id in entry_ids {
                if table
                    .remove(id)
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to remove action log entry {id}: {err}"
                        ))
                    })?
                    .is_some()
                {
                    removed = removed.saturating_add(1);
                }
            }
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit action log delete: {err}"))
        })?;
        Ok(removed)
    }

    /// Clears all persisted action log entries from `profile_action_log`.
    pub fn clear_action_logs(&self) -> Result<usize, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin action log clear: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(ACTION_LOG_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open action log table: {err}"))
            })?;
            let count = usize::try_from(table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count action log rows: {err}"))
            })?)
            .unwrap_or(usize::MAX);
            table.retain(|_, _| false).map_err(|err| {
                CoreError::ConfigError(format!("failed to clear action log rows: {err}"))
            })?;
            count
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit action log clear: {err}"))
        })?;
        Ok(removed)
    }

    /// Loads persisted redacted action log entries and `next_action_log_id`.
    pub fn load_action_logs(&self) -> Result<(Vec<BrowserActionLogEntry>, u64), CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin action log read: {err}"))
        })?;
        let meta = read_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
        })?;
        let next_id = read_meta_next_id(&meta, NEXT_ACTION_LOG_ID_KEY)?;
        let entries = read_table_rows::<BrowserActionLogEntry>(
            &read_txn,
            ACTION_LOG_TABLE,
            MAX_PERSISTED_ACTION_LOG_ROWS,
            "action log entry",
        )?;
        Ok((entries, next_id))
    }
}
