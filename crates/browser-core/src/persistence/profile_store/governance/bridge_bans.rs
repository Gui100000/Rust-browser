//! Multi-agent bridge bans table (`profile_bridge_bans`) persistence operations for
//! `RedbProfileStore`.

use std::collections::BTreeMap;
use std::sync::PoisonError;

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use crate::audit::redact_sensitive_text;
use crate::error::CoreError;

use super::super::{
    BRIDGE_BANS_TABLE, MAX_PERSISTED_BRIDGE_BANS, RedbProfileStore, read_str_table_pairs,
};
use super::validate_non_empty_key;

impl RedbProfileStore {
    /// Persists a redacted multi-agent bridge participant ban (`participant_id -> reason`).
    pub fn put_bridge_ban(&self, participant_id: &str, reason: &str) -> Result<(), CoreError> {
        validate_non_empty_key(participant_id, "bridge ban")?;
        let safe_reason = redact_sensitive_text(reason.trim());
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bridge ban write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(BRIDGE_BANS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bridge bans table: {err}"))
            })?;
            let exists = table
                .get(participant_id)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read bridge ban key: {err}"))
                })?
                .is_some();
            if !exists {
                let len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count bridge bans: {err}"))
                })?;
                if len >= MAX_PERSISTED_BRIDGE_BANS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "bridge bans table reached capacity ({MAX_PERSISTED_BRIDGE_BANS})"
                    )));
                }
            }
            table
                .insert(participant_id, safe_reason.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write bridge ban: {err}"))
                })?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bridge ban write: {err}"))
        })?;
        Ok(())
    }

    /// Removes a persisted multi-agent bridge participant ban.
    pub fn remove_bridge_ban(&self, participant_id: &str) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bridge ban delete: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(BRIDGE_BANS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bridge bans table: {err}"))
            })?;
            table
                .remove(participant_id)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to remove bridge ban: {err}"))
                })?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bridge ban delete: {err}"))
        })?;
        Ok(removed)
    }

    /// Lists all persisted multi-agent bridge bans (`participant_id -> redacted reason`).
    pub fn list_bridge_bans(&self) -> Result<BTreeMap<String, String>, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bridge bans read: {err}"))
        })?;
        let pairs = read_str_table_pairs(
            &read_txn,
            BRIDGE_BANS_TABLE,
            MAX_PERSISTED_BRIDGE_BANS,
            "bridge ban",
        )?;
        Ok(pairs.into_iter().collect())
    }
}
