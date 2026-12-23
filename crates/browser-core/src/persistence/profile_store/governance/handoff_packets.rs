//! Session handoff workspace table (`profile_handoff_packets`) persistence operations for
//! `RedbProfileStore`.

use std::sync::PoisonError;

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;

use super::super::{
    HANDOFF_PACKETS_TABLE, MAX_PERSISTED_HANDOFF_PACKETS, NEXT_HANDOFF_SEQ_KEY, PROFILE_META_TABLE,
    RedbProfileStore, read_meta_next_id, read_str_table_pairs, write_meta_next_id_at_least,
};
use super::validate_non_empty_key;

impl RedbProfileStore {
    /// Persists a serialized looped-agent handoff packet JSON payload and updates
    /// `next_handoff_seq`.
    pub fn put_handoff_packet_json(
        &self,
        handoff_id: &str,
        packet_json: &str,
        next_handoff_seq: u64,
    ) -> Result<(), CoreError> {
        validate_non_empty_key(handoff_id, "handoff packet")?;
        if packet_json.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(format!(
                "handoff packet JSON exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
            )));
        }
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin handoff packet write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(HANDOFF_PACKETS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open handoff packets table: {err}"))
            })?;
            table.insert(handoff_id, packet_json).map_err(|err| {
                CoreError::ConfigError(format!("failed to write handoff packet: {err}"))
            })?;

            // Enforce bounded table size by removing lexicographically oldest keys if exceeded.
            let len = table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count handoff packets: {err}"))
            })?;
            let excess = usize::try_from(len)
                .unwrap_or(usize::MAX)
                .saturating_sub(MAX_PERSISTED_HANDOFF_PACKETS);
            if excess > 0 {
                let mut remove_keys = Vec::with_capacity(excess);
                {
                    let iter = table.iter().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to iterate handoff packets for eviction: {err}"
                        ))
                    })?;
                    for row in iter.take(excess) {
                        let (k, _) = row.map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to read handoff packet key: {err}"
                            ))
                        })?;
                        if k.value() != handoff_id {
                            remove_keys.push(k.value().to_owned());
                        }
                    }
                }
                for key in remove_keys {
                    let _ = table.remove(key.as_str()).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to evict handoff packet '{key}': {err}"
                        ))
                    })?;
                }
            }

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            write_meta_next_id_at_least(&mut meta, NEXT_HANDOFF_SEQ_KEY, next_handoff_seq)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit handoff packet write: {err}"))
        })?;
        Ok(())
    }

    /// Removes a persisted handoff packet by `handoff_id`.
    pub fn remove_handoff_packet(&self, handoff_id: &str) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin handoff packet delete: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(HANDOFF_PACKETS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open handoff packets table: {err}"))
            })?;
            table
                .remove(handoff_id)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to remove handoff packet: {err}"))
                })?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit handoff packet delete: {err}"))
        })?;
        Ok(removed)
    }

    /// Clears all persisted handoff packets from `profile_handoff_packets`.
    pub fn clear_handoff_packets(&self) -> Result<usize, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin handoff packets clear: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(HANDOFF_PACKETS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open handoff packets table: {err}"))
            })?;
            let count = usize::try_from(table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count handoff packets: {err}"))
            })?)
            .unwrap_or(usize::MAX);
            table.retain(|_, _| false).map_err(|err| {
                CoreError::ConfigError(format!("failed to clear handoff packets: {err}"))
            })?;
            count
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit handoff packets clear: {err}"))
        })?;
        Ok(removed)
    }

    /// Loads all persisted handoff packet JSON payloads and `next_handoff_seq`.
    pub fn load_handoff_packets_json(&self) -> Result<(Vec<String>, u64), CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin handoff packets read: {err}"))
        })?;
        let meta = read_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
        })?;
        let next_seq = read_meta_next_id(&meta, NEXT_HANDOFF_SEQ_KEY)?;
        let pairs = read_str_table_pairs(
            &read_txn,
            HANDOFF_PACKETS_TABLE,
            MAX_PERSISTED_HANDOFF_PACKETS,
            "handoff packet",
        )?;
        Ok((pairs.into_iter().map(|(_, json)| json).collect(), next_seq))
    }
}
