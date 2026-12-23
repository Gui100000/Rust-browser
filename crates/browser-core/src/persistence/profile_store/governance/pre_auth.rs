//! Pre-authorization grants table (`profile_pre_auth_grants`) persistence operations for
//! `RedbProfileStore`.

use std::sync::PoisonError;

use redb::{ReadableTable, ReadableTableMetadata};

use crate::authorization::{GrantDuration, PreAuthorizationGrant};
use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;

use super::super::{
    MAX_PERSISTED_PRE_AUTH_GRANTS, NEXT_PRE_AUTH_ID_KEY, PRE_AUTH_GRANTS_TABLE, PROFILE_META_TABLE,
    RedbProfileStore, encode_bounded_json, read_meta_next_id, write_meta_next_id_at_least,
};
use super::validate_non_empty_key;

impl RedbProfileStore {
    /// Persists a [`PreAuthorizationGrant`] (including revocations and `consumed_uses`) and
    /// updates the monotonic `next_pre_auth_id` counter.
    pub fn put_pre_auth_grant(
        &self,
        grant: &PreAuthorizationGrant,
        next_pre_auth_id: u64,
    ) -> Result<(), CoreError> {
        validate_non_empty_key(&grant.grant_id, "pre-auth grant")?;
        let encoded = encode_bounded_json(grant, "pre-authorization grant")?;
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin pre-auth grant write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(PRE_AUTH_GRANTS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open pre-auth grants table: {err}"))
            })?;
            let exists = table
                .get(grant.grant_id.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read pre-auth grant key: {err}"))
                })?
                .is_some();
            if !exists {
                let len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count pre-auth grants: {err}"))
                })?;
                if len >= MAX_PERSISTED_PRE_AUTH_GRANTS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "pre-authorization grants table reached capacity ({MAX_PERSISTED_PRE_AUTH_GRANTS})"
                    )));
                }
            }
            table
                .insert(grant.grant_id.as_str(), encoded.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write pre-auth grant: {err}"))
                })?;
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            write_meta_next_id_at_least(&mut meta, NEXT_PRE_AUTH_ID_KEY, next_pre_auth_id)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit pre-auth grant write: {err}"))
        })?;
        Ok(())
    }

    /// Loads persisted [`PreAuthorizationGrant`] records and `next_pre_auth_id`, atomically
    /// pruning any stale [`GrantDuration::AllowForSession`] entries from disk on startup.
    pub fn load_and_prune_pre_auth_grants(
        &self,
    ) -> Result<(Vec<PreAuthorizationGrant>, u64, usize), CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin pre-auth startup load: {err}"))
        })?;
        let (kept, next_id, pruned_count) = {
            let mut table = write_txn.open_table(PRE_AUTH_GRANTS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open pre-auth grants table: {err}"))
            })?;
            let meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let next_id = read_meta_next_id(&meta, NEXT_PRE_AUTH_ID_KEY)?;

            let mut kept_grants = Vec::new();
            let mut to_prune = Vec::new();
            {
                let iter = table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate pre-auth grants: {err}"))
                })?;
                for row in iter {
                    let (key, val) = row.map_err(|err| {
                        CoreError::ConfigError(format!("failed to read pre-auth grant row: {err}"))
                    })?;
                    let raw_str = val.value();
                    if raw_str.len() > MAX_PERSISTED_JSON_BYTES {
                        return Err(CoreError::ConfigError(format!(
                            "persisted pre-auth grant exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
                        )));
                    }
                    let grant: PreAuthorizationGrant =
                        serde_json::from_str(raw_str).map_err(|err| {
                            CoreError::ConfigError(format!(
                                "corrupted persisted pre-auth grant: {err}"
                            ))
                        })?;
                    if matches!(grant.duration, GrantDuration::AllowForSession { .. }) {
                        to_prune.push(key.value().to_owned());
                    } else {
                        kept_grants.push(grant);
                    }
                }
            }
            let pruned = to_prune.len();
            for key in to_prune {
                let _ = table.remove(key.as_str()).map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to prune AllowForSession grant '{key}': {err}"
                    ))
                })?;
            }
            (kept_grants, next_id, pruned)
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit pre-auth startup prune: {err}"))
        })?;
        Ok((kept, next_id, pruned_count))
    }
}
