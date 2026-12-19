//! Governance and encrypted OAuth vault persistence operations inside the unified `profile.redb`
//! store (`RedbProfileStore`).
//!
//! Covers:
//! - Encrypted `ZeroizingOAuthCookieVault` envelopes (`profile_oauth_vault`)
//! - Redacted `BrowserActionLogStore` entries (`profile_action_log`)
//! - `PreAuthorizationStore` grants, revocations, `consumed_uses`, and monotonic `next_id`
//!   (`profile_pre_auth_grants`) with startup pruning of `AllowForSession` grants
//! - `SessionHandoffWorkspace` handoff packets (`profile_handoff_packets`)
//! - `MultiAgentBridge` `banned_participants` (`profile_bridge_bans`)

use std::collections::BTreeMap;
use std::sync::PoisonError;

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use crate::action_log::BrowserActionLogEntry;
use crate::audit::redact_sensitive_text;
use crate::authorization::{GrantDuration, PreAuthorizationGrant};
use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;

use super::{
    ACTION_LOG_TABLE, BRIDGE_BANS_TABLE, GovernanceProfileSnapshot, HANDOFF_PACKETS_TABLE,
    MAX_PERSISTED_ACTION_LOG_ROWS, MAX_PERSISTED_BRIDGE_BANS, MAX_PERSISTED_HANDOFF_PACKETS,
    MAX_PERSISTED_OAUTH_VAULT_ROWS, MAX_PERSISTED_PRE_AUTH_GRANTS, NEXT_ACTION_LOG_ID_KEY,
    NEXT_HANDOFF_SEQ_KEY, NEXT_PRE_AUTH_ID_KEY, OAUTH_VAULT_TABLE, PRE_AUTH_GRANTS_TABLE,
    PROFILE_META_TABLE, RedbProfileStore, encode_bounded_json, evict_oldest_u64_rows,
    read_meta_next_id, read_str_table_pairs, read_table_rows, write_meta_next_id,
    write_meta_next_id_at_least,
};

fn validate_non_empty_key(key: &str, label: &str) -> Result<(), CoreError> {
    if key.trim().is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(format!(
            "invalid {label} key: must be 1..=256 non-control characters"
        )));
    }
    Ok(())
}

/// Fail-closed structural guard ensuring `profile_oauth_vault` only accepts AEAD-encrypted
/// envelopes (`argon2id` + `xchacha20poly1305`) and never raw plaintext secrets.
fn validate_encrypted_vault_envelope(envelope_json: &str) -> Result<(), CoreError> {
    if envelope_json.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "encrypted OAuth vault envelope exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(envelope_json).map_err(|err| {
        CoreError::ConfigError(format!(
            "encrypted OAuth vault envelope must be valid JSON: {err}"
        ))
    })?;
    let kdf = parsed.get("kdf").and_then(serde_json::Value::as_str);
    let cipher = parsed.get("cipher").and_then(serde_json::Value::as_str);
    let nonce_b64 = parsed.get("nonce_b64").and_then(serde_json::Value::as_str);
    let ciphertext_b64 = parsed
        .get("ciphertext_b64")
        .and_then(serde_json::Value::as_str);
    if kdf != Some("argon2id")
        || cipher != Some("xchacha20poly1305")
        || nonce_b64.is_none_or(str::is_empty)
        || ciphertext_b64.is_none_or(str::is_empty)
    {
        return Err(CoreError::ConfigError(
            "refusing to persist non-encrypted OAuth vault payload: expected argon2id + xchacha20poly1305 envelope"
                .to_owned(),
        ));
    }
    Ok(())
}

impl RedbProfileStore {
    /// Loads all persisted governance tables and encrypted OAuth vault envelopes from
    /// `profile.redb`.
    pub fn load_governance_snapshot(&self) -> Result<GovernanceProfileSnapshot, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin governance snapshot read: {err}"))
        })?;

        let meta = read_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
        })?;
        let next_action_log_id = read_meta_next_id(&meta, NEXT_ACTION_LOG_ID_KEY)?;
        let next_pre_auth_id = read_meta_next_id(&meta, NEXT_PRE_AUTH_ID_KEY)?;
        let next_handoff_seq = read_meta_next_id(&meta, NEXT_HANDOFF_SEQ_KEY)?;

        let action_logs = read_table_rows::<BrowserActionLogEntry>(
            &read_txn,
            ACTION_LOG_TABLE,
            MAX_PERSISTED_ACTION_LOG_ROWS,
            "action log entry",
        )?;

        let raw_grants = read_str_table_pairs(
            &read_txn,
            PRE_AUTH_GRANTS_TABLE,
            MAX_PERSISTED_PRE_AUTH_GRANTS,
            "pre-authorization grant",
        )?;
        let mut pre_auth_grants = Vec::with_capacity(raw_grants.len());
        for (_, raw) in raw_grants {
            let grant: PreAuthorizationGrant = serde_json::from_str(&raw).map_err(|err| {
                CoreError::ConfigError(format!("corrupted persisted pre-auth grant: {err}"))
            })?;
            pre_auth_grants.push(grant);
        }

        let handoff_packets_json = read_str_table_pairs(
            &read_txn,
            HANDOFF_PACKETS_TABLE,
            MAX_PERSISTED_HANDOFF_PACKETS,
            "handoff packet",
        )?;

        let raw_bans = read_str_table_pairs(
            &read_txn,
            BRIDGE_BANS_TABLE,
            MAX_PERSISTED_BRIDGE_BANS,
            "bridge ban",
        )?;
        let bridge_bans: BTreeMap<String, String> = raw_bans.into_iter().collect();

        let raw_oauth = read_str_table_pairs(
            &read_txn,
            OAUTH_VAULT_TABLE,
            MAX_PERSISTED_OAUTH_VAULT_ROWS,
            "encrypted OAuth vault entry",
        )?;
        let encrypted_oauth_envelopes: BTreeMap<String, String> = raw_oauth.into_iter().collect();

        Ok(GovernanceProfileSnapshot {
            action_logs,
            next_action_log_id,
            pre_auth_grants,
            next_pre_auth_id,
            handoff_packets_json,
            next_handoff_seq,
            bridge_bans,
            encrypted_oauth_envelopes,
        })
    }

    // ------------------------------------------------------------------------
    // 1. Encrypted OAuth / Cookie Vault Table (`profile_oauth_vault`)
    // ------------------------------------------------------------------------

    /// Persists an AEAD-encrypted OAuth client or authorized cookie envelope under `record_key`
    /// (`"oauth:<provider_id>"` or `"cookie:<cookie_id>"`).
    ///
    /// Fails closed if `envelope_json` is not a valid `argon2id` + `xchacha20poly1305` envelope.
    pub fn put_encrypted_oauth_record(
        &self,
        record_key: &str,
        envelope_json: &str,
    ) -> Result<(), CoreError> {
        validate_non_empty_key(record_key, "OAuth vault")?;
        validate_encrypted_vault_envelope(envelope_json)?;

        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
            })?;
            let already_exists = table
                .get(record_key)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to check OAuth vault key: {err}"))
                })?
                .is_some();
            if !already_exists {
                let len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count OAuth vault rows: {err}"))
                })?;
                if len >= MAX_PERSISTED_OAUTH_VAULT_ROWS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "encrypted OAuth vault reached capacity ({MAX_PERSISTED_OAUTH_VAULT_ROWS} records)"
                    )));
                }
            }
            table.insert(record_key, envelope_json).map_err(|err| {
                CoreError::ConfigError(format!("failed to write encrypted OAuth record: {err}"))
            })?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit OAuth vault write: {err}"))
        })?;
        Ok(())
    }

    /// Removes an encrypted OAuth client or cookie record by `record_key`.
    pub fn remove_encrypted_oauth_record(&self, record_key: &str) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault delete: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
            })?;
            table
                .remove(record_key)
                .map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to remove encrypted OAuth record: {err}"
                    ))
                })?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit OAuth vault delete: {err}"))
        })?;
        Ok(removed)
    }

    /// Lists all encrypted AEAD envelopes stored in `profile_oauth_vault`.
    pub fn list_encrypted_oauth_records(&self) -> Result<BTreeMap<String, String>, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin OAuth vault read: {err}"))
        })?;
        let pairs = read_str_table_pairs(
            &read_txn,
            OAUTH_VAULT_TABLE,
            MAX_PERSISTED_OAUTH_VAULT_ROWS,
            "encrypted OAuth vault entry",
        )?;
        Ok(pairs.into_iter().collect())
    }

    // ------------------------------------------------------------------------
    // 2. Redacted Action Log Table (`profile_action_log`)
    // ------------------------------------------------------------------------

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

    // ------------------------------------------------------------------------
    // 3. Pre-Authorization Grants Table (`profile_pre_auth_grants`)
    // ------------------------------------------------------------------------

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

    // ------------------------------------------------------------------------
    // 4. Session Handoff Workspace Table (`profile_handoff_packets`)
    // ------------------------------------------------------------------------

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

    // ------------------------------------------------------------------------
    // 5. Multi-Agent Bridge Bans Table (`profile_bridge_bans`)
    // ------------------------------------------------------------------------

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
