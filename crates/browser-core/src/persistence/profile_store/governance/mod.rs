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

mod action_log;
mod bridge_bans;
mod handoff_packets;
mod oauth_vault;
mod pre_auth;

use std::collections::BTreeMap;
use std::sync::PoisonError;

use redb::ReadableDatabase;

use crate::action_log::BrowserActionLogEntry;
use crate::authorization::PreAuthorizationGrant;
use crate::error::CoreError;

use super::{
    ACTION_LOG_TABLE, BRIDGE_BANS_TABLE, GovernanceProfileSnapshot, HANDOFF_PACKETS_TABLE,
    MAX_PERSISTED_ACTION_LOG_ROWS, MAX_PERSISTED_BRIDGE_BANS, MAX_PERSISTED_HANDOFF_PACKETS,
    MAX_PERSISTED_OAUTH_VAULT_ROWS, MAX_PERSISTED_PRE_AUTH_GRANTS, NEXT_ACTION_LOG_ID_KEY,
    NEXT_HANDOFF_SEQ_KEY, NEXT_PRE_AUTH_ID_KEY, OAUTH_VAULT_TABLE, PRE_AUTH_GRANTS_TABLE,
    PROFILE_META_TABLE, RedbProfileStore, read_meta_next_id, read_str_table_pairs, read_table_rows,
};

fn validate_non_empty_key(key: &str, label: &str) -> Result<(), CoreError> {
    if key.trim().is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(format!(
            "invalid {label} key: must be 1..=256 non-control characters"
        )));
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
}
