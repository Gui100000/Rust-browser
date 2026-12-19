//! Durable persistence hook for [`MultiAgentBridge`] permanent participant bans.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use super::bridge::MultiAgentBridge;

/// Persistence callback interface for durable [`MultiAgentBridge`] `banned_participants` records.
///
/// Implemented by host applications (such as `browser-app` backed by the unified `profile.redb`
/// store) so permanent spam and moderation bans survive browser restarts without adding disk
/// storage dependencies to `agent-mcp`.
pub trait BridgeBanPersistenceBackend: Send + Sync {
    /// Persists a redacted ban record (`participant_id -> reason`).
    fn put_ban(&self, participant_id: &str, reason: &str) -> Result<(), String>;

    /// Removes a persisted ban record for `participant_id`, returning `true` if one existed.
    fn remove_ban(&self, participant_id: &str) -> Result<bool, String>;

    /// Loads all persisted ban records (`participant_id -> reason`).
    fn list_bans(&self) -> Result<BTreeMap<String, String>, String>;
}

impl MultiAgentBridge {
    /// Attaches a durable [`BridgeBanPersistenceBackend`], hydrating persisted participant bans
    /// and enabling write-through persistence for subsequent spam and human-moderation bans.
    ///
    /// Returns the number of persisted ban records hydrated from the backend.
    pub fn attach_ban_persistence(
        &self,
        backend: Arc<dyn BridgeBanPersistenceBackend>,
    ) -> Result<usize, String> {
        let persisted = backend.list_bans()?;
        let hydrated = persisted.len();
        let pre_existing: Vec<(String, String)> = {
            let mut state = self.lock_state();
            let mut to_persist = Vec::new();
            for (id, reason) in &state.banned_participants {
                if !persisted.contains_key(id) {
                    to_persist.push((id.clone(), reason.clone()));
                }
            }
            for (id, reason) in persisted {
                state.participants.remove(&id);
                state.last_message_timestamp_ms.remove(&id);
                state.silenced_participants.remove(&id);
                state.banned_participants.insert(id, reason);
            }
            to_persist
        };

        for (id, reason) in &pre_existing {
            backend.put_ban(id, reason)?;
        }

        *self
            .ban_persistence
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(backend);
        Ok(hydrated)
    }

    pub(super) fn persist_ban(&self, participant_id: &str, reason: &str) {
        let backend = self
            .ban_persistence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(backend) = backend {
            let _ = backend.put_ban(participant_id, reason);
        }
    }

    pub(super) fn persist_unban(&self, participant_id: &str) {
        let backend = self
            .ban_persistence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(backend) = backend {
            let _ = backend.remove_ban(participant_id);
        }
    }
}
