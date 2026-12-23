use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{PreAuthorizationGrant, PreAuthorizationStore};
use crate::error::CoreError;

impl PreAuthorizationStore {
    /// Attaches a unified [`crate::persistence::RedbProfileStore`] (`profile.redb`), pruning any
    /// stale [`super::GrantDuration::AllowForSession`] grants on startup, hydrating durable grants
    /// and `next_id`, and enabling write-through persistence on subsequent mutations.
    ///
    /// Returns `(hydrated_count, pruned_session_grant_count)`.
    pub fn attach_profile_store(
        &self,
        store: Arc<crate::persistence::RedbProfileStore>,
    ) -> Result<(usize, usize), CoreError> {
        let (persisted_grants, persisted_next_id, pruned_count) =
            store.load_and_prune_pre_auth_grants()?;
        let hydrated_count = persisted_grants.len();
        let pre_existing: Vec<PreAuthorizationGrant> = {
            let mut guard = self.grants.write().map_err(|_| {
                CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
            })?;
            let existing = std::mem::take(&mut *guard);
            let mut max_seen_seq = persisted_next_id.saturating_sub(1);
            for grant in persisted_grants {
                if let Some(seq) = grant
                    .grant_id
                    .strip_prefix("grant-")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    max_seen_seq = max_seen_seq.max(seq);
                }
                guard.push(grant);
            }
            let mut to_persist = Vec::new();
            for grant in existing {
                if !guard.iter().any(|g| g.grant_id == grant.grant_id) {
                    if let Some(seq) = grant
                        .grant_id
                        .strip_prefix("grant-")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        max_seen_seq = max_seen_seq.max(seq);
                    }
                    to_persist.push(grant.clone());
                    guard.push(grant);
                }
            }
            let next_floor = max_seen_seq.saturating_add(1).max(1);
            self.next_id.fetch_max(next_floor, Ordering::SeqCst);
            to_persist
        };

        let next_id_snapshot = self.next_id.load(Ordering::SeqCst);
        for grant in &pre_existing {
            store.put_pre_auth_grant(grant, next_id_snapshot)?;
        }

        let mut store_guard = self.profile_store.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization profile store lock poisoned".to_owned())
        })?;
        *store_guard = Some(store);
        Ok((hydrated_count, pruned_count))
    }

    pub(super) fn attached_profile_store(
        &self,
    ) -> Option<Arc<crate::persistence::RedbProfileStore>> {
        self.profile_store
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }
}
