use std::collections::HashSet;
#[cfg(feature = "persistence")]
use std::sync::Arc;
use std::sync::PoisonError;

use super::BrowserActionLogStore;
use crate::action_log::types::{ActionLogFilter, BrowserActionLogEntry};

impl BrowserActionLogStore {
    /// Attaches a unified [`crate::persistence::RedbProfileStore`] (`profile.redb`), hydrating
    /// previously persisted redacted action logs and enabling write-through persistence on all
    /// subsequent mutations.
    ///
    /// Returns the number of persisted entries hydrated from disk.
    #[cfg(feature = "persistence")]
    pub fn attach_profile_store(
        &self,
        store: Arc<crate::persistence::RedbProfileStore>,
    ) -> Result<usize, crate::error::CoreError> {
        let (persisted_entries, persisted_next_id) = store.load_action_logs()?;
        let hydrated_count = persisted_entries.len();
        let pre_existing: Vec<BrowserActionLogEntry> = {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let existing: Vec<BrowserActionLogEntry> = guard.entries.drain(..).collect();
            let mut seen_ids = HashSet::with_capacity(persisted_entries.len() + existing.len());
            for entry in persisted_entries {
                let safe = entry.redacted();
                seen_ids.insert(safe.entry_id);
                guard.next_entry_id = guard.next_entry_id.max(safe.entry_id.saturating_add(1));
                if guard.max_entries > 0 {
                    if guard.entries.len() == guard.max_entries {
                        guard.entries.pop_front();
                    }
                    guard.entries.push_back(safe);
                }
            }
            guard.next_entry_id = guard.next_entry_id.max(persisted_next_id.max(1));

            let mut to_persist = Vec::new();
            for mut entry in existing {
                if seen_ids.contains(&entry.entry_id) || entry.entry_id == 0 {
                    entry.entry_id = guard.next_entry_id;
                    guard.next_entry_id = guard.next_entry_id.saturating_add(1);
                } else {
                    guard.next_entry_id = guard.next_entry_id.max(entry.entry_id.saturating_add(1));
                }
                let safe = entry.redacted();
                if guard.max_entries > 0 {
                    if guard.entries.len() == guard.max_entries {
                        guard.entries.pop_front();
                    }
                    guard.entries.push_back(safe.clone());
                }
                to_persist.push(safe);
            }
            if hydrated_count > 0 {
                guard.revision = guard.revision.saturating_add(1);
            }
            to_persist
        };

        for entry in &pre_existing {
            let _ = store.put_action_log_entry(entry);
        }

        let mut store_guard = self
            .profile_store
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *store_guard = Some(store);
        Ok(hydrated_count)
    }

    #[cfg(feature = "persistence")]
    pub(super) fn attached_profile_store(
        &self,
    ) -> Option<Arc<crate::persistence::RedbProfileStore>> {
        self.profile_store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records a [`BrowserActionLogEntry`] after redacting all sensitive fields.
    ///
    /// Assigns a monotonic `entry_id` when `entry.entry_id == 0`. Returns the stored,
    /// redacted entry.
    pub fn record(&self, entry: BrowserActionLogEntry) -> BrowserActionLogEntry {
        let mut safe_entry = entry.redacted();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if safe_entry.entry_id == 0 {
            safe_entry.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);
        } else {
            guard.next_entry_id = guard
                .next_entry_id
                .max(safe_entry.entry_id.saturating_add(1));
        }

        if guard.max_entries > 0 {
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(safe_entry.clone());
        }
        guard.revision = guard.revision.saturating_add(1);
        drop(guard);

        #[cfg(feature = "persistence")]
        if let Some(store) = self.attached_profile_store() {
            let _ = store.put_action_log_entry(&safe_entry);
        }

        safe_entry
    }

    /// Records a [`BrowserActionLogEntry`] after redacting all sensitive fields without
    /// cloning the stored entry back to the caller.
    ///
    /// Assigns a monotonic `entry_id` when `entry.entry_id == 0`.
    pub fn record_discard(&self, entry: BrowserActionLogEntry) {
        let mut safe_entry = entry.redacted();
        #[cfg(feature = "persistence")]
        let attached = self.attached_profile_store();

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if safe_entry.entry_id == 0 {
            safe_entry.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);
        } else {
            guard.next_entry_id = guard
                .next_entry_id
                .max(safe_entry.entry_id.saturating_add(1));
        }

        #[cfg(feature = "persistence")]
        let persist_copy = if attached.is_some() {
            Some(safe_entry.clone())
        } else {
            None
        };

        if guard.max_entries > 0 {
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(safe_entry);
        }
        guard.revision = guard.revision.saturating_add(1);
        drop(guard);

        #[cfg(feature = "persistence")]
        if let (Some(store), Some(entry_to_persist)) = (attached, persist_copy) {
            let _ = store.put_action_log_entry(&entry_to_persist);
        }
    }

    /// Deletes all entries whose `entry_id` appears in `ids`.
    ///
    /// Returns the number of entries actually removed.
    pub fn delete_by_ids(&self, ids: &[u64]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let id_set: HashSet<u64> = ids.iter().copied().collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard
            .entries
            .retain(|entry| !id_set.contains(&entry.entry_id));
        let removed = before - guard.entries.len();
        if removed > 0 {
            guard.revision = guard.revision.saturating_add(1);
        }
        drop(guard);

        #[cfg(feature = "persistence")]
        if removed > 0
            && let Some(store) = self.attached_profile_store()
        {
            let _ = store.remove_action_log_entries(ids);
        }

        removed
    }

    /// Deletes all entries matching `filter` (ignoring pagination `offset` and `limit`).
    ///
    /// Returns the number of entries removed.
    pub fn delete_by_filter(&self, filter: &ActionLogFilter) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        #[cfg(feature = "persistence")]
        let mut removed_ids = Vec::new();
        guard.entries.retain(|entry| {
            let remove = filter.matches(entry);
            #[cfg(feature = "persistence")]
            if remove {
                removed_ids.push(entry.entry_id);
            }
            !remove
        });
        let removed = before - guard.entries.len();
        if removed > 0 {
            guard.revision = guard.revision.saturating_add(1);
        }
        drop(guard);

        #[cfg(feature = "persistence")]
        if removed > 0
            && let Some(store) = self.attached_profile_store()
        {
            let _ = store.remove_action_log_entries(&removed_ids);
        }

        removed
    }

    /// Deletes all retained entries without resetting the monotonic `entry_id` counter.
    ///
    /// Returns the number of entries removed.
    pub fn clear_all(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        if removed > 0 {
            guard.revision = guard.revision.saturating_add(1);
        }
        drop(guard);

        #[cfg(feature = "persistence")]
        if removed > 0
            && let Some(store) = self.attached_profile_store()
        {
            let _ = store.clear_action_logs();
        }

        removed
    }
}
