use std::sync::PoisonError;

use super::BrowserActionLogStore;
use crate::action_log::types::{ActionLogFilter, BrowserActionLogEntry};

impl BrowserActionLogStore {
    /// Looks up a single entry by its `entry_id`.
    #[must_use]
    pub fn get(&self, entry_id: u64) -> Option<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .find(|entry| entry.entry_id == entry_id)
            .cloned()
    }

    /// Returns a point-in-time snapshot of all retained entries in insertion order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.entries.iter().cloned().collect()
    }

    /// Returns the current revision and a point-in-time snapshot of all retained entries
    /// if the store revision differs from `last_revision`.
    ///
    /// Returns `None` in O(1) time without cloning entries when `last_revision` matches
    /// the current revision.
    #[must_use]
    pub fn snapshot_if_changed(
        &self,
        last_revision: u64,
    ) -> Option<(u64, Vec<BrowserActionLogEntry>)> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if guard.revision == last_revision {
            return None;
        }
        Some((guard.revision, guard.entries.iter().cloned().collect()))
    }

    /// Queries entries matching `filter`, applying `offset` and `limit` pagination.
    #[must_use]
    pub fn query(&self, filter: &ActionLogFilter) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let iter = guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .skip(filter.offset);

        match filter.limit {
            Some(limit) => iter.take(limit).cloned().collect(),
            None => iter.cloned().collect(),
        }
    }

    /// Counts all entries matching `filter` (ignoring `offset` and `limit`).
    #[must_use]
    pub fn count(&self, filter: &ActionLogFilter) -> usize {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .count()
    }

    /// Returns both the total count of entries matching `filter` (ignoring pagination) and
    /// the paginated entries (`offset`/`limit`) in a single pass under one read lock.
    #[must_use]
    pub fn query_with_total(
        &self,
        filter: &ActionLogFilter,
    ) -> (usize, Vec<BrowserActionLogEntry>) {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut total_matching = 0usize;
        let mut page = match filter.limit {
            Some(limit) => Vec::with_capacity(limit.min(guard.entries.len())),
            None => Vec::new(),
        };
        for entry in &guard.entries {
            if !filter.matches(entry) {
                continue;
            }
            if total_matching >= filter.offset
                && filter.limit.is_none_or(|limit| page.len() < limit)
            {
                page.push(entry.clone());
            }
            total_matching = total_matching.saturating_add(1);
        }
        (total_matching, page)
    }
}
