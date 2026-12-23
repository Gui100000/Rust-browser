use std::collections::VecDeque;
use std::sync::{PoisonError, RwLock};

use super::super::history::redact_url_query_secrets;
use super::sanitize::sanitize_download_filename;
use super::types::{DownloadId, DownloadItem, DownloadState};
use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of downloads retained by [`DownloadRegistry`].
pub const DEFAULT_DOWNLOAD_CAPACITY: usize = 512;

#[derive(Debug)]
pub(super) struct DownloadRegistryState {
    pub(super) items: VecDeque<DownloadItem>,
    pub(super) max_entries: usize,
    pub(super) next_id: u64,
}

/// Thread-safe, bounded registry of browser downloads with URL validation and fail-closed
/// filename path-traversal rejection.
#[derive(Debug)]
pub struct DownloadRegistry {
    pub(super) state: RwLock<DownloadRegistryState>,
    navigation_policy: NavigationPolicy,
}

impl Default for DownloadRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloadRegistry {
    /// Creates a new [`DownloadRegistry`] with [`DEFAULT_DOWNLOAD_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DOWNLOAD_CAPACITY)
    }

    /// Creates a new [`DownloadRegistry`] bounded to at most `max_entries` downloads.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(DownloadRegistryState {
                items: VecDeque::with_capacity(max_entries.min(DEFAULT_DOWNLOAD_CAPACITY)),
                max_entries,
                next_id: 1,
            }),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced when registering downloads.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the maximum number of downloads retained by this registry.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of downloads currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .len()
    }

    /// Returns `true` when no downloads are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a new download after validating `url` and sanitizing `filename`.
    ///
    /// When the registry is at capacity, the oldest terminal download is evicted first;
    /// if all entries are active, the oldest entry is evicted.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation,
    /// or [`CoreError::ConfigError`] if `filename` fails [`sanitize_download_filename`] or the
    /// registry capacity is zero.
    pub fn register(
        &self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<DownloadItem, CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let safe_url = redact_url_query_secrets(validated.as_str());
        let safe_filename = sanitize_download_filename(&filename.into())?;
        let clean_mime = mime_type.and_then(|m| {
            let trimmed = m.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        let now = current_utc_timestamp_ms();

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if guard.max_entries == 0 {
            return Err(CoreError::ConfigError(
                "download registry capacity is zero".to_owned(),
            ));
        }

        while guard.items.len() >= guard.max_entries {
            if let Some(pos) = guard.items.iter().position(|item| item.state.is_terminal()) {
                guard.items.remove(pos);
            } else {
                guard.items.pop_front();
            }
        }

        let id = DownloadId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let item = DownloadItem {
            id,
            url: safe_url,
            filename: safe_filename,
            mime_type: clean_mime,
            state: DownloadState::Pending,
            started_at_ms: now,
            updated_at_ms: now,
        };
        guard.items.push_back(item.clone());
        Ok(item)
    }

    /// Retrieves a download item by its [`DownloadId`].
    #[must_use]
    pub fn get(&self, id: DownloadId) -> Option<DownloadItem> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    /// Removes and returns the download item identified by `id`, if present.
    #[must_use]
    pub fn remove(&self, id: DownloadId) -> Option<DownloadItem> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard.items.iter().position(|item| item.id == id)?;
        guard.items.remove(pos)
    }

    /// Returns all tracked downloads ordered most-recent first.
    #[must_use]
    pub fn list(&self) -> Vec<DownloadItem> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .iter()
            .rev()
            .cloned()
            .collect()
    }

    /// Removes all terminal (`Completed`, `Failed`, `Canceled`) downloads and returns the
    /// number of removed items.
    pub fn clear_finished(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.items.len();
        guard.items.retain(|item| !item.state.is_terminal());
        before.saturating_sub(guard.items.len())
    }

    /// Removes all downloads from the registry and returns the number of removed items.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.items.len();
        guard.items.clear();
        removed
    }

    /// Replaces the in-memory download items and monotonic ID counter with persisted records
    /// loaded from durable profile storage (ordered oldest-to-newest), clamping to the
    /// configured capacity.
    pub fn hydrate_from_persisted(&self, items: Vec<DownloadItem>, next_id: u64) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.items.clear();
        let cap = guard.max_entries;
        let skip = items.len().saturating_sub(cap);
        let mut max_seen_id = 0u64;
        for item in items.into_iter().skip(skip) {
            max_seen_id = max_seen_id.max(item.id.0);
            guard.items.push_back(item);
        }
        guard.next_id = next_id.max(max_seen_id.saturating_add(1)).max(1);
    }
}
