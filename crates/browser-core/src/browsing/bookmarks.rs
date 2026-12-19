use std::collections::VecDeque;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of bookmarks retained by [`BookmarkStore`].
pub const DEFAULT_BOOKMARK_CAPACITY: usize = 2048;

// ============================================================================
// BookmarkStore
// ============================================================================

/// Unique identifier for a stored bookmark entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BookmarkId(pub u64);

/// Validated bookmark record stored in [`BookmarkStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkEntry {
    /// Unique monotonic identifier assigned by the store.
    pub id: BookmarkId,
    /// Validated target URL of the bookmark.
    pub url: String,
    /// Display title of the bookmark (defaults to [`Self::url`] when omitted).
    pub title: String,
    /// Optional folder name (empty string for root/unfiled bookmarks).
    pub folder: String,
    /// UTC timestamp in milliseconds when the bookmark was first created.
    pub created_at_ms: u64,
    /// UTC timestamp in milliseconds when the bookmark was last updated.
    pub updated_at_ms: u64,
}

#[derive(Debug)]
struct BookmarkStoreState {
    entries: VecDeque<BookmarkEntry>,
    max_entries: usize,
    next_id: u64,
}

/// Thread-safe, bounded bookmark store with [`NavigationPolicy`] URL validation.
///
/// When the store reaches capacity and a new URL is inserted, the oldest bookmark is evicted
/// to maintain strict memory bounds. Updating an existing URL via [`Self::upsert`] updates
/// the entry in place without consuming additional capacity.
#[derive(Debug)]
pub struct BookmarkStore {
    state: RwLock<BookmarkStoreState>,
    navigation_policy: NavigationPolicy,
}

impl Default for BookmarkStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BookmarkStore {
    /// Creates a new [`BookmarkStore`] with [`DEFAULT_BOOKMARK_CAPACITY`] and the default
    /// [`NavigationPolicy`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_BOOKMARK_CAPACITY)
    }

    /// Creates a new [`BookmarkStore`] bounded to at most `max_entries` bookmarks.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BookmarkStoreState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_BOOKMARK_CAPACITY)),
                max_entries,
                next_id: 1,
            }),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced when adding or updating bookmarks.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the maximum number of bookmarks retained by this store.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of bookmarks currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no bookmarks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Adds a new bookmark or updates an existing bookmark matching the validated `url`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation,
    /// or [`CoreError::ConfigError`] if the store capacity is zero.
    pub fn upsert(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Result<BookmarkEntry, CoreError> {
        let raw_url = url.into();
        let validated_url = self.navigation_policy.validate_url(&raw_url)?.into_inner();
        let raw_title = title.into();
        let clean_title = if raw_title.trim().is_empty() {
            validated_url.clone()
        } else {
            raw_title.trim().to_owned()
        };
        let clean_folder = folder.into().trim().to_owned();
        let now = current_utc_timestamp_ms();

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard
            .entries
            .iter_mut()
            .find(|entry| entry.url == validated_url)
        {
            existing.title = clean_title;
            existing.folder = clean_folder;
            existing.updated_at_ms = now;
            return Ok(existing.clone());
        }

        if guard.max_entries == 0 {
            return Err(CoreError::ConfigError(
                "bookmark store capacity is zero".to_owned(),
            ));
        }

        while guard.entries.len() >= guard.max_entries {
            guard.entries.pop_front();
        }

        let id = BookmarkId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let entry = BookmarkEntry {
            id,
            url: validated_url,
            title: clean_title,
            folder: clean_folder,
            created_at_ms: now,
            updated_at_ms: now,
        };
        guard.entries.push_back(entry.clone());
        Ok(entry)
    }

    /// Retrieves a bookmark by its [`BookmarkId`].
    #[must_use]
    pub fn get(&self, id: BookmarkId) -> Option<BookmarkEntry> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
    }

    /// Retrieves a bookmark by its exact URL string.
    #[must_use]
    pub fn get_by_url(&self, url: &str) -> Option<BookmarkEntry> {
        let trimmed = url.trim();
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| entry.url == trimmed)
            .cloned()
    }

    /// Removes and returns the bookmark identified by `id`, if present.
    #[must_use]
    pub fn remove(&self, id: BookmarkId) -> Option<BookmarkEntry> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard.entries.iter().position(|entry| entry.id == id)?;
        guard.entries.remove(pos)
    }

    /// Removes and returns the bookmark matching `url`, if present.
    #[must_use]
    pub fn remove_by_url(&self, url: &str) -> Option<BookmarkEntry> {
        let trimmed = url.trim();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard
            .entries
            .iter()
            .position(|entry| entry.url == trimmed)?;
        guard.entries.remove(pos)
    }

    /// Returns all retained bookmarks in deterministic insertion order.
    #[must_use]
    pub fn list(&self) -> Vec<BookmarkEntry> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .cloned()
            .collect()
    }

    /// Returns all bookmarks belonging to `folder` (case-insensitive match).
    #[must_use]
    pub fn list_by_folder(&self, folder: &str) -> Vec<BookmarkEntry> {
        let target = folder.trim();
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.folder.eq_ignore_ascii_case(target))
            .cloned()
            .collect()
    }

    /// Searches bookmarks by case-insensitive substring match against title, URL, or folder.
    ///
    /// An empty or whitespace-only `query` returns all bookmarks.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<BookmarkEntry> {
        let needle = query.trim().to_ascii_lowercase();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if needle.is_empty() {
            return guard.entries.iter().cloned().collect();
        }
        guard
            .entries
            .iter()
            .filter(|entry| {
                entry.title.to_ascii_lowercase().contains(&needle)
                    || entry.url.to_ascii_lowercase().contains(&needle)
                    || entry.folder.to_ascii_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    /// Removes all bookmarks from the store and returns the number of removed entries.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        removed
    }

    /// Replaces the in-memory bookmark entries and monotonic ID counter with persisted records
    /// loaded from durable profile storage, clamping to the configured capacity.
    pub fn hydrate_from_persisted(&self, entries: Vec<BookmarkEntry>, next_id: u64) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
        let cap = guard.max_entries;
        let skip = entries.len().saturating_sub(cap);
        let mut max_seen_id = 0u64;
        for entry in entries.into_iter().skip(skip) {
            max_seen_id = max_seen_id.max(entry.id.0);
            guard.entries.push_back(entry);
        }
        guard.next_id = next_id.max(max_seen_id.saturating_add(1)).max(1);
    }
}
