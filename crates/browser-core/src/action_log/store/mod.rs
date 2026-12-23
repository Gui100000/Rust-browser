mod import_export;
mod query;
mod storage;
mod types;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
#[cfg(feature = "persistence")]
use std::sync::Arc;
use std::sync::{PoisonError, RwLock};

use super::types::{BrowserActionLogEntry, DEFAULT_ACTION_LOG_CAPACITY};

pub use self::types::{ActionLogFileFormat, ImportMode, ImportReport};

#[derive(Debug)]
pub(super) struct ActionLogStoreState {
    pub(super) entries: VecDeque<BrowserActionLogEntry>,
    pub(super) max_entries: usize,
    pub(super) next_entry_id: u64,
    pub(super) revision: u64,
}

/// Thread-safe, bounded ring-buffer store for segmented browser action logs.
///
/// Supports concurrent reads/queries, automatic secret redaction, partial and full
/// deletion, error-detection analysis, and bounded JSON/NDJSON export and import.
///
/// Note: Deleting entries from [`BrowserActionLogStore`] only affects user-facing action
/// logs and does **not** alter or pause the compliance [`crate::audit::AuditSink`].
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity,
///     BrowserActionLogEntry, BrowserActionLogStore,
/// };
///
/// let store = BrowserActionLogStore::with_capacity(100);
/// store.record(
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "navigate",
///         "Opened https://example.com?token=secret123",
///         ActionSeverity::Info,
///         ActionOutcome::Succeeded,
///     )
///     .with_session_id("sess-1")
///     .with_tab_id(1),
/// );
///
/// let results = store.query(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent));
/// assert_eq!(results.len(), 1);
/// assert!(!results[0].summary.contains("secret123"));
/// assert!(results[0].summary.contains("[REDACTED]"));
/// ```
#[derive(Debug)]
pub struct BrowserActionLogStore {
    pub(super) state: RwLock<ActionLogStoreState>,
    #[cfg(feature = "persistence")]
    pub(super) profile_store: RwLock<Option<Arc<crate::persistence::RedbProfileStore>>>,
}

impl Default for BrowserActionLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserActionLogStore {
    /// Creates a new [`BrowserActionLogStore`] with [`DEFAULT_ACTION_LOG_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ACTION_LOG_CAPACITY)
    }

    /// Creates a new [`BrowserActionLogStore`] bounded to at most `max_entries` entries.
    ///
    /// When full, recording a new entry evicts the oldest entry (FIFO ring buffer).
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(ActionLogStoreState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_ACTION_LOG_CAPACITY)),
                max_entries,
                next_entry_id: 1,
                revision: 0,
            }),
            #[cfg(feature = "persistence")]
            profile_store: RwLock::new(None),
        }
    }

    /// Returns the maximum number of entries retained by this ring buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the monotonic revision counter for this store.
    ///
    /// Starts at `0` and increments on every state-changing mutation.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .revision
    }
}
