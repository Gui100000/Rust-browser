//! Platform-agnostic tab, session, and per-tab storage partition management.
//!
//! Provides the [`TabManager`] trait and pure in-memory [`InMemoryTabManager`] implementation
//! enforcing [`crate::url_policy::NavigationPolicy`] validation on every tab creation and URL
//! update.

mod history;
mod in_memory;
mod manager;
mod types;

#[cfg(test)]
mod tests;

pub use self::in_memory::InMemoryTabManager;
pub use self::manager::TabManager;
pub use self::types::{
    ClearBrowsingDataScope, DEFAULT_MAX_TAB_HISTORY_ENTRIES, ErasureReceipt, SessionId,
    StoragePartitionId, TabHistoryEntry, TabHistorySnapshot, TabId, TabState, TabSummary,
};
