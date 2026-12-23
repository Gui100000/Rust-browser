//! Core domain types for tabs, sessions, history snapshots, and scoped browsing-data erasure.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Default maximum number of navigation history entries retained per tab.
pub const DEFAULT_MAX_TAB_HISTORY_ENTRIES: usize = 128;

/// Unique identifier for a browser tab within a shared session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TabId(pub u64);

impl fmt::Display for TabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique identifier for a shared browser session (cookies, storage, tabs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

/// Unique identifier for an isolated per-tab storage, cookie-jar, and runtime partition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StoragePartitionId(pub String);

fn default_storage_partition() -> StoragePartitionId {
    StoragePartitionId("default".to_owned())
}

/// Lifecycle state of an individual tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabState {
    /// Tab is currently navigating or fetching resources.
    Loading,
    /// Tab has finished loading and is ready for interaction.
    Ready,
    /// Tab has been suspended to conserve memory or CPU resources.
    Suspended,
    /// Tab is paused awaiting human intervention (e.g., CAPTCHA or payment approval).
    WaitingForHuman,
    /// Tab encountered a navigation or rendering error with a diagnostic message.
    Error(String),
}

const fn default_expanded() -> bool {
    true
}

/// Lightweight tab metadata shared between Human GUI, Autonomous Agent, and Headless Grounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSummary {
    /// Unique identifier of the tab within its session.
    pub id: TabId,
    /// Current validated URL loaded in the tab.
    pub url: String,
    /// Display title of the tab (defaults to the URL until updated).
    pub title: String,
    /// Current lifecycle state of the tab.
    pub state: TabState,
    /// Whether this tab is the currently active tab in the session.
    pub active: bool,
    /// Optional parent tab identifier when organized in a hierarchical tab tree.
    #[serde(default)]
    pub parent_id: Option<TabId>,
    /// Whether child tabs under this tab are expanded in tree views.
    #[serde(default = "default_expanded")]
    pub expanded: bool,
    /// Isolated storage and cookie-jar partition identifier assigned to this tab.
    #[serde(default = "default_storage_partition")]
    pub storage_partition: StoragePartitionId,
}

/// Single navigation entry recorded in a tab's back/forward history stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabHistoryEntry {
    /// Validated URL recorded for this navigation entry.
    pub url: String,
    /// Display title associated with this navigation entry.
    pub title: String,
    /// UTC timestamp in milliseconds when this entry was recorded.
    pub visited_at_ms: u64,
}

/// Point-in-time snapshot of a tab's back/forward navigation stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabHistorySnapshot {
    /// Retained navigation entries ordered from oldest to newest.
    pub entries: Vec<TabHistoryEntry>,
    /// Zero-based index of the active entry within [`Self::entries`].
    pub current_index: usize,
    /// Whether navigating backward is currently possible.
    pub can_go_back: bool,
    /// Whether navigating forward is currently possible.
    pub can_go_forward: bool,
}

/// Category selection for scoped browsing data erasure.
///
/// # Examples
///
/// ```
/// use browser_core::ClearBrowsingDataScope;
///
/// let session = ClearBrowsingDataScope::session_only();
/// assert!(session.cookies);
/// assert!(session.storage);
/// assert!(!session.open_tabs);
///
/// let all = ClearBrowsingDataScope::all();
/// assert!(all.open_tabs);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearBrowsingDataScope {
    /// Clear recorded navigation history.
    pub history: bool,
    /// Clear session and persistent cookies.
    pub cookies: bool,
    /// Clear DOM storage and per-tab storage partitions.
    pub storage: bool,
    /// Clear HTTP and rendering caches.
    pub cache: bool,
    /// Close all currently open tabs in the session.
    pub open_tabs: bool,
}

impl ClearBrowsingDataScope {
    /// Returns a scope that clears all browsing data categories including open tabs.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            history: true,
            cookies: true,
            storage: true,
            cache: true,
            open_tabs: true,
        }
    }

    /// Returns a scope that clears history, cookies, storage, and cache while keeping open tabs.
    #[must_use]
    pub const fn session_only() -> Self {
        Self {
            history: true,
            cookies: true,
            storage: true,
            cache: true,
            open_tabs: false,
        }
    }

    /// Returns `true` if no data categories are selected for erasure.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !(self.history || self.cookies || self.storage || self.cache || self.open_tabs)
    }

    /// Returns `true` if clearing this scope requires rotating session and storage partition IDs.
    #[must_use]
    pub const fn requires_session_rotation(&self) -> bool {
        self.cookies || self.storage
    }
}

/// Deterministic summary receipt returned after a scoped browsing data erasure operation.
///
/// Implements a safe [`fmt::Debug`] representation containing only counts and opaque session
/// identifiers — never raw visited URLs or page titles.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureReceipt {
    /// Data categories requested for erasure.
    pub cleared_scope: ClearBrowsingDataScope,
    /// Number of open tabs closed during the erasure.
    pub tabs_closed: usize,
    /// Number of per-tab storage partitions reset or closed.
    pub partitions_reset: usize,
    /// Whether the shared [`SessionId`] was rotated.
    pub session_rotated: bool,
    /// Newly assigned [`SessionId`] when [`Self::session_rotated`] is `true`.
    pub new_session_id: Option<SessionId>,
}

impl ErasureReceipt {
    /// Returns an honest zeroed receipt indicating no tabs, partitions, or sessions were altered.
    #[must_use]
    pub const fn zeroed(cleared_scope: ClearBrowsingDataScope) -> Self {
        Self {
            cleared_scope,
            tabs_closed: 0,
            partitions_reset: 0,
            session_rotated: false,
            new_session_id: None,
        }
    }
}

impl fmt::Debug for ErasureReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasureReceipt")
            .field("cleared_scope", &self.cleared_scope)
            .field("tabs_closed", &self.tabs_closed)
            .field("partitions_reset", &self.partitions_reset)
            .field("session_rotated", &self.session_rotated)
            .field(
                "new_session_id",
                &self.new_session_id.as_ref().map(|_| "[ROTATED]"),
            )
            .finish()
    }
}
