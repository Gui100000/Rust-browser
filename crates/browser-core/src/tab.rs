//! Platform-agnostic tab, session, and per-tab storage partition management.
//!
//! Provides the [`TabManager`] trait and pure in-memory [`InMemoryTabManager`] implementation
//! enforcing [`NavigationPolicy`] validation on every tab creation and URL update.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of navigation history entries retained per tab.
pub const DEFAULT_MAX_TAB_HISTORY_ENTRIES: usize = 128;

/// Single validated navigation history entry recorded for a browser tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationEntry {
    /// Validated URL loaded at this history position.
    pub url: String,
    /// Display title recorded for this navigation entry.
    pub title: String,
    /// UTC Unix timestamp in milliseconds when this entry was recorded.
    pub timestamp_ms: u64,
}

/// Bounded per-tab back/forward navigation history stack and loading indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabNavigationHistory {
    /// Ordered history entries from oldest (`0`) to newest (`entries.len() - 1`).
    pub entries: Vec<NavigationEntry>,
    /// Index of the currently active entry in [`Self::entries`].
    pub current_index: usize,
    /// Whether the tab is currently loading a navigation target.
    pub is_loading: bool,
}

impl TabNavigationHistory {
    /// Creates a new history stack initialized with a single entry at index `0`.
    #[must_use]
    pub fn new(initial: NavigationEntry) -> Self {
        Self {
            entries: vec![initial],
            current_index: 0,
            is_loading: false,
        }
    }

    /// Returns the currently active [`NavigationEntry`], if the stack is non-empty.
    #[must_use]
    pub fn current_entry(&self) -> Option<&NavigationEntry> {
        self.entries.get(self.current_index)
    }

    /// Returns `true` if there is a previous entry in the back stack.
    #[must_use]
    pub fn can_go_back(&self) -> bool {
        !self.entries.is_empty() && self.current_index > 0
    }

    /// Returns `true` if there is a next entry in the forward stack.
    #[must_use]
    pub fn can_go_forward(&self) -> bool {
        !self.entries.is_empty() && self.current_index + 1 < self.entries.len()
    }

    /// Returns all entries in this tab's history stack from oldest to newest.
    #[must_use]
    pub fn entries(&self) -> &[NavigationEntry] {
        &self.entries
    }

    /// Returns the index of the currently active entry.
    #[must_use]
    pub const fn current_index(&self) -> usize {
        self.current_index
    }

    /// Returns `true` if this tab is currently loading.
    #[must_use]
    pub const fn is_loading(&self) -> bool {
        self.is_loading
    }
}

/// Unique identifier for a browser tab within a shared session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TabId(pub u64);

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

/// Platform-agnostic tab and session manager abstraction.
pub trait TabManager: Send + Sync {
    /// Returns the identifier of the shared session managed by this instance.
    fn session_id(&self) -> &SessionId;

    /// Creates a new top-level tab at `initial_url`, activates it, and returns its [`TabId`].
    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError>;

    /// Convenience alias for [`TabManager::create_tab`] that opens and activates a new tab.
    fn new_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError> {
        self.create_tab(initial_url)
    }

    /// Navigates `tab_id` to `url` with `title`, pushing onto its bounded back/forward history
    /// stack and truncating any forward history beyond the current position.
    ///
    /// Default implementation returns [`CoreError::InvalidTransition`] for backwards compatibility
    /// with external [`TabManager`] implementations that do not track per-tab history.
    fn navigate_tab(
        &mut self,
        _tab_id: TabId,
        _url: impl Into<String>,
        _title: impl Into<String>,
    ) -> Result<&NavigationEntry, CoreError> {
        Err(CoreError::InvalidTransition(
            "per-tab navigation history is not supported by this TabManager".to_owned(),
        ))
    }

    /// Returns `true` if `tab_id` exists and has a previous entry in its back history stack.
    fn can_go_back(&self, _tab_id: TabId) -> bool {
        false
    }

    /// Returns `true` if `tab_id` exists and has a next entry in its forward history stack.
    fn can_go_forward(&self, _tab_id: TabId) -> bool {
        false
    }

    /// Navigates `tab_id` one step backward in its history stack and returns the active entry.
    fn go_back(&mut self, _tab_id: TabId) -> Result<&NavigationEntry, CoreError> {
        Err(CoreError::InvalidTransition(
            "per-tab navigation history is not supported by this TabManager".to_owned(),
        ))
    }

    /// Navigates `tab_id` one step forward in its history stack and returns the active entry.
    fn go_forward(&mut self, _tab_id: TabId) -> Result<&NavigationEntry, CoreError> {
        Err(CoreError::InvalidTransition(
            "per-tab navigation history is not supported by this TabManager".to_owned(),
        ))
    }

    /// Updates the loading indicator for `tab_id`.
    fn set_tab_loading(&mut self, tab_id: TabId, is_loading: bool) -> Result<(), CoreError> {
        let current = self
            .get_tab(tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?
            .state
            .clone();
        if is_loading {
            self.set_tab_state(tab_id, TabState::Loading)
        } else if current == TabState::Loading {
            self.set_tab_state(tab_id, TabState::Ready)
        } else {
            Ok(())
        }
    }

    /// Returns `true` if `tab_id` exists and is currently loading.
    fn is_tab_loading(&self, tab_id: TabId) -> bool {
        self.get_tab(tab_id)
            .is_some_and(|tab| tab.state == TabState::Loading)
    }

    /// Returns the bounded [`TabNavigationHistory`] for `tab_id`, if tracked.
    fn tab_history(&self, _tab_id: TabId) -> Option<&TabNavigationHistory> {
        None
    }

    /// Creates a child tab parented under `parent_id` at `url` and returns its [`TabId`].
    fn create_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if self.get_tab(parent_id).is_none() {
            return Err(CoreError::TabNotFound(parent_id));
        }
        self.create_tab(url)
    }

    /// Sets whether child tabs under `tab_id` are expanded in hierarchical tab views.
    fn set_tab_expanded(&mut self, tab_id: TabId, _expanded: bool) -> Result<(), CoreError> {
        if self.get_tab(tab_id).is_none() {
            return Err(CoreError::TabNotFound(tab_id));
        }
        Ok(())
    }

    /// Closes the tab identified by `id`, reparenting any direct child tabs.
    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError>;

    /// Marks the tab identified by `id` as the active tab in the session.
    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError>;

    /// Validates and updates the URL of the tab identified by `id`.
    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError>;

    /// Updates the [`TabState`] of the tab identified by `id`.
    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError>;

    /// Returns metadata for the tab identified by `id`, if it exists.
    fn get_tab(&self, id: TabId) -> Option<&TabSummary>;

    /// Returns metadata for the currently active tab, if any.
    fn active_tab(&self) -> Option<&TabSummary>;

    /// Returns a snapshot list of all open tabs in deterministic order.
    fn list_tabs(&self) -> Vec<TabSummary>;

    /// Rotates the active shared [`SessionId`] and returns the newly assigned identifier.
    ///
    /// Default implementation preserves the current [`SessionId`] for backwards compatibility
    /// with external [`TabManager`] implementations.
    fn rotate_session(&mut self) -> SessionId {
        self.session_id().clone()
    }

    /// Erases session data according to `scope` and returns a deterministic [`ErasureReceipt`].
    ///
    /// Default implementation closes open tabs when `scope.open_tabs` is `true` and rotates the
    /// session identifier when `scope.cookies` or `scope.storage` is `true`.
    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        let mut tabs_closed = 0;
        if scope.open_tabs {
            let ids: Vec<TabId> = self.list_tabs().into_iter().map(|tab| tab.id).collect();
            for id in ids {
                if self.close_tab(id).is_ok() {
                    tabs_closed += 1;
                }
            }
        }

        let (session_rotated, new_session_id) = if scope.requires_session_rotation() {
            (true, Some(self.rotate_session()))
        } else {
            (false, None)
        };

        ErasureReceipt {
            cleared_scope: scope,
            tabs_closed,
            partitions_reset: 0,
            session_rotated,
            new_session_id,
        }
    }
}

/// Pure in-memory [`TabManager`] suitable for Desktop, Tablet, Phone, and Headless runtimes.
#[derive(Debug, Clone)]
pub struct InMemoryTabManager {
    base_session_id: String,
    session_generation: u64,
    session_id: SessionId,
    next_id: u64,
    active_tab_id: Option<TabId>,
    tabs: BTreeMap<TabId, TabSummary>,
    histories: BTreeMap<TabId, TabNavigationHistory>,
    max_history_per_tab: usize,
    navigation_policy: NavigationPolicy,
}

impl InMemoryTabManager {
    /// Creates a new empty in-memory tab manager for the given session.
    #[must_use]
    pub fn new(session_id: impl Into<String>) -> Self {
        let base_session_id = session_id.into();
        Self {
            session_id: SessionId(base_session_id.clone()),
            base_session_id,
            session_generation: 0,
            next_id: 1,
            active_tab_id: None,
            tabs: BTreeMap::new(),
            histories: BTreeMap::new(),
            max_history_per_tab: DEFAULT_MAX_TAB_HISTORY_ENTRIES,
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced on tab creation and URL updates.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures the maximum number of navigation history entries retained per tab.
    ///
    /// Values less than `1` are clamped to `1` so an open tab always retains its active entry.
    #[must_use]
    pub fn with_max_history_per_tab(mut self, max_entries: usize) -> Self {
        self.max_history_per_tab = max_entries.max(1);
        self
    }

    /// Returns the configured maximum number of navigation history entries retained per tab.
    #[must_use]
    pub const fn max_history_per_tab(&self) -> usize {
        self.max_history_per_tab
    }

    /// Returns a shared reference to the active [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.navigation_policy
    }

    fn insert_tab(
        &mut self,
        parent_id: Option<TabId>,
        initial_url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        let raw_url = initial_url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();

        let id = TabId(self.next_id);
        self.next_id += 1;

        for tab in self.tabs.values_mut() {
            tab.active = false;
        }

        let storage_partition = StoragePartitionId(format!("{}:tab-{}", self.session_id.0, id.0));
        let summary = TabSummary {
            id,
            title: url.clone(),
            url: url.clone(),
            state: TabState::Ready,
            active: true,
            parent_id,
            expanded: true,
            storage_partition,
        };
        let initial_entry = NavigationEntry {
            title: url.clone(),
            url,
            timestamp_ms: current_utc_timestamp_ms(),
        };
        self.tabs.insert(id, summary);
        self.histories
            .insert(id, TabNavigationHistory::new(initial_entry));
        self.active_tab_id = Some(id);
        Ok(id)
    }
}

impl TabManager for InMemoryTabManager {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError> {
        self.insert_tab(None, initial_url)
    }

    fn navigate_tab(
        &mut self,
        tab_id: TabId,
        url: impl Into<String>,
        title: impl Into<String>,
    ) -> Result<&NavigationEntry, CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?.into_inner();
        let raw_title = title.into();
        let resolved_title = if raw_title.trim().is_empty() {
            validated.clone()
        } else {
            raw_title
        };

        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        let history = self
            .histories
            .entry(tab_id)
            .or_insert_with(|| TabNavigationHistory {
                entries: Vec::new(),
                current_index: 0,
                is_loading: tab.state == TabState::Loading,
            });

        if !history.entries.is_empty() && history.current_index + 1 < history.entries.len() {
            history.entries.truncate(history.current_index + 1);
        }

        history.entries.push(NavigationEntry {
            url: validated.clone(),
            title: resolved_title.clone(),
            timestamp_ms: current_utc_timestamp_ms(),
        });

        let max_len = self.max_history_per_tab.max(1);
        if history.entries.len() > max_len {
            let overflow = history.entries.len() - max_len;
            history.entries.drain(0..overflow);
        }
        history.current_index = history.entries.len() - 1;

        tab.url = validated;
        tab.title = resolved_title;

        Ok(&history.entries[history.current_index])
    }

    fn can_go_back(&self, tab_id: TabId) -> bool {
        self.histories
            .get(&tab_id)
            .is_some_and(TabNavigationHistory::can_go_back)
    }

    fn can_go_forward(&self, tab_id: TabId) -> bool {
        self.histories
            .get(&tab_id)
            .is_some_and(TabNavigationHistory::can_go_forward)
    }

    fn go_back(&mut self, tab_id: TabId) -> Result<&NavigationEntry, CoreError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        let history = self
            .histories
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;

        if !history.can_go_back() {
            return Err(CoreError::InvalidTransition(
                "cannot go back: already at the beginning of tab history".to_owned(),
            ));
        }

        history.current_index -= 1;
        let entry = &history.entries[history.current_index];
        tab.url.clone_from(&entry.url);
        tab.title.clone_from(&entry.title);
        Ok(entry)
    }

    fn go_forward(&mut self, tab_id: TabId) -> Result<&NavigationEntry, CoreError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        let history = self
            .histories
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;

        if !history.can_go_forward() {
            return Err(CoreError::InvalidTransition(
                "cannot go forward: already at the end of tab history".to_owned(),
            ));
        }

        history.current_index += 1;
        let entry = &history.entries[history.current_index];
        tab.url.clone_from(&entry.url);
        tab.title.clone_from(&entry.title);
        Ok(entry)
    }

    fn set_tab_loading(&mut self, tab_id: TabId, is_loading: bool) -> Result<(), CoreError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        if let Some(history) = self.histories.get_mut(&tab_id) {
            history.is_loading = is_loading;
        }
        if is_loading {
            tab.state = TabState::Loading;
        } else if tab.state == TabState::Loading {
            tab.state = TabState::Ready;
        }
        Ok(())
    }

    fn is_tab_loading(&self, tab_id: TabId) -> bool {
        self.histories
            .get(&tab_id)
            .is_some_and(TabNavigationHistory::is_loading)
            || self
                .tabs
                .get(&tab_id)
                .is_some_and(|tab| tab.state == TabState::Loading)
    }

    fn tab_history(&self, tab_id: TabId) -> Option<&TabNavigationHistory> {
        self.histories.get(&tab_id)
    }

    fn create_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if !self.tabs.contains_key(&parent_id) {
            return Err(CoreError::TabNotFound(parent_id));
        }
        self.insert_tab(Some(parent_id), url)
    }

    fn set_tab_expanded(&mut self, tab_id: TabId, expanded: bool) -> Result<(), CoreError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        tab.expanded = expanded;
        Ok(())
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let removed = self.tabs.remove(&id).ok_or(CoreError::TabNotFound(id))?;
        self.histories.remove(&id);
        for tab in self.tabs.values_mut() {
            if tab.parent_id == Some(id) {
                tab.parent_id = removed.parent_id;
            }
        }
        if self.active_tab_id == Some(id) {
            // Prefer the next adjacent tab by ID, falling back to the previous tab.
            self.active_tab_id = self
                .tabs
                .range(id..)
                .next()
                .or_else(|| self.tabs.range(..id).next_back())
                .map(|(tab_id, _)| *tab_id);
            if let Some(next_active) = self.active_tab_id
                && let Some(tab) = self.tabs.get_mut(&next_active)
            {
                tab.active = true;
            }
        }
        Ok(())
    }

    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        for (tab_id, tab) in &mut self.tabs {
            tab.active = *tab_id == id;
        }
        self.active_tab_id = Some(id);
        Ok(())
    }

    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        let new_url = validated.into_inner();
        tab.url.clone_from(&new_url);
        if let Some(history) = self.histories.get_mut(&id)
            && let Some(entry) = history.entries.get_mut(history.current_index)
        {
            entry.url = new_url;
        }
        Ok(())
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        let is_loading = state == TabState::Loading;
        tab.state = state;
        if let Some(history) = self.histories.get_mut(&id) {
            history.is_loading = is_loading;
        }
        Ok(())
    }

    fn get_tab(&self, id: TabId) -> Option<&TabSummary> {
        self.tabs.get(&id)
    }

    fn active_tab(&self) -> Option<&TabSummary> {
        self.active_tab_id.and_then(|id| self.tabs.get(&id))
    }

    fn list_tabs(&self) -> Vec<TabSummary> {
        self.tabs.values().cloned().collect()
    }

    fn rotate_session(&mut self) -> SessionId {
        self.session_generation = self.session_generation.saturating_add(1);
        self.session_id = SessionId(format!(
            "{}-r{}",
            self.base_session_id, self.session_generation
        ));
        self.session_id.clone()
    }

    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        let tabs_closed = if scope.open_tabs {
            let closed = self.tabs.len();
            self.tabs.clear();
            self.histories.clear();
            self.active_tab_id = None;
            closed
        } else {
            if scope.history {
                for history in self.histories.values_mut() {
                    if let Some(current) = history.entries.get(history.current_index).cloned() {
                        history.entries = vec![current];
                        history.current_index = 0;
                    }
                }
            }
            0
        };

        let (session_rotated, new_session_id) = if scope.requires_session_rotation() {
            (true, Some(self.rotate_session()))
        } else {
            (false, None)
        };

        let partitions_reset = if scope.requires_session_rotation() {
            if scope.open_tabs {
                tabs_closed
            } else {
                for tab in self.tabs.values_mut() {
                    tab.storage_partition =
                        StoragePartitionId(format!("{}:tab-{}", self.session_id.0, tab.id.0));
                }
                self.tabs.len()
            }
        } else if scope.open_tabs {
            tabs_closed
        } else {
            0
        };

        ErasureReceipt {
            cleared_scope: scope,
            tabs_closed,
            partitions_reset,
            session_rotated,
            new_session_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_activates_and_closes_tabs() {
        let mut manager = InMemoryTabManager::new("session-1");
        let t1 = manager
            .create_tab("https://rust-lang.org")
            .expect("tab 1 should be created");
        let t2 = manager
            .create_tab("https://docs.rs")
            .expect("tab 2 should be created");

        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        manager.activate_tab(t1).expect("tab 1 should activate");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t1));

        manager.close_tab(t1).expect("tab 1 should close");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        assert_eq!(manager.list_tabs().len(), 1);
    }

    #[test]
    fn creates_child_tabs_and_toggles_expanded_state() {
        let mut manager = InMemoryTabManager::new("session-tree");
        let root = manager
            .create_tab("https://rust-lang.org")
            .expect("root tab should be created");
        let child = manager
            .create_child_tab(root, "https://doc.rust-lang.org")
            .expect("child tab should be created under existing root");

        let root_tab = manager.get_tab(root).expect("root tab exists");
        assert_eq!(root_tab.parent_id, None);
        assert!(root_tab.expanded);

        let child_tab = manager.get_tab(child).expect("child tab exists");
        assert_eq!(child_tab.parent_id, Some(root));
        assert!(child_tab.expanded);
        assert!(child_tab.active);

        manager
            .set_tab_expanded(root, false)
            .expect("root tab should collapse");
        assert!(!manager.get_tab(root).expect("root tab exists").expanded);

        manager
            .set_tab_expanded(root, true)
            .expect("root tab should expand");
        assert!(manager.get_tab(root).expect("root tab exists").expanded);
    }

    #[test]
    fn returns_tab_not_found_for_missing_parent_or_target() {
        let mut manager = InMemoryTabManager::new("session-errors");
        let missing = TabId(999);

        assert_eq!(
            manager.create_child_tab(missing, "https://example.org"),
            Err(CoreError::TabNotFound(missing))
        );
        assert_eq!(
            manager.set_tab_expanded(missing, false),
            Err(CoreError::TabNotFound(missing))
        );
    }

    #[test]
    fn closing_parent_tab_reparents_direct_children_without_orphans() {
        let mut manager = InMemoryTabManager::new("session-reparent");
        let root = manager
            .create_tab("https://root.example")
            .expect("root tab should be created");
        let middle = manager
            .create_child_tab(root, "https://middle.example")
            .expect("middle child created");
        let leaf_a = manager
            .create_child_tab(middle, "https://leaf-a.example")
            .expect("leaf a created");
        let leaf_b = manager
            .create_child_tab(middle, "https://leaf-b.example")
            .expect("leaf b created");

        // Closing intermediate parent promotes its direct children to grandparent (root).
        manager.close_tab(middle).expect("middle tab should close");
        assert_eq!(
            manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
            Some(root)
        );
        assert_eq!(
            manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
            Some(root)
        );

        // Closing root promotes its direct children to top-level roots (None).
        manager.close_tab(root).expect("root tab should close");
        assert_eq!(
            manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
            None
        );
        assert_eq!(
            manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
            None
        );
    }

    #[test]
    fn tab_summary_serde_defaults_preserve_backwards_compatibility() {
        let legacy_toml = r#"
            id = 7
            url = "https://rust-lang.org"
            title = "Rust"
            state = "ready"
            active = true
        "#;
        let summary: TabSummary =
            toml::from_str(legacy_toml).expect("legacy TabSummary TOML should deserialize");
        assert_eq!(summary.id, TabId(7));
        assert_eq!(summary.parent_id, None);
        assert!(summary.expanded);
        assert_eq!(
            summary.storage_partition,
            StoragePartitionId("default".to_owned())
        );
    }

    #[test]
    fn creates_distinct_storage_partition_per_tab() {
        let mut manager = InMemoryTabManager::new("session-iso");
        let t1 = manager
            .create_tab("https://bank.example")
            .expect("tab 1 should be created");
        let t2 = manager
            .create_tab("https://untrusted.example")
            .expect("tab 2 should be created");
        let child = manager
            .create_child_tab(t1, "https://bank.example/accounts")
            .expect("child tab should be created");

        let p1 = &manager.get_tab(t1).expect("tab 1").storage_partition;
        let p2 = &manager.get_tab(t2).expect("tab 2").storage_partition;
        let p3 = &manager.get_tab(child).expect("child tab").storage_partition;

        assert_ne!(p1, p2);
        assert_ne!(p1, p3);
        assert_ne!(p2, p3);
        assert_eq!(p1.0, "session-iso:tab-1");
        assert_eq!(p2.0, "session-iso:tab-2");
        assert_eq!(p3.0, "session-iso:tab-3");
    }

    #[test]
    fn tab_manager_rejects_ssrf_and_dangerous_schemes_without_mutating_state() {
        let mut manager = InMemoryTabManager::new("session-ssrf");
        let tab_id = manager
            .create_tab("about:blank")
            .expect("about:blank should be allowed");

        let forbidden_urls = [
            "http://169.254.169.254/ssrf-marker",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "file:///tmp/ssrf-marker",
            "javascript:void(0)",
            "data:text/html,test",
        ];

        for bad_url in forbidden_urls {
            assert!(
                matches!(
                    manager.create_tab(bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "create_tab must reject '{bad_url}'"
            );
            assert!(
                matches!(
                    manager.create_child_tab(tab_id, bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "create_child_tab must reject '{bad_url}'"
            );
            assert!(
                matches!(
                    manager.update_tab_url(tab_id, bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "update_tab_url must reject '{bad_url}'"
            );
        }

        // State must remain completely unchanged
        assert_eq!(manager.list_tabs().len(), 1);
        assert_eq!(
            manager.get_tab(tab_id).expect("tab exists").url,
            "about:blank"
        );
    }

    #[test]
    fn clear_session_only_preserves_open_tabs_and_rotates_session_and_partitions() {
        let mut manager = InMemoryTabManager::new("session-privacy");
        let t1 = manager
            .create_tab("https://private-bank.example/account")
            .expect("tab 1 should be created");
        let t2 = manager
            .create_child_tab(t1, "https://private-bank.example/transfers")
            .expect("tab 2 should be created");

        let old_session = manager.session_id().clone();
        let old_p1 = manager
            .get_tab(t1)
            .expect("tab 1")
            .storage_partition
            .clone();
        let old_p2 = manager
            .get_tab(t2)
            .expect("tab 2")
            .storage_partition
            .clone();

        let receipt = manager.clear_session_data(ClearBrowsingDataScope::session_only());
        assert_eq!(receipt.tabs_closed, 0);
        assert_eq!(receipt.partitions_reset, 2);
        assert!(receipt.session_rotated);
        assert_ne!(receipt.new_session_id.as_ref(), Some(&old_session));
        assert_eq!(receipt.new_session_id.as_ref(), Some(manager.session_id()));

        // Open tabs and parent hierarchy are preserved while partitions are rotated.
        assert_eq!(manager.list_tabs().len(), 2);
        assert_eq!(manager.get_tab(t2).expect("tab 2").parent_id, Some(t1));
        assert_ne!(
            manager.get_tab(t1).expect("tab 1").storage_partition,
            old_p1
        );
        assert_ne!(
            manager.get_tab(t2).expect("tab 2").storage_partition,
            old_p2
        );

        // Debug representation must never leak visited URLs or titles.
        let dbg = format!("{receipt:?}");
        assert!(!dbg.contains("private-bank.example"));
        assert!(!dbg.contains("transfers"));
    }

    #[test]
    fn clear_all_closes_tabs_and_rotates_session() {
        let mut manager = InMemoryTabManager::new("session-wipe");
        manager
            .create_tab("https://example.org")
            .expect("tab 1 should be created");
        manager
            .create_tab("https://rust-lang.org")
            .expect("tab 2 should be created");

        let receipt = manager.clear_session_data(ClearBrowsingDataScope::all());
        assert_eq!(receipt.tabs_closed, 2);
        assert_eq!(receipt.partitions_reset, 2);
        assert!(receipt.session_rotated);
        assert_eq!(
            receipt.new_session_id,
            Some(SessionId("session-wipe-r1".to_owned()))
        );
        assert!(manager.list_tabs().is_empty());
        assert!(manager.active_tab().is_none());
    }

    #[test]
    fn clear_history_only_preserves_tabs_and_session_id() {
        let mut manager = InMemoryTabManager::new("session-history");
        let t1 = manager
            .create_tab("https://example.org")
            .expect("tab should be created");
        let original_session = manager.session_id().clone();
        let original_partition = manager
            .get_tab(t1)
            .expect("tab exists")
            .storage_partition
            .clone();

        let scope = ClearBrowsingDataScope {
            history: true,
            ..ClearBrowsingDataScope::default()
        };
        let receipt = manager.clear_session_data(scope);
        assert_eq!(receipt.tabs_closed, 0);
        assert_eq!(receipt.partitions_reset, 0);
        assert!(!receipt.session_rotated);
        assert_eq!(receipt.new_session_id, None);
        assert_eq!(manager.session_id(), &original_session);
        assert_eq!(
            manager.get_tab(t1).expect("tab exists").storage_partition,
            original_partition
        );
    }

    #[test]
    fn rotate_session_generates_distinct_ids() {
        let mut manager = InMemoryTabManager::new("sess");
        let r1 = manager.rotate_session();
        let r2 = manager.rotate_session();
        assert_eq!(r1, SessionId("sess-r1".to_owned()));
        assert_eq!(r2, SessionId("sess-r2".to_owned()));
        assert_ne!(r1, r2);
    }

    #[test]
    fn multi_step_back_forward_and_forward_truncation() {
        let mut manager = InMemoryTabManager::new("session-nav");
        let tab = manager
            .new_tab("https://example.org/1")
            .expect("tab should open");

        assert!(!manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));
        assert!(matches!(
            manager.go_back(tab),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            manager.go_forward(tab),
            Err(CoreError::InvalidTransition(_))
        ));

        let e2 = manager
            .navigate_tab(tab, "https://example.org/2", "Page Two")
            .expect("nav 2")
            .clone();
        assert_eq!(e2.url, "https://example.org/2");
        assert_eq!(e2.title, "Page Two");

        let e3 = manager
            .navigate_tab(tab, "https://example.org/3", "Page Three")
            .expect("nav 3")
            .clone();
        assert_eq!(e3.url, "https://example.org/3");

        assert!(manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));

        // Step back twice.
        let back1 = manager.go_back(tab).expect("back to 2").clone();
        assert_eq!(back1.url, "https://example.org/2");
        assert_eq!(back1.title, "Page Two");
        assert!(manager.can_go_back(tab));
        assert!(manager.can_go_forward(tab));

        let back2 = manager.go_back(tab).expect("back to 1").clone();
        assert_eq!(back2.url, "https://example.org/1");
        assert!(!manager.can_go_back(tab));
        assert!(manager.can_go_forward(tab));

        // Step forward once.
        let fwd1 = manager.go_forward(tab).expect("forward to 2").clone();
        assert_eq!(fwd1.url, "https://example.org/2");
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/2"
        );
        assert_eq!(manager.get_tab(tab).expect("tab exists").title, "Page Two");

        // Navigating to a new page from a back position truncates forward history (/3).
        let branch = manager
            .navigate_tab(tab, "https://example.org/branch", "Branch")
            .expect("branch nav")
            .clone();
        assert_eq!(branch.url, "https://example.org/branch");
        assert!(!manager.can_go_forward(tab));
        assert!(manager.can_go_back(tab));

        let hist = manager.tab_history(tab).expect("history exists");
        assert_eq!(hist.entries().len(), 3);
        assert_eq!(hist.current_index(), 2);
        assert_eq!(hist.entries()[0].url, "https://example.org/1");
        assert_eq!(hist.entries()[1].url, "https://example.org/2");
        assert_eq!(hist.entries()[2].url, "https://example.org/branch");
    }

    #[test]
    fn navigation_history_enforces_max_bound_and_ssrf_policy() {
        let mut manager = InMemoryTabManager::new("session-bound").with_max_history_per_tab(3);
        let tab = manager
            .create_tab("https://example.org/0")
            .expect("tab should open");

        for i in 1..=5 {
            manager
                .navigate_tab(tab, format!("https://example.org/{i}"), format!("Page {i}"))
                .expect("valid navigation");
        }

        let hist = manager.tab_history(tab).expect("history exists");
        assert_eq!(hist.entries().len(), 3);
        assert_eq!(hist.current_index(), 2);
        assert_eq!(hist.entries()[0].url, "https://example.org/3");
        assert_eq!(hist.entries()[1].url, "https://example.org/4");
        assert_eq!(hist.entries()[2].url, "https://example.org/5");

        // Disallowed URL must fail closed without mutating history.
        assert!(matches!(
            manager.navigate_tab(tab, "javascript:alert(1)", "XSS"),
            Err(CoreError::NavigationBlocked(_))
        ));
        assert!(matches!(
            manager.navigate_tab(tab, "http://127.0.0.1/admin", "SSRF"),
            Err(CoreError::NavigationBlocked(_))
        ));
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/5"
        );
        assert_eq!(
            manager.tab_history(tab).expect("history").entries().len(),
            3
        );
    }

    #[test]
    fn loading_state_and_active_tab_close_fallback() {
        let mut manager = InMemoryTabManager::new("session-focus");
        let t1 = manager.new_tab("https://example.org/1").expect("t1");
        let t2 = manager.new_tab("https://example.org/2").expect("t2");
        let t3 = manager.new_tab("https://example.org/3").expect("t3");

        assert!(!manager.is_tab_loading(t2));
        manager.set_tab_loading(t2, true).expect("set loading");
        assert!(manager.is_tab_loading(t2));
        assert_eq!(manager.get_tab(t2).expect("t2").state, TabState::Loading);
        manager.set_tab_loading(t2, false).expect("clear loading");
        assert!(!manager.is_tab_loading(t2));
        assert_eq!(manager.get_tab(t2).expect("t2").state, TabState::Ready);

        // Activate middle tab t2, then close it -> focus falls back to next tab t3.
        manager.activate_tab(t2).expect("activate t2");
        manager.close_tab(t2).expect("close t2");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t3));
        assert!(manager.tab_history(t2).is_none());

        // Close last tab t3 -> focus falls back to previous tab t1.
        manager.close_tab(t3).expect("close t3");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t1));

        // Close remaining tab t1 -> no active tab.
        manager.close_tab(t1).expect("close t1");
        assert_eq!(manager.active_tab(), None);
    }

    #[test]
    fn clear_history_scope_trims_per_tab_back_forward_stack() {
        let mut manager = InMemoryTabManager::new("session-hist-clear");
        let tab = manager.new_tab("https://example.org/a").expect("tab");
        manager
            .navigate_tab(tab, "https://example.org/b", "B")
            .expect("nav b");
        manager
            .navigate_tab(tab, "https://example.org/c", "C")
            .expect("nav c");
        assert!(manager.can_go_back(tab));

        let scope = ClearBrowsingDataScope {
            history: true,
            ..ClearBrowsingDataScope::default()
        };
        let _receipt = manager.clear_session_data(scope);
        assert!(!manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/c"
        );
    }
}
