//! Platform-agnostic tab, session, and per-tab storage partition management.
//!
//! Provides the [`TabManager`] trait and pure in-memory [`InMemoryTabManager`] implementation
//! enforcing [`NavigationPolicy`] validation on every tab creation and URL update.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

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

/// Platform-agnostic tab and session manager abstraction.
pub trait TabManager: Send + Sync {
    /// Returns the identifier of the shared session managed by this instance.
    fn session_id(&self) -> &SessionId;

    /// Creates a new top-level tab at `initial_url`, activates it, and returns its [`TabId`].
    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError>;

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

    /// Navigates the tab identified by `id` to `url`, validating the target against the
    /// active [`NavigationPolicy`], clearing forward history entries, and appending to the
    /// bounded per-tab history stack.
    ///
    /// Default implementation delegates to [`Self::update_tab_url`] for backwards compatibility
    /// with external [`TabManager`] implementations.
    fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        self.update_tab_url(id, url)
    }

    /// Moves the tab identified by `id` one step backward in its navigation history stack.
    ///
    /// Returns `Ok(Some(url))` with the newly active URL when backward navigation succeeds,
    /// `Ok(None)` when already at the oldest entry, or `Err(CoreError::TabNotFound)` if the
    /// tab does not exist.
    fn go_back(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if self.get_tab(id).is_none() {
            return Err(CoreError::TabNotFound(id));
        }
        Ok(None)
    }

    /// Moves the tab identified by `id` one step forward in its navigation history stack.
    ///
    /// Returns `Ok(Some(url))` with the newly active URL when forward navigation succeeds,
    /// `Ok(None)` when already at the newest entry, or `Err(CoreError::TabNotFound)` if the
    /// tab does not exist.
    fn go_forward(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if self.get_tab(id).is_none() {
            return Err(CoreError::TabNotFound(id));
        }
        Ok(None)
    }

    /// Returns `true` if the tab identified by `id` can navigate backward.
    fn can_go_back(&self, _id: TabId) -> bool {
        false
    }

    /// Returns `true` if the tab identified by `id` can navigate forward.
    fn can_go_forward(&self, _id: TabId) -> bool {
        false
    }

    /// Returns a point-in-time [`TabHistorySnapshot`] for the tab identified by `id`, if it exists.
    fn tab_history_snapshot(&self, id: TabId) -> Option<TabHistorySnapshot> {
        let tab = self.get_tab(id)?;
        Some(TabHistorySnapshot {
            entries: vec![TabHistoryEntry {
                url: tab.url.clone(),
                title: tab.title.clone(),
                visited_at_ms: 0,
            }],
            current_index: 0,
            can_go_back: false,
            can_go_forward: false,
        })
    }

    /// Updates whether the tab identified by `id` is currently loading.
    ///
    /// Setting `loading = true` transitions the tab to [`TabState::Loading`]. Setting
    /// `loading = false` transitions a [`TabState::Loading`] tab back to [`TabState::Ready`]
    /// without overwriting non-loading states such as [`TabState::WaitingForHuman`] or
    /// [`TabState::Error`].
    fn set_tab_loading(&mut self, id: TabId, loading: bool) -> Result<(), CoreError> {
        let current_state = self
            .get_tab(id)
            .ok_or(CoreError::TabNotFound(id))?
            .state
            .clone();
        if loading {
            self.set_tab_state(id, TabState::Loading)
        } else if current_state == TabState::Loading {
            self.set_tab_state(id, TabState::Ready)
        } else {
            Ok(())
        }
    }

    /// Returns `true` if the tab identified by `id` exists and is currently in [`TabState::Loading`].
    fn is_tab_loading(&self, id: TabId) -> bool {
        self.get_tab(id)
            .is_some_and(|tab| tab.state == TabState::Loading)
    }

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

    /// Fallibly rotates the active shared [`SessionId`] and returns the newly assigned identifier.
    ///
    /// Persistent backends return `Err(CoreError)` on storage failure without mutating in-memory
    /// session state. Default implementation delegates to [`Self::rotate_session`] for backwards
    /// compatibility with downstream [`TabManager`] implementations.
    fn try_rotate_session(&mut self) -> Result<SessionId, CoreError> {
        Ok(self.rotate_session())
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

    /// Fallibly erases session data according to `scope` and returns a deterministic
    /// [`ErasureReceipt`].
    ///
    /// Persistent backends return `Err(CoreError)` on storage failure without mutating in-memory
    /// tabs, history, or session state. Default implementation delegates to
    /// [`Self::clear_session_data`] for backwards compatibility with downstream [`TabManager`]
    /// implementations.
    fn try_clear_session_data(
        &mut self,
        scope: ClearBrowsingDataScope,
    ) -> Result<ErasureReceipt, CoreError> {
        Ok(self.clear_session_data(scope))
    }
}

#[derive(Debug, Clone)]
struct TabHistoryStack {
    entries: VecDeque<TabHistoryEntry>,
    current_index: usize,
}

impl TabHistoryStack {
    fn new(url: String, title: String) -> Self {
        let mut entries = VecDeque::with_capacity(8);
        entries.push_back(TabHistoryEntry {
            url,
            title,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        Self {
            entries,
            current_index: 0,
        }
    }

    fn navigate(&mut self, url: String, max_entries: usize) {
        let cap = max_entries.max(1);
        // Clear any forward history entries beyond the current cursor.
        self.entries.truncate(self.current_index.saturating_add(1));
        self.entries.push_back(TabHistoryEntry {
            title: url.clone(),
            url,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        while self.entries.len() > cap {
            self.entries.pop_front();
        }
        self.current_index = self.entries.len().saturating_sub(1);
    }

    fn can_go_back(&self) -> bool {
        self.current_index > 0
    }

    fn can_go_forward(&self) -> bool {
        self.current_index.saturating_add(1) < self.entries.len()
    }

    fn go_back(&mut self) -> Option<String> {
        if !self.can_go_back() {
            return None;
        }
        self.current_index -= 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    fn go_forward(&mut self) -> Option<String> {
        if !self.can_go_forward() {
            return None;
        }
        self.current_index += 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    fn snapshot(&self) -> TabHistorySnapshot {
        TabHistorySnapshot {
            entries: self.entries.iter().cloned().collect(),
            current_index: self.current_index,
            can_go_back: self.can_go_back(),
            can_go_forward: self.can_go_forward(),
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
    history: BTreeMap<TabId, TabHistoryStack>,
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
            history: BTreeMap::new(),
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

    /// Configures the maximum number of history entries retained per tab (clamped to at least 1).
    #[must_use]
    pub fn with_max_history_per_tab(mut self, max_entries: usize) -> Self {
        self.max_history_per_tab = max_entries.max(1);
        self
    }

    /// Returns the configured per-tab navigation history capacity.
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
        self.history
            .insert(id, TabHistoryStack::new(url.clone(), url));
        self.tabs.insert(id, summary);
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
        self.history.remove(&id);
        for tab in self.tabs.values_mut() {
            if tab.parent_id == Some(id) {
                tab.parent_id = removed.parent_id;
            }
        }
        if self.active_tab_id == Some(id) {
            self.active_tab_id = self.tabs.keys().next().copied();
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
        let url = validated.into_inner();
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        if tab.title == tab.url {
            tab.title = url.clone();
        }
        tab.url = url.clone();
        if let Some(stack) = self.history.get_mut(&id)
            && let Some(entry) = stack.entries.get_mut(stack.current_index)
        {
            entry.url = url;
        }
        Ok(())
    }

    fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        if tab.title == tab.url {
            tab.title = url.clone();
        }
        tab.url = url.clone();
        let max_entries = self.max_history_per_tab;
        self.history
            .entry(id)
            .and_modify(|stack| stack.navigate(url.clone(), max_entries))
            .or_insert_with(|| TabHistoryStack::new(url.clone(), url));
        Ok(())
    }

    fn go_back(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let Some(url) = self.history.get_mut(&id).and_then(TabHistoryStack::go_back) else {
            return Ok(None);
        };
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.url = url.clone();
        }
        Ok(Some(url))
    }

    fn go_forward(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let Some(url) = self
            .history
            .get_mut(&id)
            .and_then(TabHistoryStack::go_forward)
        else {
            return Ok(None);
        };
        if let Some(tab) = self.tabs.get_mut(&id) {
            tab.url = url.clone();
        }
        Ok(Some(url))
    }

    fn can_go_back(&self, id: TabId) -> bool {
        self.history
            .get(&id)
            .is_some_and(TabHistoryStack::can_go_back)
    }

    fn can_go_forward(&self, id: TabId) -> bool {
        self.history
            .get(&id)
            .is_some_and(TabHistoryStack::can_go_forward)
    }

    fn tab_history_snapshot(&self, id: TabId) -> Option<TabHistorySnapshot> {
        self.history.get(&id).map(TabHistoryStack::snapshot)
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        tab.state = state;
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

    fn try_rotate_session(&mut self) -> Result<SessionId, CoreError> {
        self.session_generation = self.session_generation.saturating_add(1);
        self.session_id = SessionId(format!(
            "{}-r{}",
            self.base_session_id, self.session_generation
        ));
        Ok(self.session_id.clone())
    }

    fn rotate_session(&mut self) -> SessionId {
        self.try_rotate_session()
            .unwrap_or_else(|_| self.session_id.clone())
    }

    fn try_clear_session_data(
        &mut self,
        scope: ClearBrowsingDataScope,
    ) -> Result<ErasureReceipt, CoreError> {
        let tabs_closed = if scope.open_tabs {
            let closed = self.tabs.len();
            self.tabs.clear();
            self.history.clear();
            self.active_tab_id = None;
            closed
        } else {
            if scope.history {
                for (id, tab) in &self.tabs {
                    self.history.insert(
                        *id,
                        TabHistoryStack::new(tab.url.clone(), tab.title.clone()),
                    );
                }
            }
            0
        };

        let (session_rotated, new_session_id) = if scope.requires_session_rotation() {
            (true, Some(self.try_rotate_session()?))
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

        Ok(ErasureReceipt {
            cleared_scope: scope,
            tabs_closed,
            partitions_reset,
            session_rotated,
            new_session_id,
        })
    }

    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        self.try_clear_session_data(scope)
            .unwrap_or_else(|_| ErasureReceipt::zeroed(scope))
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
    fn navigate_tab_back_forward_and_branching_clears_forward_stack() {
        let mut manager = InMemoryTabManager::new("session-nav");
        let tab = manager
            .create_tab("https://example.org/a")
            .expect("tab created");

        assert!(!manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));
        assert_eq!(manager.go_back(tab).expect("go_back at start"), None);
        assert_eq!(manager.go_forward(tab).expect("go_forward at end"), None);

        manager
            .navigate_tab(tab, "https://example.org/b")
            .expect("navigate to b");
        manager
            .navigate_tab(tab, "https://example.org/c")
            .expect("navigate to c");

        assert!(manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/c"
        );

        assert_eq!(
            manager.go_back(tab).expect("go_back to b"),
            Some("https://example.org/b".to_owned())
        );
        assert!(manager.can_go_back(tab));
        assert!(manager.can_go_forward(tab));
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/b"
        );

        assert_eq!(
            manager.go_back(tab).expect("go_back to a"),
            Some("https://example.org/a".to_owned())
        );
        assert!(!manager.can_go_back(tab));
        assert!(manager.can_go_forward(tab));

        assert_eq!(
            manager.go_forward(tab).expect("go_forward to b"),
            Some("https://example.org/b".to_owned())
        );

        // Branching from 'b' to 'd' must discard 'c' from the forward stack.
        manager
            .navigate_tab(tab, "https://example.org/d")
            .expect("branch to d");
        assert!(manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));

        let snap = manager
            .tab_history_snapshot(tab)
            .expect("history snapshot exists");
        let urls: Vec<&str> = snap.entries.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.org/a",
                "https://example.org/b",
                "https://example.org/d",
            ]
        );
        assert_eq!(snap.current_index, 2);
        assert!(snap.can_go_back);
        assert!(!snap.can_go_forward);
    }

    #[test]
    fn navigate_tab_enforces_bounded_history_cap_eviction() {
        let mut manager = InMemoryTabManager::new("session-cap").with_max_history_per_tab(3);
        assert_eq!(manager.max_history_per_tab(), 3);

        let tab = manager
            .create_tab("https://example.org/1")
            .expect("tab created");
        manager
            .navigate_tab(tab, "https://example.org/2")
            .expect("nav 2");
        manager
            .navigate_tab(tab, "https://example.org/3")
            .expect("nav 3");
        manager
            .navigate_tab(tab, "https://example.org/4")
            .expect("nav 4");

        let snap = manager.tab_history_snapshot(tab).expect("snapshot");
        let urls: Vec<&str> = snap.entries.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.org/2",
                "https://example.org/3",
                "https://example.org/4",
            ]
        );
        assert_eq!(snap.current_index, 2);
        assert!(snap.can_go_back);
        assert!(!snap.can_go_forward);
    }

    #[test]
    fn navigate_tab_rejects_ssrf_and_invalid_urls_without_mutating_history() {
        let mut manager = InMemoryTabManager::new("session-nav-ssrf");
        let tab = manager
            .create_tab("https://example.org/start")
            .expect("tab created");
        manager
            .navigate_tab(tab, "https://example.org/next")
            .expect("nav next");
        manager.go_back(tab).expect("back to start");
        assert!(manager.can_go_forward(tab));

        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "http://[::1]/secret",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "",
        ] {
            assert!(
                matches!(
                    manager.navigate_tab(tab, bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "navigate_tab must reject '{bad_url}'"
            );
        }

        // Neither the active URL nor the forward history entry should have been mutated.
        assert_eq!(
            manager.get_tab(tab).expect("tab exists").url,
            "https://example.org/start"
        );
        assert!(manager.can_go_forward(tab));
        assert_eq!(
            manager.go_forward(tab).expect("forward preserved"),
            Some("https://example.org/next".to_owned())
        );
    }

    #[test]
    fn loading_state_helpers_and_missing_tab_errors() {
        let mut manager = InMemoryTabManager::new("session-load");
        let missing = TabId(404);

        assert!(!manager.can_go_back(missing));
        assert!(!manager.can_go_forward(missing));
        assert!(!manager.is_tab_loading(missing));
        assert!(manager.tab_history_snapshot(missing).is_none());
        assert_eq!(
            manager.go_back(missing),
            Err(CoreError::TabNotFound(missing))
        );
        assert_eq!(
            manager.go_forward(missing),
            Err(CoreError::TabNotFound(missing))
        );
        assert_eq!(
            manager.set_tab_loading(missing, true),
            Err(CoreError::TabNotFound(missing))
        );

        let tab = manager
            .create_tab("https://example.org")
            .expect("tab created");
        assert!(!manager.is_tab_loading(tab));

        manager.set_tab_loading(tab, true).expect("set loading");
        assert!(manager.is_tab_loading(tab));
        assert_eq!(manager.get_tab(tab).expect("tab").state, TabState::Loading);

        manager.set_tab_loading(tab, false).expect("clear loading");
        assert!(!manager.is_tab_loading(tab));
        assert_eq!(manager.get_tab(tab).expect("tab").state, TabState::Ready);

        // Clearing loading must not overwrite WaitingForHuman.
        manager
            .set_tab_state(tab, TabState::WaitingForHuman)
            .expect("waiting for human");
        manager.set_tab_loading(tab, false).expect("no-op");
        assert_eq!(
            manager.get_tab(tab).expect("tab").state,
            TabState::WaitingForHuman
        );
    }

    #[test]
    fn clear_history_scope_erases_per_tab_back_forward_stack() {
        let mut manager = InMemoryTabManager::new("session-erase-hist");
        let tab = manager
            .create_tab("https://example.org/1")
            .expect("tab created");
        manager
            .navigate_tab(tab, "https://example.org/2")
            .expect("nav 2");
        assert!(manager.can_go_back(tab));

        let scope = ClearBrowsingDataScope {
            history: true,
            ..ClearBrowsingDataScope::default()
        };
        manager.clear_session_data(scope);

        assert!(!manager.can_go_back(tab));
        assert!(!manager.can_go_forward(tab));
        let snap = manager.tab_history_snapshot(tab).expect("snapshot");
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].url, "https://example.org/2");
    }
}
