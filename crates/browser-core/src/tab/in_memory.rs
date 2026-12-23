//! Pure in-memory [`TabManager`] implementation enforcing [`NavigationPolicy`].

use std::collections::BTreeMap;

use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

use super::history::TabHistoryStack;
use super::manager::TabManager;
use super::types::{
    ClearBrowsingDataScope, DEFAULT_MAX_TAB_HISTORY_ENTRIES, ErasureReceipt, SessionId,
    StoragePartitionId, TabHistorySnapshot, TabId, TabState, TabSummary,
};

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
        if let Some(stack) = self.history.get_mut(&id) {
            stack.replace_current_url(url);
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
