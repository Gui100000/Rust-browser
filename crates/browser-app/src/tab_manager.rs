//! Concrete [`TabManager`] backend wrapper for [`crate::BrowserApp`].
//!
//! Defaults to [`InMemoryTabManager`] across all targets and `--no-default-features` builds.
//! When compiled with the opt-in `persistence` feature, callers can attach a durable ACID
//! `browser_core::RedbTabManager` without changing existing [`TabManager`] call sites.

use browser_core::{
    ClearBrowsingDataScope, CoreError, ErasureReceipt, InMemoryTabManager, SessionId,
    TabHistorySnapshot, TabId, TabManager, TabState, TabSummary,
};

/// Concrete [`TabManager`] implementation owned by [`crate::BrowserApp`].
#[derive(Debug)]
pub enum BrowserTabManager {
    /// Ephemeral in-memory tab manager (default across Desktop, Android, and iOS).
    InMemory(InMemoryTabManager),
    /// Durable single-file ACID `redb` tab manager (requires opt-in `persistence` feature).
    #[cfg(feature = "persistence")]
    Redb(browser_core::RedbTabManager),
}

impl BrowserTabManager {
    /// Returns `true` when backed by a durable `browser_core::RedbTabManager`.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        match self {
            Self::InMemory(_) => false,
            #[cfg(feature = "persistence")]
            Self::Redb(_) => true,
        }
    }

    /// Returns the filesystem path of the backing `tabs.redb` store when persistent.
    #[cfg(feature = "persistence")]
    #[must_use]
    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Self::InMemory(_) => None,
            Self::Redb(mgr) => Some(mgr.path()),
        }
    }
}

impl TabManager for BrowserTabManager {
    fn session_id(&self) -> &SessionId {
        match self {
            Self::InMemory(mgr) => mgr.session_id(),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.session_id(),
        }
    }

    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.create_tab(initial_url),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.create_tab(initial_url),
        }
    }

    fn create_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.create_child_tab(parent_id, url),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.create_child_tab(parent_id, url),
        }
    }

    fn set_tab_expanded(&mut self, tab_id: TabId, expanded: bool) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.set_tab_expanded(tab_id, expanded),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.set_tab_expanded(tab_id, expanded),
        }
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.close_tab(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.close_tab(id),
        }
    }

    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.activate_tab(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.activate_tab(id),
        }
    }

    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.update_tab_url(id, url),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.update_tab_url(id, url),
        }
    }

    fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.navigate_tab(id, url),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.navigate_tab(id, url),
        }
    }

    fn go_back(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.go_back(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.go_back(id),
        }
    }

    fn go_forward(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.go_forward(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.go_forward(id),
        }
    }

    fn can_go_back(&self, id: TabId) -> bool {
        match self {
            Self::InMemory(mgr) => mgr.can_go_back(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.can_go_back(id),
        }
    }

    fn can_go_forward(&self, id: TabId) -> bool {
        match self {
            Self::InMemory(mgr) => mgr.can_go_forward(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.can_go_forward(id),
        }
    }

    fn tab_history_snapshot(&self, id: TabId) -> Option<TabHistorySnapshot> {
        match self {
            Self::InMemory(mgr) => mgr.tab_history_snapshot(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.tab_history_snapshot(id),
        }
    }

    fn set_tab_loading(&mut self, id: TabId, loading: bool) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.set_tab_loading(id, loading),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.set_tab_loading(id, loading),
        }
    }

    fn is_tab_loading(&self, id: TabId) -> bool {
        match self {
            Self::InMemory(mgr) => mgr.is_tab_loading(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.is_tab_loading(id),
        }
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.set_tab_state(id, state),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.set_tab_state(id, state),
        }
    }

    fn get_tab(&self, id: TabId) -> Option<&TabSummary> {
        match self {
            Self::InMemory(mgr) => mgr.get_tab(id),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.get_tab(id),
        }
    }

    fn active_tab(&self) -> Option<&TabSummary> {
        match self {
            Self::InMemory(mgr) => mgr.active_tab(),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.active_tab(),
        }
    }

    fn list_tabs(&self) -> Vec<TabSummary> {
        match self {
            Self::InMemory(mgr) => mgr.list_tabs(),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.list_tabs(),
        }
    }

    fn try_rotate_session(&mut self) -> Result<SessionId, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.try_rotate_session(),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.try_rotate_session(),
        }
    }

    fn rotate_session(&mut self) -> SessionId {
        match self {
            Self::InMemory(mgr) => mgr.rotate_session(),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.rotate_session(),
        }
    }

    fn try_clear_session_data(
        &mut self,
        scope: ClearBrowsingDataScope,
    ) -> Result<ErasureReceipt, CoreError> {
        match self {
            Self::InMemory(mgr) => mgr.try_clear_session_data(scope),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.try_clear_session_data(scope),
        }
    }

    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        match self {
            Self::InMemory(mgr) => mgr.clear_session_data(scope),
            #[cfg(feature = "persistence")]
            Self::Redb(mgr) => mgr.clear_session_data(scope),
        }
    }
}
