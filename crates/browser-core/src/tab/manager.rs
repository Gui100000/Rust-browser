//! Platform-agnostic [`TabManager`] trait definition and default lifecycle helpers.

use crate::error::CoreError;

use super::types::{
    ClearBrowsingDataScope, ErasureReceipt, SessionId, TabHistoryEntry, TabHistorySnapshot, TabId,
    TabState, TabSummary,
};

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
    /// active [`crate::url_policy::NavigationPolicy`], clearing forward history entries, and
    /// appending to the bounded per-tab history stack.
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
