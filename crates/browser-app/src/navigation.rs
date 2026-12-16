//! Tab lifecycle management and synchronized UI/orchestrator tab operations for [`BrowserApp`].

use browser_core::{CoreError, TabId, TabManager};
use web_engine::{EngineError, WebEngineBackend};

use crate::BrowserApp;

impl BrowserApp {
    /// Drives `self.orchestrator.engine_mut().navigate(url)` when `url` is non-empty and
    /// refreshes mounted viewport accessibility state so human navigation stays synchronized
    /// with the shared [`web_engine::PureRustWebEngine`].
    pub(crate) fn sync_engine_to_url(&mut self, url: &str) -> Result<(), EngineError> {
        if url.trim().is_empty() {
            return Ok(());
        }
        let result = self.orchestrator.engine_mut().navigate(url);
        if self.ui.viewport_accessibility().is_some() {
            self.sync_viewport_accessibility();
        }
        result
    }

    /// Validates `url` against the active [`browser_core::NavigationPolicy`], updates the
    /// specified tab's URL and navigation history via [`TabManager::navigate_tab`], and
    /// synchronizes the UI tab tree, active navigation state, and context panel.
    pub fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<String, CoreError> {
        let raw_url = url.into();
        let validated = self.config.navigation.validate_url(&raw_url)?.into_inner();
        self.tabs.navigate_tab(id, &validated)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(validated)
    }

    /// Opens a new tab in the shared session manager after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`], registering its isolated runtime context
    /// in [`agent_mcp::SharedStateOrchestrator`] and synchronizing the UI tab tree and URL bar.
    pub fn open_tab(&mut self, url: impl Into<String>) -> Result<TabId, CoreError> {
        let tab_id = self.tabs.create_tab(url)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(tab_id)
    }

    /// Opens a new child tab parented under `parent_id` after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`], registering its isolated runtime context
    /// in [`agent_mcp::SharedStateOrchestrator`] and synchronizing the UI tab tree and URL bar.
    pub fn open_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        let tab_id = self.tabs.create_child_tab(parent_id, url)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(tab_id)
    }

    /// Activates an existing tab by ID in both [`browser_core::InMemoryTabManager`] and
    /// [`agent_mcp::SharedStateOrchestrator`], navigates [`web_engine::PureRustWebEngine`] to the
    /// activated tab's URL, and synchronizes the UI tab tree and URL bar.
    pub fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let _ = self.activate_tab_with_engine_result(id)?;
        Ok(())
    }

    /// Activates an existing tab by ID and returns the engine navigation result so callers
    /// (such as FFI shells) can render a network-error fallback page when offline without
    /// triggering a duplicate network fetch.
    pub fn activate_tab_with_engine_result(
        &mut self,
        id: TabId,
    ) -> Result<Result<(), EngineError>, CoreError> {
        self.tabs.activate_tab(id)?;
        let _ = self.orchestrator.set_active_tab(id);
        let engine_result = if let Some(url) = self.tabs.get_tab(id).map(|tab| tab.url.clone()) {
            self.sync_engine_to_url(&url)
        } else {
            Ok(())
        };
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(engine_result)
    }

    /// Sets whether child tabs under `id` are expanded in the hierarchical tab tree
    /// and synchronizes the UI tab tree.
    pub fn set_tab_expanded(&mut self, id: TabId, expanded: bool) -> Result<(), CoreError> {
        self.tabs.set_tab_expanded(id, expanded)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(())
    }

    /// Closes a tab by ID, tears down its isolated runtime context in
    /// [`agent_mcp::SharedStateOrchestrator`], and synchronizes the UI tab tree and URL bar.
    pub fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.close_tab(id)?;
        let _ = self.orchestrator.close_tab(id);
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            let _ = self.orchestrator.set_active_tab(active_id);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(())
    }
}
