//! Tab lifecycle management and synchronized UI/orchestrator tab operations for [`BrowserApp`].

use browser_core::{CoreError, TabId, TabManager};

use crate::BrowserApp;

impl BrowserApp {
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
    /// [`agent_mcp::SharedStateOrchestrator`], then synchronizes the UI tab tree and URL bar.
    pub fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.activate_tab(id)?;
        let _ = self.orchestrator.set_active_tab(id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(())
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
