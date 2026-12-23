//! Tab creation, activation, hierarchy expansion, URL synchronization, and close lifecycle
//! operations for [`BrowserApp`].

use browser_core::{CoreError, TabId, TabManager, redact_sensitive_text};
use web_engine::{EngineError, WebEngineBackend};

use crate::BrowserApp;

const BLANK_DOCUMENT_HTML: &str = "<html><head><title>Blank</title></head><body></body></html>";

impl BrowserApp {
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

    /// Validates `url` against the active [`browser_core::NavigationPolicy`], updates `id`'s
    /// committed URL without appending a duplicate history entry, and synchronizes the UI shell.
    pub fn update_tab_url_and_sync(
        &mut self,
        id: TabId,
        url: impl Into<String>,
    ) -> Result<String, CoreError> {
        let raw_url = url.into();
        let validated = self.config.navigation.validate_url(&raw_url)?.into_inner();
        self.tabs.update_tab_url(id, &validated)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(validated)
    }

    /// Creates a new tab, registers and activates it in [`agent_mcp::SharedStateOrchestrator`],
    /// and synchronizes the UI shell without triggering a separate engine navigation.
    ///
    /// Intended for callers (such as `browser-app-ffi`) that drive navigation through
    /// [`agent_mcp::SharedStateOrchestrator::navigate_human`] and roll back on policy blocks.
    pub fn open_tab_without_engine_sync(
        &mut self,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        let tab_id = self.tabs.create_tab(url)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(tab_id)
    }

    /// Opens a new tab in the shared session manager after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`] and navigating
    /// [`web_engine::PureRustWebEngine`], committing the post-redirect `final_url`, registering
    /// its isolated runtime context in [`agent_mcp::SharedStateOrchestrator`], and synchronizing
    /// the UI tab tree and URL bar.
    pub fn open_tab(&mut self, url: impl Into<String>) -> Result<TabId, CoreError> {
        let raw_url = url.into();
        let validated = self.config.navigation.validate_url(&raw_url)?.into_inner();
        let previous_active = self.tabs.active_tab().map(|tab| tab.id);
        let tab_id = self.open_tab_without_engine_sync(&validated)?;
        let final_url = match self.sync_engine_to_url_for_tab(Some(tab_id), &validated) {
            Ok(final_url) => final_url,
            Err(err) => {
                let human_pid = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|tab| tab.storage_partition.0.clone());
                let agent_pid = self
                    .orchestrator
                    .tab_context_registry()
                    .get_tab_context(tab_id)
                    .ok()
                    .flatten()
                    .map(|ctx| ctx.agent_profile().oauth_cookie_partition_id.clone());
                let _ = self.tabs.close_tab(tab_id);
                let _ = self.orchestrator.close_tab(tab_id);
                self.clear_tab_cookie_partitions(
                    tab_id,
                    human_pid.as_deref(),
                    agent_pid.as_deref(),
                );
                if let Some(prev) = previous_active {
                    let _ = self.tabs.activate_tab(prev);
                    let _ = self.orchestrator.set_active_tab(prev);
                }
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                self.sync_active_tab_context_panel();
                self.sync_compatibility_notices();
                return Err(err);
            }
        };
        if !final_url.is_empty() && final_url != validated {
            let _ = self.tabs.update_tab_url(tab_id, &final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_viewport_accessibility_if_needed();
        self.sync_compatibility_notices();
        Ok(tab_id)
    }

    /// Opens a new child tab parented under `parent_id` after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`] and navigating
    /// [`web_engine::PureRustWebEngine`], committing the post-redirect `final_url`, registering
    /// its isolated runtime context in [`agent_mcp::SharedStateOrchestrator`], and synchronizing
    /// the UI tab tree and URL bar.
    pub fn open_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if self.tabs.get_tab(parent_id).is_none() {
            return Err(CoreError::TabNotFound(parent_id));
        }
        let raw_url = url.into();
        let validated = self.config.navigation.validate_url(&raw_url)?.into_inner();
        let previous_active = self.tabs.active_tab().map(|tab| tab.id);
        let tab_id = self.tabs.create_child_tab(parent_id, &validated)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        let final_url = match self.sync_engine_to_url_for_tab(Some(tab_id), &validated) {
            Ok(final_url) => final_url,
            Err(err) => {
                let human_pid = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|tab| tab.storage_partition.0.clone());
                let agent_pid = self
                    .orchestrator
                    .tab_context_registry()
                    .get_tab_context(tab_id)
                    .ok()
                    .flatten()
                    .map(|ctx| ctx.agent_profile().oauth_cookie_partition_id.clone());
                let _ = self.tabs.close_tab(tab_id);
                let _ = self.orchestrator.close_tab(tab_id);
                self.clear_tab_cookie_partitions(
                    tab_id,
                    human_pid.as_deref(),
                    agent_pid.as_deref(),
                );
                if let Some(prev) = previous_active {
                    let _ = self.tabs.activate_tab(prev);
                    let _ = self.orchestrator.set_active_tab(prev);
                }
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                self.sync_active_tab_context_panel();
                self.sync_compatibility_notices();
                return Err(err);
            }
        };
        if !final_url.is_empty() && final_url != validated {
            let _ = self.tabs.update_tab_url(tab_id, &final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_viewport_accessibility_if_needed();
        self.sync_compatibility_notices();
        Ok(tab_id)
    }

    /// Activates an existing tab by ID in both [`browser_core::InMemoryTabManager`] and
    /// [`agent_mcp::SharedStateOrchestrator`] only after [`web_engine::PureRustWebEngine`]
    /// navigates to the tab's URL, updating the tab to the post-redirect `final_url` and
    /// synchronizing the UI tab tree and URL bar.
    pub fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let url = self
            .tabs
            .get_tab(id)
            .map(|tab| tab.url.clone())
            .ok_or(CoreError::TabNotFound(id))?;
        let _ = self.tabs.set_tab_loading(id, true);
        let nav_result = self.sync_engine_to_url_for_tab(Some(id), &url);
        let _ = self.tabs.set_tab_loading(id, false);
        let final_url = match nav_result {
            Ok(final_url) => final_url,
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                return Err(err);
            }
        };
        self.tabs.activate_tab(id)?;
        let _ = self.orchestrator.set_active_tab(id);
        if !final_url.is_empty() && final_url != url {
            let _ = self.tabs.update_tab_url(id, &final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_viewport_accessibility_if_needed();
        self.sync_compatibility_notices();
        self.refresh_find_in_page_after_page_change();
        Ok(())
    }

    /// Navigates [`agent_mcp::SharedStateOrchestrator::navigate_human`] before activating `id`
    /// and returns the engine navigation result so callers (such as FFI shells) can render a
    /// network-error fallback page when offline without triggering a duplicate network fetch.
    ///
    /// If navigation fails with a policy block (`err.is_policy_block()`), the active tab in
    /// [`browser_core::InMemoryTabManager`], [`agent_mcp::SharedStateOrchestrator`], and the UI
    /// URL bar remains on the previously active tab.
    pub fn activate_tab_with_engine_result(
        &mut self,
        id: TabId,
    ) -> Result<Result<(), EngineError>, CoreError> {
        let url = self
            .tabs
            .get_tab(id)
            .map(|tab| tab.url.clone())
            .ok_or(CoreError::TabNotFound(id))?;
        let nav_outcome: Result<Option<String>, EngineError> = if url.trim().is_empty() {
            Ok(None)
        } else {
            let partition = self.human_cookie_partition_for_tab(Some(id));
            self.orchestrator
                .engine_mut()
                .set_cookie_partition(partition);
            let nav_res = self.orchestrator.navigate_human(&url, Some(id));
            self.orchestrator.engine_mut().set_cookie_partition(None);
            match nav_res {
                Ok(final_url) => Ok(Some(final_url)),
                Err(agent_mcp::AgentError::Engine(err)) => Err(err),
                Err(agent_mcp::AgentError::NavigationBlocked(reason)) => {
                    Err(EngineError::NavigationFailed {
                        url: "<redacted>".to_owned(),
                        reason: redact_sensitive_text(&reason),
                    })
                }
                Err(agent_mcp::AgentError::Core(err)) => return Err(err),
                Err(other) => Err(EngineError::NavigationFailed {
                    url: redact_sensitive_text(&url),
                    reason: redact_sensitive_text(&other.to_string()),
                }),
            }
        };
        let final_url = match nav_outcome {
            Ok(final_url) => final_url,
            Err(err) => {
                if err.is_policy_block() {
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                    self.sync_active_tab_navigation_state();
                    return Ok(Err(err));
                }
                self.tabs.activate_tab(id)?;
                let _ = self.orchestrator.set_active_tab(id);
                self.orchestrator.engine_mut().set_viewport_zoom(1.0);
                self.sync_viewport_accessibility_if_needed();
                self.sync_compatibility_notices();
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                self.sync_active_tab_context_panel();
                return Ok(Err(err));
            }
        };
        self.tabs.activate_tab(id)?;
        let _ = self.orchestrator.set_active_tab(id);
        self.orchestrator.engine_mut().set_viewport_zoom(1.0);
        if let Some(final_url) = final_url
            && !final_url.is_empty()
            && final_url != url
        {
            let _ = self.tabs.update_tab_url(id, &final_url);
        }
        self.sync_viewport_accessibility_if_needed();
        self.sync_compatibility_notices();
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(Ok(()))
    }

    /// Sets whether child tabs under `id` are expanded in the hierarchical tab tree
    /// and synchronizes the UI tab tree.
    pub fn set_tab_expanded(&mut self, id: TabId, expanded: bool) -> Result<(), CoreError> {
        self.tabs.set_tab_expanded(id, expanded)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(())
    }

    /// Closes a tab by ID, tears down its isolated runtime context in
    /// [`agent_mcp::SharedStateOrchestrator`], updates the UI tab strip immediately, resets
    /// cleanly to `about:blank` when closing the last open tab, and returns
    /// `Ok(Some((fallback_tab_id, url)))` only when the active tab changed to another tab that
    /// still needs its web engine synchronized.
    pub(crate) fn close_tab_deferring_network_sync(
        &mut self,
        id: TabId,
    ) -> Result<Option<(TabId, String)>, CoreError> {
        let previous_active = self.tabs.active_tab().map(|tab| tab.id);
        let human_pid = self
            .tabs
            .get_tab(id)
            .map(|tab| tab.storage_partition.0.clone());
        let agent_pid = self
            .orchestrator
            .tab_context_registry()
            .get_tab_context(id)
            .ok()
            .flatten()
            .map(|ctx| ctx.agent_profile().oauth_cookie_partition_id.clone());
        self.tabs.close_tab(id)?;
        let _ = self.orchestrator.close_tab(id);
        self.clear_tab_cookie_partitions(id, human_pid.as_deref(), agent_pid.as_deref());
        let pending_sync = if let Some((active_id, url)) =
            self.tabs.active_tab().map(|tab| (tab.id, tab.url.clone()))
        {
            let _ = self.orchestrator.set_active_tab(active_id);
            (previous_active != Some(active_id)).then_some((active_id, url))
        } else {
            if self.sync_engine_to_url("about:blank").is_err() {
                self.orchestrator
                    .engine_mut()
                    .load_html("about:blank", BLANK_DOCUMENT_HTML);
            }
            self.sync_viewport_accessibility_if_needed();
            self.sync_compatibility_notices();
            None
        };
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(pending_sync)
    }

    /// Synchronizes [`web_engine::PureRustWebEngine`] locally for a fallback tab selected after
    /// closing the previously active tab, updating the tab URL on redirect and refreshing the
    /// viewport accessibility tree and UI shell state.
    pub(crate) fn sync_closed_tab_fallback_locally(&mut self, active_id: TabId, url: &str) {
        if let Ok(final_url) = self.sync_engine_to_url_for_tab(Some(active_id), url)
            && !final_url.is_empty()
            && final_url != url
        {
            let _ = self.tabs.update_tab_url(active_id, &final_url);
        }
        self.sync_viewport_accessibility_if_needed();
        self.sync_compatibility_notices();
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
    }

    /// Closes a tab by ID, tears down its isolated runtime context in
    /// [`agent_mcp::SharedStateOrchestrator`], synchronizes [`web_engine::PureRustWebEngine`] to
    /// the newly active tab (or resets cleanly to `about:blank` when closing the last open tab),
    /// and synchronizes the UI tab tree and URL bar.
    pub fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        if let Some((active_id, url)) = self.close_tab_deferring_network_sync(id)? {
            self.sync_closed_tab_fallback_locally(active_id, &url);
        }
        self.sync_compatibility_notices();
        Ok(())
    }
}
