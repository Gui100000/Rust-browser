//! Tab lifecycle management and synchronized UI/orchestrator tab operations for [`BrowserApp`].

use browser_core::{CoreError, TabId, TabManager, redact_sensitive_text};
use web_engine::{EngineError, WebEngineBackend};

use crate::BrowserApp;

const BLANK_DOCUMENT_HTML: &str = "<html><head><title>Blank</title></head><body></body></html>";

pub(crate) fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn build_navigation_error_html(url: &str, reason: &str) -> String {
    let safe_url = escape_html_text(&redact_sensitive_text(url));
    let safe_reason = escape_html_text(&redact_sensitive_text(reason));
    format!(
        "<html><head><title>Unable to load page</title></head><body>\
         <main><h1>Unable to load page</h1>\
         <p>{safe_url}</p>\
         <p>{safe_reason}</p></main></body></html>"
    )
}

fn map_engine_error(err: &EngineError) -> CoreError {
    let redacted = redact_sensitive_text(&err.to_string());
    if err.is_policy_block() {
        CoreError::NavigationBlocked(redacted)
    } else {
        CoreError::NavigationFailed(redacted)
    }
}

impl BrowserApp {
    /// Drives `self.orchestrator.engine_mut().navigate(url)` when `url` is non-empty, returns
    /// the post-redirect `current_url()` on success, and maps engine failures to typed
    /// [`CoreError::NavigationBlocked`] (policy/SSRF/downgrade/adblock) or
    /// [`CoreError::NavigationFailed`] (transport/render) errors.
    ///
    /// On non-policy navigation failures, renders a clean, HTML-escaped plain-language error page
    /// in the viewport without spoofing the failed origin. Policy denials leave the viewport
    /// untouched.
    pub(crate) fn sync_engine_to_url(&mut self, url: &str) -> Result<String, CoreError> {
        if url.trim().is_empty() {
            return Ok(String::new());
        }
        match self.orchestrator.engine_mut().navigate(url) {
            Ok(()) => {
                let final_url = self.orchestrator.engine().current_url().to_owned();
                if self.ui.viewport_accessibility().is_some() {
                    self.sync_viewport_accessibility();
                }
                Ok(final_url)
            }
            Err(engine_err) => {
                let core_err = map_engine_error(&engine_err);
                if matches!(core_err, CoreError::NavigationFailed(_)) {
                    let error_html = build_navigation_error_html(url, &engine_err.to_string());
                    self.orchestrator
                        .engine_mut()
                        .load_html("about:error", &error_html);
                    if self.ui.viewport_accessibility().is_some() {
                        self.sync_viewport_accessibility();
                    }
                }
                Err(core_err)
            }
        }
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
        let final_url = self.sync_engine_to_url(&validated)?;
        let committed = if final_url.is_empty() {
            validated
        } else {
            final_url
        };
        self.open_tab_without_engine_sync(committed)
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
        let final_url = self.sync_engine_to_url(&validated)?;
        let committed = if final_url.is_empty() {
            validated
        } else {
            final_url
        };
        let tab_id = self.tabs.create_child_tab(parent_id, committed)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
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
        let final_url = match self.sync_engine_to_url(&url) {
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
            if url.trim().is_empty() {
                Ok(())
            } else {
                let result = self.orchestrator.engine_mut().navigate(&url);
                if result.is_ok() {
                    let final_url = self.orchestrator.engine().current_url().to_owned();
                    if !final_url.is_empty() && final_url != url {
                        let _ = self.tabs.update_tab_url(id, &final_url);
                    }
                }
                if self.ui.viewport_accessibility().is_some() {
                    self.sync_viewport_accessibility();
                }
                result
            }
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
    /// [`agent_mcp::SharedStateOrchestrator`], synchronizes [`web_engine::PureRustWebEngine`] to
    /// the newly active tab (or resets cleanly to `about:blank` when closing the last open tab),
    /// and synchronizes the UI tab tree and URL bar.
    pub fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.close_tab(id)?;
        let _ = self.orchestrator.close_tab(id);
        if let Some((active_id, url)) = self.tabs.active_tab().map(|tab| (tab.id, tab.url.clone()))
        {
            let _ = self.orchestrator.set_active_tab(active_id);
            if let Ok(final_url) = self.sync_engine_to_url(&url)
                && !final_url.is_empty()
                && final_url != url
            {
                let _ = self.tabs.update_tab_url(active_id, &final_url);
            }
        } else if self.sync_engine_to_url("about:blank").is_err() {
            self.orchestrator
                .engine_mut()
                .load_html("about:blank", BLANK_DOCUMENT_HTML);
            if self.ui.viewport_accessibility().is_some() {
                self.sync_viewport_accessibility();
            }
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(())
    }
}
