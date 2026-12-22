//! Tab lifecycle management and synchronized UI/orchestrator tab operations for [`BrowserApp`].

use browser_core::{CoreError, ExecutionMode, TabId, TabManager, redact_sensitive_text};
use web_engine::net::CookiePartitionKey;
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

fn classify_navigation_failure_explanation(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("dns") || lower.contains("resolution") || lower.contains("resolve") {
        "The site's address could not be found."
    } else if lower.contains("tls") || lower.contains("certificate") || lower.contains("handshake")
    {
        if lower.contains("web-engine/net") || lower.contains("feature") {
            "Secure network requests are unavailable in this build."
        } else {
            "A secure connection to this site could not be established."
        }
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "The site took too long to respond."
    } else if lower.contains("redirect loop")
        || lower.contains("too many redirects")
        || lower.contains("invalid redirect")
    {
        "The site redirected too many times and could not be loaded."
    } else if lower.contains("exceeded limit")
        || lower.contains("too large")
        || lower.contains("header limit")
    {
        "The page response was too large to display safely."
    } else if lower.contains("decompression") || lower.contains("protocol error") {
        "The site sent a response that could not be read."
    } else if lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("network i/o")
        || lower.contains("unreachable")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
    {
        "The connection to the site was interrupted or refused."
    } else {
        "The page could not be reached right now."
    }
}

/// Builds a sanitized, plain-language HTML document for `about:error` navigation failures.
///
/// Redacts sensitive URL/reason fragments and HTML-escapes all dynamic text so credentials,
/// raw engine prefixes, and untrusted markup never leak into the rendered error page.
#[must_use]
pub fn build_navigation_error_html(url: &str, reason: &str) -> String {
    let safe_url = escape_html_text(&redact_sensitive_text(url));
    let redacted_reason = redact_sensitive_text(reason);
    let safe_explanation =
        escape_html_text(classify_navigation_failure_explanation(&redacted_reason));
    format!(
        "<html><head><title>Unable to load page</title></head><body>\
         <main><h1>Unable to load page</h1>\
         <p>{safe_explanation}</p>\
         <p>{safe_url}</p>\
         <p>Check your internet connection and web address, then select Reload to try again.</p>\
         </main></body></html>"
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

fn map_agent_error(agent_err: &agent_mcp::AgentError) -> (CoreError, String) {
    match agent_err {
        agent_mcp::AgentError::Engine(engine_err) => {
            (map_engine_error(engine_err), engine_err.to_string())
        }
        agent_mcp::AgentError::Core(core_err) => (core_err.clone(), core_err.to_string()),
        agent_mcp::AgentError::NavigationBlocked(reason) => (
            CoreError::NavigationBlocked(redact_sensitive_text(reason)),
            reason.clone(),
        ),
        other => (
            CoreError::NavigationFailed(redact_sensitive_text(&other.to_string())),
            other.to_string(),
        ),
    }
}

impl BrowserApp {
    fn should_sync_viewport_accessibility(&self) -> bool {
        self.config.execution_mode == ExecutionMode::Gui
            || self.ui.viewport_accessibility().is_some()
    }

    pub(crate) fn sync_viewport_accessibility_if_needed(&mut self) -> bool {
        if !self.should_sync_viewport_accessibility() {
            return false;
        }
        if self.ui.viewport_accessibility().is_some()
            && self.viewport_accessibility_fingerprint.as_ref()
                == Some(&self.compute_viewport_accessibility_fingerprint())
        {
            return false;
        }
        self.sync_viewport_accessibility();
        true
    }

    pub(crate) fn human_cookie_partition_for_tab(
        &self,
        tab_id: Option<TabId>,
    ) -> Option<CookiePartitionKey> {
        let resolved_id = tab_id.or_else(|| self.tabs.active_tab().map(|tab| tab.id))?;
        self.tabs
            .get_tab(resolved_id)
            .map(|tab| CookiePartitionKey::new(tab.storage_partition.0.clone()))
    }

    fn clear_tab_cookie_partitions(
        &self,
        tab_id: TabId,
        human_partition_id: Option<&str>,
        agent_partition_id: Option<&str>,
    ) {
        if let Some(pid) = human_partition_id {
            let _ = self.cookie_jar.clear_partition(pid);
        }
        if let Some(pid) = agent_partition_id {
            let _ = self.cookie_jar.clear_partition(pid);
        } else {
            let _ = self
                .cookie_jar
                .clear_partition(&format!("agent-oauth-tab-{}", tab_id.0));
        }
    }

    /// Drives [`agent_mcp::SharedStateOrchestrator::navigate_human`] for `tab_id` when `url` is
    /// non-empty, returns the post-redirect `current_url()` on success, and maps failures to typed
    /// [`CoreError::NavigationBlocked`] (policy/SSRF/downgrade/adblock) or
    /// [`CoreError::NavigationFailed`] (transport/render) errors.
    ///
    /// On non-policy navigation failures, renders a clean, HTML-escaped plain-language error page
    /// in the viewport without spoofing the failed origin. Policy denials leave the viewport
    /// untouched.
    pub(crate) fn sync_engine_to_url_for_tab(
        &mut self,
        tab_id: Option<TabId>,
        url: &str,
    ) -> Result<String, CoreError> {
        if url.trim().is_empty() {
            return Ok(String::new());
        }
        let partition = self.human_cookie_partition_for_tab(tab_id);
        self.orchestrator
            .engine_mut()
            .set_cookie_partition(partition);
        let nav_res = self.orchestrator.navigate_human(url, tab_id);
        self.orchestrator.engine_mut().set_cookie_partition(None);
        match nav_res {
            Ok(final_url) => {
                self.sync_viewport_accessibility_if_needed();
                self.sync_compatibility_notices();
                self.refresh_find_in_page_after_page_change();
                Ok(final_url)
            }
            Err(agent_err) => {
                let (core_err, raw_reason) = map_agent_error(&agent_err);
                if matches!(core_err, CoreError::NavigationFailed(_)) {
                    let error_html = build_navigation_error_html(url, &raw_reason);
                    self.orchestrator
                        .engine_mut()
                        .load_html("about:error", &error_html);
                    self.sync_viewport_accessibility_if_needed();
                    self.sync_compatibility_notices();
                    self.refresh_find_in_page_after_page_change();
                }
                Err(core_err)
            }
        }
    }

    /// Drives [`Self::sync_engine_to_url_for_tab`] for the currently active tab.
    pub(crate) fn sync_engine_to_url(&mut self, url: &str) -> Result<String, CoreError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        self.sync_engine_to_url_for_tab(active_tab_id, url)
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

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn can_offload_network_url(&self, url: &str) -> bool {
        let trimmed = url.trim();
        if trimmed.is_empty() || !self.has_http_fetcher() || self.http_fetcher().is_none() {
            return false;
        }
        (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
            || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn begin_tab_loading(&mut self, id: TabId) {
        let _ = self.tabs.set_tab_loading(id, true);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn clear_tab_loading(&mut self, id: TabId) {
        let _ = self.tabs.set_tab_loading(id, false);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn clear_all_tabs_loading(&mut self) {
        for tab in self.tabs.list_tabs() {
            if tab.state == browser_core::TabState::Loading {
                let _ = self.tabs.set_tab_loading(tab.id, false);
            }
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    fn finish_background_navigation_error(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        core_err: CoreError,
        raw_reason: &str,
    ) -> CoreError {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        let is_active_tab = self.tabs.active_tab().is_some_and(|tab| tab.id == tab_id);
        if is_active_tab && matches!(core_err, CoreError::NavigationFailed(_)) {
            let error_html = build_navigation_error_html(requested_url, raw_reason);
            self.orchestrator
                .engine_mut()
                .load_html("about:error", &error_html);
            self.sync_viewport_accessibility_if_needed();
            self.sync_compatibility_notices();
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        core_err
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn apply_background_navigation_error(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        engine_err: &EngineError,
    ) -> CoreError {
        self.orchestrator
            .record_human_navigation_failure(Some(tab_id), requested_url, engine_err);
        let core_err = map_engine_error(engine_err);
        self.finish_background_navigation_error(
            tab_id,
            requested_url,
            core_err,
            &engine_err.to_string(),
        )
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn commit_background_page(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        prepared: web_engine::PreparedDocument,
    ) -> Result<String, CoreError> {
        match self
            .orchestrator
            .commit_human_fetched_page(Some(tab_id), requested_url, prepared)
        {
            Ok(final_url) => {
                self.sync_viewport_accessibility_if_needed();
                self.sync_compatibility_notices();
                Ok(if final_url.is_empty() {
                    requested_url.to_owned()
                } else {
                    final_url
                })
            }
            Err(agent_err) => {
                let (core_err, raw_reason) = map_agent_error(&agent_err);
                Err(self.finish_background_navigation_error(
                    tab_id,
                    requested_url,
                    core_err,
                    &raw_reason,
                ))
            }
        }
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn finish_background_navigate_to_url(
        &mut self,
        tab_id: TabId,
        final_url: &str,
    ) -> Result<(), CoreError> {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        self.tabs.navigate_tab(tab_id, final_url)?;
        let title = self
            .tabs
            .get_tab(tab_id)
            .map(|tab| tab.title.clone())
            .unwrap_or_default();
        if let Ok(entry) = self
            .browsing_history
            .record_visit(final_url, title, Some(tab_id))
        {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.put_history_entry(&entry);
            }
            #[cfg(not(feature = "persistence"))]
            let _ = entry;
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_history_drawer();
        Ok(())
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn finish_background_go_back(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        final_url: &str,
    ) -> Result<(), CoreError> {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        let _ = self.tabs.go_back(tab_id)?;
        if final_url != requested_url {
            let _ = self.tabs.update_tab_url(tab_id, final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(())
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn finish_background_go_forward(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        final_url: &str,
    ) -> Result<(), CoreError> {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        let _ = self.tabs.go_forward(tab_id)?;
        if final_url != requested_url {
            let _ = self.tabs.update_tab_url(tab_id, final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(())
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn finish_background_reload(&mut self, tab_id: TabId, final_url: &str) {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        if self
            .tabs
            .get_tab(tab_id)
            .is_some_and(|tab| tab.url != final_url)
        {
            let _ = self.tabs.update_tab_url(tab_id, final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    pub(crate) fn finish_background_select_tab(
        &mut self,
        tab_id: TabId,
        requested_url: &str,
        final_url: &str,
    ) -> Result<(), CoreError> {
        let _ = self.tabs.set_tab_loading(tab_id, false);
        self.tabs.activate_tab(tab_id)?;
        let _ = self.orchestrator.set_active_tab(tab_id);
        if !final_url.is_empty() && final_url != requested_url {
            let _ = self.tabs.update_tab_url(tab_id, final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.sync_viewport_accessibility_if_needed();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use browser_core::{BrowserConfig, CoreError, TabId, TabManager, ViewportSize};
    use web_engine::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
        WebEngineBackend,
    };

    use crate::{AppHostTarget, BrowserApp};

    #[derive(Clone)]
    enum RouteOutcome {
        Html { final_url: String, body: String },
        Err(HttpFetchError),
    }

    struct MockNavFetcher {
        routes: Mutex<BTreeMap<String, RouteOutcome>>,
    }

    impl MockNavFetcher {
        fn new() -> Self {
            Self {
                routes: Mutex::new(BTreeMap::new()),
            }
        }

        fn set_html(&self, url: &str, final_url: &str, body: &str) {
            self.routes.lock().expect("routes").insert(
                url.to_owned(),
                RouteOutcome::Html {
                    final_url: final_url.to_owned(),
                    body: body.to_owned(),
                },
            );
        }

        fn set_error(&self, url: &str, err: HttpFetchError) {
            self.routes
                .lock()
                .expect("routes")
                .insert(url.to_owned(), RouteOutcome::Err(err));
        }
    }

    impl HttpFetcher for MockNavFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            let outcome = self
                .routes
                .lock()
                .expect("routes")
                .get(&request.url)
                .cloned()
                .unwrap_or_else(|| {
                    RouteOutcome::Err(HttpFetchError::DnsResolutionFailed {
                        redacted_url: request.url.clone(),
                        reason: "unmapped route".to_owned(),
                    })
                });
            match outcome {
                RouteOutcome::Html { final_url, body } => Ok(HttpResponse {
                    metadata: HttpResponseMetadata {
                        final_url,
                        status_code: 200,
                        content_type: Some("text/html; charset=utf-8".to_owned()),
                        content_language: None,
                        x_robots_tag: None,
                        tdm_reservation: None,
                        tdm_policy: None,
                        headers: BTreeMap::new(),
                        raw_headers: Vec::new(),
                    },
                    body: body.into_bytes(),
                }),
                RouteOutcome::Err(err) => Err(err),
            }
        }
    }

    #[test]
    fn activate_tab_with_engine_result_keeps_previous_tab_on_policy_block() {
        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://example.com/account",
            "https://example.com/account",
            "<html><head><title>Account</title></head><body><h1>Account</h1></body></html>",
        );
        fetcher.set_html(
            "https://attacker.example/login",
            "https://attacker.example/login",
            "<html><head><title>Login</title></head><body><h1>Login</h1></body></html>",
        );

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let tab1_id = app
            .open_tab("https://example.com/account")
            .expect("open tab1");
        let tab2_id = app
            .open_tab("https://attacker.example/login")
            .expect("open tab2");

        // Switch tab1's route to an HTTPS-to-HTTP downgrade redirect.
        fetcher.set_html(
            "https://example.com/account",
            "http://example.com/insecure",
            "<html><head><title>Insecure</title></head><body><h1>Insecure</h1></body></html>",
        );

        let engine_res = app
            .activate_tab_with_engine_result(tab1_id)
            .expect("tab lookup succeeds");
        let err = engine_res.expect_err("policy block must be returned");
        assert!(err.is_policy_block());

        // Active tab, URL bar, and rendered engine URL must all stay on tab2.
        assert_eq!(
            app.tabs().active_tab().map(|t| (t.id, t.url.as_str())),
            Some((tab2_id, "https://attacker.example/login"))
        );
        assert_eq!(app.ui().url_bar().value, "https://attacker.example/login");
        assert_eq!(
            app.web_engine().current_url(),
            "https://attacker.example/login"
        );
    }

    #[test]
    fn activate_tab_with_engine_result_activates_tab_on_transport_error() {
        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://offline.example/page",
            "https://offline.example/page",
            "<html><head><title>Offline</title></head><body><h1>Offline</h1></body></html>",
        );
        fetcher.set_html(
            "https://healthy.example/home",
            "https://healthy.example/home",
            "<html><head><title>Healthy</title></head><body><h1>Healthy</h1></body></html>",
        );

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let tab1_id = app
            .open_tab("https://offline.example/page")
            .expect("open tab1");
        let _tab2_id = app
            .open_tab("https://healthy.example/home")
            .expect("open tab2");

        fetcher.set_error(
            "https://offline.example/page",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://offline.example/page".to_owned(),
                reason: "offline".to_owned(),
            },
        );

        let engine_res = app
            .activate_tab_with_engine_result(tab1_id)
            .expect("tab lookup succeeds");
        let err = engine_res.expect_err("transport error must be returned");
        assert!(!err.is_policy_block());

        // Non-policy transport failure activates tab1 so callers can render about:error.
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab1_id));
        assert_eq!(app.ui().url_bar().value, "https://offline.example/page");
    }

    #[test]
    fn activate_tab_with_engine_result_returns_tab_not_found() {
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        let missing = TabId(999_999);
        assert_eq!(
            app.activate_tab_with_engine_result(missing).unwrap_err(),
            CoreError::TabNotFound(missing)
        );
    }

    #[test]
    fn gui_navigation_and_tab_lifecycle_updates_viewport_accessibility() {
        use browser_core::ExecutionMode;

        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://alpha.example/one",
            "https://alpha.example/one",
            "<html><head><title>Page One</title></head><body><h1>Alpha Heading</h1></body></html>",
        );
        fetcher.set_html(
            "https://alpha.example/two",
            "https://alpha.example/two",
            "<html><head><title>Page Two</title></head><body><h1>Beta Heading</h1></body></html>",
        );
        fetcher.set_html(
            "https://child.example/sub",
            "https://child.example/sub",
            "<html><head><title>Child Page</title></head><body><h1>Child Heading</h1></body></html>",
        );

        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1280, 800, 1.0),
        );
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let has_heading = |app: &BrowserApp, needle: &str| {
            app.ui()
                .viewport_accessibility()
                .is_some_and(|sub| sub.nodes.values().any(|n| n.name.contains(needle)))
        };

        // 1. open_tab mounts and populates viewport_accessibility in GUI mode.
        let initial_tab = app.tabs().active_tab().map(|t| t.id);
        let tab1 = app
            .open_tab("https://alpha.example/one")
            .expect("open tab1");
        assert!(has_heading(&app, "Alpha Heading"));
        if let Some(id) = initial_tab {
            app.close_tab(id).expect("close initial homepage tab");
        }

        // 2. open_child_tab switches active tab and refreshes viewport_accessibility.
        let child_tab = app
            .open_child_tab(tab1, "https://child.example/sub")
            .expect("open child tab");
        assert!(has_heading(&app, "Child Heading"));

        // 3. activate_tab switches back to tab1 and refreshes viewport_accessibility.
        app.activate_tab(tab1).expect("activate tab1");
        assert!(has_heading(&app, "Alpha Heading"));

        // 4. Navigate active tab -> go_back -> go_forward -> reload_active_tab.
        let _ = app
            .navigate_active_tab("https://alpha.example/two")
            .expect("navigate to page two");
        assert!(has_heading(&app, "Beta Heading"));

        let _ = app.go_back().expect("go back");
        assert!(has_heading(&app, "Alpha Heading"));

        let _ = app.go_forward().expect("go forward");
        assert!(has_heading(&app, "Beta Heading"));

        fetcher.set_html(
            "https://alpha.example/two",
            "https://alpha.example/two",
            "<html><head><title>Page Two Reloaded</title></head><body><h1>Reloaded Heading</h1></body></html>",
        );
        let _ = app.reload_active_tab().expect("reload active tab");
        assert!(has_heading(&app, "Reloaded Heading"));

        // 5. close_tab switches active tab to child_tab and refreshes viewport_accessibility.
        app.close_tab(tab1).expect("close tab1");
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(child_tab));
        assert!(has_heading(&app, "Child Heading"));

        // 6. Closing the last remaining tab resets to about:blank and refreshes viewport_accessibility.
        app.close_tab(child_tab).expect("close last tab");
        assert!(app.tabs().active_tab().is_none());
        assert!(app.ui().viewport_accessibility().is_some());
        assert!(!has_heading(&app, "Child Heading"));
    }

    #[test]
    fn headless_sync_engine_to_url_does_not_mount_viewport_accessibility() {
        use browser_core::ExecutionMode;

        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://headless.example/page",
            "https://headless.example/page",
            "<html><head><title>Headless</title></head><body><h1>Headless Heading</h1></body></html>",
        );

        let config = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1280, 800, 1.0),
        );
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let final_url = app
            .sync_engine_to_url("https://headless.example/page")
            .expect("headless engine navigation should succeed");
        assert_eq!(final_url, "https://headless.example/page");
        assert!(
            app.ui().viewport_accessibility().is_none(),
            "pure Headless mode must not mount viewport_accessibility during sync_engine_to_url"
        );

        let _tab = app
            .open_tab("https://headless.example/page")
            .expect("headless open_tab should succeed");
        assert!(
            app.ui().viewport_accessibility().is_none(),
            "pure Headless mode must not mount viewport_accessibility during open_tab"
        );
    }

    #[test]
    fn build_navigation_error_html_uses_plain_language_redaction_and_recovery_guidance() {
        let dns_html = super::build_navigation_error_html(
            "https://offline.example/page?token=super_secret_999&<script>alert(1)</script>",
            "navigation failed for https://offline.example/page: DNS resolution failed: NXDOMAIN <img src=x>",
        );
        assert!(dns_html.contains("<title>Unable to load page</title>"));
        assert!(dns_html.contains("<h1>Unable to load page</h1>"));
        assert!(dns_html.contains("The site&#39;s address could not be found."));
        assert!(dns_html.contains(
            "Check your internet connection and web address, then select Reload to try again."
        ));
        assert!(!dns_html.contains("super_secret_999"));
        assert!(!dns_html.contains("<script>"));
        assert!(!dns_html.contains("navigation failed for"));
        assert!(!dns_html.contains("DNS resolution failed"));
        assert!(!dns_html.contains("NXDOMAIN"));

        let tls_html = super::build_navigation_error_html(
            "https://badcert.example",
            "TLS error (https://badcert.example): invalid peer certificate",
        );
        assert!(tls_html.contains("A secure connection to this site could not be established."));
        assert!(!tls_html.contains("TLS error"));

        let timeout_html = super::build_navigation_error_html(
            "https://slow.example",
            "network I/O error (https://slow.example): operation timed out",
        );
        assert!(timeout_html.contains("The site took too long to respond."));
        assert!(!timeout_html.contains("network I/O error"));

        let conn_html = super::build_navigation_error_html(
            "https://down.example",
            "network I/O error (https://down.example): connection refused",
        );
        assert!(conn_html.contains("The connection to the site was interrupted or refused."));

        let redirect_html = super::build_navigation_error_html(
            "https://loop.example",
            "redirect loop detected (https://loop.example)",
        );
        assert!(
            redirect_html.contains("The site redirected too many times and could not be loaded.")
        );

        let fallback_html = super::build_navigation_error_html(
            "https://weird.example",
            "unexpected transport failure",
        );
        assert!(fallback_html.contains("The page could not be reached right now."));
    }

    #[test]
    fn tab_operations_update_orchestrator_governance_urls_via_navigate_human() {
        use browser_core::ExecutionMode;

        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://alpha.example/home",
            "https://alpha.example/home",
            "<html><head><title>Alpha</title></head><body><h1>Alpha</h1></body></html>",
        );
        fetcher.set_html(
            "https://beta.example/child",
            "https://beta.example/child",
            "<html><head><title>Beta</title></head><body><h1>Beta</h1></body></html>",
        );

        let config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1280, 800, 1.0),
        );
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let alpha_id = app
            .open_tab("https://alpha.example/home")
            .expect("open alpha tab");
        let alpha_snap = app
            .orchestrator()
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == alpha_id)
            .expect("alpha tab registered in orchestrator");
        assert_eq!(alpha_snap.url, "https://alpha.example/home");
        assert_eq!(
            app.ui().viewport_accessibility().map(|v| v.url.as_str()),
            Some("https://alpha.example/home")
        );

        let beta_id = app
            .open_child_tab(alpha_id, "https://beta.example/child")
            .expect("open beta child tab");
        let beta_snap = app
            .orchestrator()
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == beta_id)
            .expect("beta tab registered in orchestrator");
        assert_eq!(beta_snap.url, "https://beta.example/child");
        assert_eq!(
            app.ui().viewport_accessibility().map(|v| v.url.as_str()),
            Some("https://beta.example/child")
        );

        app.activate_tab(alpha_id).expect("activate alpha tab");
        let alpha_active = app
            .orchestrator()
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == alpha_id)
            .expect("alpha tab present");
        assert!(alpha_active.active);
        assert_eq!(alpha_active.url, "https://alpha.example/home");
        assert_eq!(
            app.ui().viewport_accessibility().map(|v| v.url.as_str()),
            Some("https://alpha.example/home")
        );

        app.close_tab(alpha_id).expect("close alpha tab");
        let after_close = app.orchestrator().tab_targets_snapshot();
        assert!(!after_close.iter().any(|t| t.tab_id == alpha_id));
        let active_after = after_close
            .iter()
            .find(|t| t.active)
            .expect("fallback tab active in orchestrator");
        assert_eq!(app.web_engine().current_url(), active_after.url);
    }

    #[test]
    fn activate_tab_with_engine_result_routes_through_navigate_human_for_success_policy_and_errors()
    {
        use browser_core::{
            ActionActorSegment, ActionLogFilter, ActionOutcome, AuditEventKind, AuditOutcome,
            InMemoryAuditSink,
        };

        let fetcher = Arc::new(MockNavFetcher::new());
        fetcher.set_html(
            "https://alpha.example/start",
            "https://alpha.example/final",
            "<html><head><title>Alpha</title></head><body><h1>Alpha</h1></body></html>",
        );
        fetcher.set_html(
            "https://beta.example/home",
            "https://beta.example/home",
            "<html><head><title>Beta</title></head><body><h1>Beta</h1></body></html>",
        );

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        )
        .with_audit_sink(Box::new(InMemoryAuditSink::new()));
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let alpha_id = app
            .open_tab("https://alpha.example/start")
            .expect("open alpha tab");
        let beta_id = app
            .open_tab("https://beta.example/home")
            .expect("open beta tab");

        // 1. Successful switch to alpha updates governance snapshot, Action Log, and audit trail.
        fetcher.set_html(
            "https://alpha.example/final",
            "https://alpha.example/final-v2",
            "<html><head><title>Alpha V2</title></head><body><h1>Alpha V2</h1></body></html>",
        );
        let actions_before = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before = app.audit_sink().snapshot().len();

        let switch_res = app
            .activate_tab_with_engine_result(alpha_id)
            .expect("tab lookup succeeds");
        assert!(switch_res.is_ok(), "tab switch should succeed");

        let alpha_snap = app
            .orchestrator()
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == alpha_id)
            .expect("alpha tab snapshot present");
        assert!(alpha_snap.active);
        assert_eq!(alpha_snap.url, "https://alpha.example/final-v2");

        let actions_after_ok = app.query_action_logs(&ActionLogFilter::default());
        assert_eq!(actions_after_ok.len(), actions_before + 1);
        let last_action = actions_after_ok.last().expect("new action log entry");
        assert_eq!(last_action.segment, ActionActorSegment::Human);
        assert_eq!(last_action.action_kind, "navigate_human");
        assert_eq!(last_action.tab_id, Some(alpha_id.0));
        assert_eq!(last_action.outcome, ActionOutcome::Succeeded);

        let audit_after_ok = app.audit_sink().snapshot();
        assert_eq!(audit_after_ok.len(), audit_before + 1);
        let last_audit = audit_after_ok.last().expect("new audit entry");
        assert_eq!(last_audit.event, AuditEventKind::Navigation);
        assert_eq!(last_audit.tab_id, Some(alpha_id));
        assert_eq!(last_audit.outcome, AuditOutcome::Allowed);

        // 2. Policy block (HTTPS->HTTP downgrade) keeps alpha active and logs an error audit entry.
        fetcher.set_html(
            "https://beta.example/home",
            "http://beta.example/insecure",
            "<html><body>Insecure</body></html>",
        );
        let actions_before_block = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before_block = app.audit_sink().snapshot().len();

        let blocked_err = app
            .activate_tab_with_engine_result(beta_id)
            .expect("tab lookup succeeds")
            .expect_err("downgrade redirect must be policy-blocked");
        assert!(blocked_err.is_policy_block());
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(alpha_id));
        assert_eq!(
            app.query_action_logs(&ActionLogFilter::default()).len(),
            actions_before_block + 1
        );
        assert_eq!(app.audit_sink().snapshot().len(), audit_before_block + 1);

        // 3. Transport failure activates beta and logs Action Log + AuditEventKind::Navigation.
        fetcher.set_error(
            "https://beta.example/home",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://beta.example/home".to_owned(),
                reason: "offline".to_owned(),
            },
        );
        let actions_before_err = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before_err = app.audit_sink().snapshot().len();

        let transport_err = app
            .activate_tab_with_engine_result(beta_id)
            .expect("tab lookup succeeds")
            .expect_err("transport error must be returned");
        assert!(!transport_err.is_policy_block());
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(beta_id));

        let actions_after_err = app.query_action_logs(&ActionLogFilter::default());
        assert_eq!(actions_after_err.len(), actions_before_err + 1);
        assert_eq!(
            actions_after_err.last().expect("transport action").outcome,
            ActionOutcome::Failed
        );
        let audit_after_err = app.audit_sink().snapshot();
        assert_eq!(audit_after_err.len(), audit_before_err + 1);
        let last_err_audit = audit_after_err.last().expect("transport audit");
        assert_eq!(last_err_audit.event, AuditEventKind::Navigation);
        assert_eq!(last_err_audit.tab_id, Some(beta_id));
        assert!(matches!(last_err_audit.outcome, AuditOutcome::Error { .. }));
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    #[test]
    fn commit_background_page_and_error_populate_governance_action_log_and_audit() {
        use browser_core::{
            ActionActorSegment, ActionLogFilter, ActionOutcome, AuditEventKind, AuditOutcome,
            InMemoryAuditSink,
        };
        use web_engine::{
            DomDocument, EngineError, FetchedPageMetadata, FetchedSubresourceBundle,
            PreparedDocument,
        };

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        )
        .with_audit_sink(Box::new(InMemoryAuditSink::new()));

        let tab_id = app
            .tabs()
            .active_tab()
            .map(|t| t.id)
            .expect("initial active tab");

        let make_prepared = |final_url: &str, html: &str| PreparedDocument {
            dom: DomDocument::parse_html_uncomputed(html),
            page_metadata: FetchedPageMetadata {
                response: HttpResponseMetadata {
                    final_url: final_url.to_owned(),
                    status_code: 200,
                    content_type: Some("text/html; charset=utf-8".to_owned()),
                    content_language: None,
                    x_robots_tag: None,
                    tdm_reservation: None,
                    tdm_policy: None,
                    headers: BTreeMap::new(),
                    raw_headers: Vec::new(),
                },
                robots_txt: None,
            },
            subresources: FetchedSubresourceBundle::default(),
        };

        // 1. Successful background commit updates governance snapshot, Action Log, and audit.
        let actions_before = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before = app.audit_sink().snapshot().len();

        let committed_url = app
            .commit_background_page(
                tab_id,
                "https://bg.example/start",
                make_prepared(
                    "https://bg.example/final",
                    "<html><head><title>BG</title></head><body><h1>Background Page</h1></body></html>",
                ),
            )
            .expect("commit_background_page should succeed");
        assert_eq!(committed_url, "https://bg.example/final");

        let snap = app
            .orchestrator()
            .tab_targets_snapshot()
            .into_iter()
            .find(|t| t.tab_id == tab_id)
            .expect("tab snapshot present");
        assert_eq!(snap.url, "https://bg.example/final");

        let actions_after_ok = app.query_action_logs(&ActionLogFilter::default());
        assert_eq!(actions_after_ok.len(), actions_before + 1);
        let ok_action = actions_after_ok.last().expect("ok action");
        assert_eq!(ok_action.segment, ActionActorSegment::Human);
        assert_eq!(ok_action.action_kind, "navigate_human");
        assert_eq!(ok_action.outcome, ActionOutcome::Succeeded);

        let audit_after_ok = app.audit_sink().snapshot();
        assert_eq!(audit_after_ok.len(), audit_before + 1);
        let ok_audit = audit_after_ok.last().expect("ok audit");
        assert_eq!(ok_audit.event, AuditEventKind::Navigation);
        assert_eq!(ok_audit.outcome, AuditOutcome::Allowed);

        // 2. Background commit error (HTTPS->HTTP downgrade) logs once and does not double-log.
        let actions_before_commit_err = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before_commit_err = app.audit_sink().snapshot().len();

        let commit_err = app
            .commit_background_page(
                tab_id,
                "https://bg.example/secure",
                make_prepared(
                    "http://bg.example/insecure",
                    "<html><body>Insecure</body></html>",
                ),
            )
            .expect_err("downgrade redirect must fail at commit");
        assert!(matches!(commit_err, CoreError::NavigationBlocked(_)));
        assert_eq!(
            app.query_action_logs(&ActionLogFilter::default()).len(),
            actions_before_commit_err + 1
        );
        assert_eq!(
            app.audit_sink().snapshot().len(),
            audit_before_commit_err + 1
        );

        // 3. Background fetch error logs Action Log + AuditEventKind::Navigation and renders about:error.
        let actions_before_bg_err = app.query_action_logs(&ActionLogFilter::default()).len();
        let audit_before_bg_err = app.audit_sink().snapshot().len();

        let transport_err = EngineError::NavigationFailed {
            url: "https://offline.example/bg".to_owned(),
            reason: "DNS resolution failed: NXDOMAIN".to_owned(),
        };
        let core_err = app.apply_background_navigation_error(
            tab_id,
            "https://offline.example/bg",
            &transport_err,
        );
        assert!(matches!(core_err, CoreError::NavigationFailed(_)));
        assert_eq!(app.web_engine().current_url(), "about:error");

        let actions_after_bg_err = app.query_action_logs(&ActionLogFilter::default());
        assert_eq!(actions_after_bg_err.len(), actions_before_bg_err + 1);
        assert_eq!(
            actions_after_bg_err.last().expect("bg err action").outcome,
            ActionOutcome::Failed
        );
        let audit_after_bg_err = app.audit_sink().snapshot();
        assert_eq!(audit_after_bg_err.len(), audit_before_bg_err + 1);
        let bg_err_audit = audit_after_bg_err.last().expect("bg err audit");
        assert_eq!(bg_err_audit.event, AuditEventKind::Navigation);
        assert_eq!(bg_err_audit.tab_id, Some(tab_id));
        assert!(matches!(bg_err_audit.outcome, AuditOutcome::Error { .. }));
    }
}
