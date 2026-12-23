//! Engine URL synchronization, cookie-partition wiring, and viewport accessibility refresh
//! helpers for [`BrowserApp`].

use browser_core::{CoreError, ExecutionMode, TabId, TabManager};
use web_engine::WebEngineBackend;
use web_engine::net::CookiePartitionKey;

use super::error_page::{build_navigation_error_html, map_agent_error};
use crate::BrowserApp;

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

    pub(super) fn clear_tab_cookie_partitions(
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
}
