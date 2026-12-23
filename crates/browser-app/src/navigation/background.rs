//! Desktop off-main-thread background navigation loading state, page commit, and completion
//! helpers for [`BrowserApp`].

use browser_core::{CoreError, TabId, TabManager};
use web_engine::EngineError;

use super::error_page::{build_navigation_error_html, map_agent_error, map_engine_error};
use crate::BrowserApp;

impl BrowserApp {
    pub(crate) fn can_offload_network_url(&self, url: &str) -> bool {
        let trimmed = url.trim();
        if trimmed.is_empty() || !self.has_http_fetcher() || self.http_fetcher().is_none() {
            return false;
        }
        (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
            || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    }

    pub(crate) fn begin_tab_loading(&mut self, id: TabId) {
        let _ = self.tabs.set_tab_loading(id, true);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

    pub(crate) fn clear_tab_loading(&mut self, id: TabId) {
        let _ = self.tabs.set_tab_loading(id, false);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

    pub(crate) fn clear_all_tabs_loading(&mut self) {
        for tab in self.tabs.list_tabs() {
            if tab.state == browser_core::TabState::Loading {
                let _ = self.tabs.set_tab_loading(tab.id, false);
            }
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
    }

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
