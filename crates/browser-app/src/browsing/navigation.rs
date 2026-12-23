//! Active-tab navigation, omnibox submission, history traversal, reload, and stop controls
//! for [`BrowserApp`].

use browser_core::{CoreError, TabManager};
#[cfg(doc)]
use browser_ui::browsing::TabNavigationState;

use super::normalize_omnibox_url;
use crate::BrowserApp;

impl BrowserApp {
    /// Validates `url` through [`browser_core::NavigationPolicy`], executes engine navigation
    /// first, and only on success commits the post-redirect `final_url` to the active tab via
    /// [`TabManager::navigate_tab`] (or opens a new tab if no tab is currently open), records a
    /// redacted visit in [`Self::browsing_history_store`], and synchronizes [`browser_ui::UrlBarModel`],
    /// [`TabNavigationState`], and [`browser_ui::browsing::HistoryDrawerModel`].
    ///
    /// On failure, leaves the tab store and browsing history unchanged, re-synchronizes the UI
    /// address bar from committed tab state, and returns the typed [`CoreError`].
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` violates the active
    /// [`browser_core::NavigationPolicy`] or engine security policy, [`CoreError::NavigationFailed`]
    /// if transport or content loading fails, or [`CoreError::TabNotFound`] if the active tab
    /// cannot be updated.
    pub fn navigate_active_tab(&mut self, url: impl Into<String>) -> Result<String, CoreError> {
        let raw_url = url.into();
        let validated = self.config.navigation.validate_url(&raw_url)?.into_inner();

        let active_id = self.tabs.active_tab().map(|tab| tab.id);
        if let Some(id) = active_id {
            let _ = self.tabs.set_tab_loading(id, true);
        }
        let nav_result = self.sync_engine_to_url(&validated);
        if let Some(id) = active_id {
            let _ = self.tabs.set_tab_loading(id, false);
        }
        let final_url = match nav_result {
            Ok(final_url) => {
                if final_url.is_empty() {
                    validated
                } else {
                    final_url
                }
            }
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                return Err(err);
            }
        };

        let target_tab_id = if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            self.tabs.navigate_tab(active_id, &final_url)?;
            active_id
        } else {
            self.open_tab_without_engine_sync(&final_url)?
        };

        let title = self
            .tabs
            .get_tab(target_tab_id)
            .map(|tab| tab.title.clone())
            .unwrap_or_default();
        if let Ok(entry) =
            self.browsing_history
                .record_visit(&final_url, title, Some(target_tab_id))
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
        Ok(final_url)
    }

    /// Submits `raw_url` from the omnibox / address bar, normalizing bare domains/hosts by
    /// prepending `https://` before validating through [`browser_core::NavigationPolicy`] and
    /// re-synchronizing [`browser_ui::UrlBarModel`] back to the active tab URL if navigation is
    /// rejected.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `raw_url` is rejected by policy, or
    /// [`CoreError::NavigationFailed`] if engine navigation fails.
    pub fn submit_omnibox_url(&mut self, raw_url: impl Into<String>) -> Result<String, CoreError> {
        let normalized = normalize_omnibox_url(&raw_url.into());
        match self.navigate_active_tab(normalized) {
            Ok(final_url) => Ok(final_url),
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                Err(err)
            }
        }
    }

    /// Navigates the active tab one step backward in its per-tab history stack only after engine
    /// navigation succeeds, committing any post-redirect `final_url` and synchronizing
    /// [`browser_ui::UrlBarModel`] and [`TabNavigationState`].
    ///
    /// # Errors
    /// Returns [`CoreError::TabNotFound`] if the active tab cannot be found,
    /// [`CoreError::NavigationBlocked`] if blocked by policy, or [`CoreError::NavigationFailed`]
    /// if engine navigation fails.
    pub fn go_back(&mut self) -> Result<Option<String>, CoreError> {
        let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) else {
            return Ok(None);
        };
        let Some(snapshot) = self.tabs.tab_history_snapshot(active_id) else {
            return Ok(None);
        };
        if !snapshot.can_go_back || snapshot.current_index == 0 {
            return Ok(None);
        }
        let Some(target_url) = snapshot
            .entries
            .get(snapshot.current_index - 1)
            .map(|entry| entry.url.clone())
        else {
            return Ok(None);
        };

        let _ = self.tabs.set_tab_loading(active_id, true);
        let nav_result = self.sync_engine_to_url(&target_url);
        let _ = self.tabs.set_tab_loading(active_id, false);
        let final_url = match nav_result {
            Ok(final_url) => {
                if final_url.is_empty() {
                    target_url.clone()
                } else {
                    final_url
                }
            }
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                return Err(err);
            }
        };

        let _ = self.tabs.go_back(active_id)?;
        if final_url != target_url {
            let _ = self.tabs.update_tab_url(active_id, &final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(Some(final_url))
    }

    /// Navigates the active tab one step forward in its per-tab history stack only after engine
    /// navigation succeeds, committing any post-redirect `final_url` and synchronizing
    /// [`browser_ui::UrlBarModel`] and [`TabNavigationState`].
    ///
    /// # Errors
    /// Returns [`CoreError::TabNotFound`] if the active tab cannot be found,
    /// [`CoreError::NavigationBlocked`] if blocked by policy, or [`CoreError::NavigationFailed`]
    /// if engine navigation fails.
    pub fn go_forward(&mut self) -> Result<Option<String>, CoreError> {
        let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) else {
            return Ok(None);
        };
        let Some(snapshot) = self.tabs.tab_history_snapshot(active_id) else {
            return Ok(None);
        };
        if !snapshot.can_go_forward {
            return Ok(None);
        }
        let Some(target_url) = snapshot
            .entries
            .get(snapshot.current_index + 1)
            .map(|entry| entry.url.clone())
        else {
            return Ok(None);
        };

        let _ = self.tabs.set_tab_loading(active_id, true);
        let nav_result = self.sync_engine_to_url(&target_url);
        let _ = self.tabs.set_tab_loading(active_id, false);
        let final_url = match nav_result {
            Ok(final_url) => {
                if final_url.is_empty() {
                    target_url.clone()
                } else {
                    final_url
                }
            }
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                return Err(err);
            }
        };

        let _ = self.tabs.go_forward(active_id)?;
        if final_url != target_url {
            let _ = self.tabs.update_tab_url(active_id, &final_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        Ok(Some(final_url))
    }

    /// Reloads the active tab, transitioning it through [`browser_core::TabState::Loading`] during
    /// synchronous engine navigation, always clearing `is_loading` on both success and failure,
    /// committing any post-redirect `final_url`, and synchronizing [`browser_ui::HeadlessUiShell`].
    ///
    /// # Errors
    /// Returns [`CoreError::TabNotFound`] if the active tab cannot be found,
    /// [`CoreError::NavigationBlocked`] if blocked by policy, or [`CoreError::NavigationFailed`]
    /// if engine navigation fails.
    pub fn reload_active_tab(&mut self) -> Result<Option<String>, CoreError> {
        let Some((active_id, url)) = self.tabs.active_tab().map(|tab| (tab.id, tab.url.clone()))
        else {
            return Ok(None);
        };
        self.tabs.set_tab_loading(active_id, true)?;
        let nav_result = self.sync_engine_to_url(&url);
        let _ = self.tabs.set_tab_loading(active_id, false);
        match nav_result {
            Ok(final_url) => {
                let committed = if final_url.is_empty() { url } else { final_url };
                if self
                    .tabs
                    .get_tab(active_id)
                    .is_some_and(|tab| tab.url != committed)
                {
                    let _ = self.tabs.update_tab_url(active_id, &committed);
                }
                self.orchestrator.engine_mut().set_viewport_zoom(1.0);
                self.sync_viewport_accessibility_if_needed();
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                self.sync_active_tab_context_panel();
                Ok(Some(committed))
            }
            Err(err) => {
                self.ui.sync_tabs(&self.tabs.list_tabs());
                self.sync_active_tab_navigation_state();
                Err(err)
            }
        }
    }

    /// Stops an in-progress page load on the active tab, transitioning a loading tab back to
    /// [`browser_core::TabState::Ready`] and synchronizing [`browser_ui::HeadlessUiShell`].
    ///
    /// # Errors
    /// Returns [`CoreError::TabNotFound`] if the active tab cannot be found.
    pub fn stop_loading_active_tab(&mut self) -> Result<bool, CoreError> {
        let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) else {
            return Ok(false);
        };
        self.tabs.set_tab_loading(active_id, false)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        Ok(true)
    }
}
