//! Core human browsing controls, bookmarks, history, downloads, and drawer synchronization
//! wiring for [`BrowserApp`].

use browser_core::{
    BookmarkEntry as CoreBookmarkEntry, BookmarkId, BookmarkStore, BrowsingHistoryStore, CoreError,
    DownloadId, DownloadItem as CoreDownloadItem, DownloadRegistry, DownloadState, HistoryEntryId,
    LifecycleEvent, TabId, TabManager, TrustLevel,
};
use browser_ui::browsing::{
    BookmarkEntry as UiBookmarkEntry, BrowserControlCommand, BrowserDrawerKind,
    DownloadItem as UiDownloadItem, DownloadStatus as UiDownloadStatus,
    HistoryEntry as UiHistoryEntry, TabNavigationState,
};
use browser_ui::{ChromeFocusTarget, ShellActionCommand};

use crate::BrowserApp;
pub use crate::omnibox_url::normalize_cli_startup_url;
pub(crate) use crate::omnibox_url::normalize_omnibox_url;

const fn map_download_state_to_ui_status(state: &DownloadState) -> UiDownloadStatus {
    match state {
        DownloadState::Pending => UiDownloadStatus::InProgress {
            received_bytes: 0,
            total_bytes: None,
        },
        DownloadState::InProgress {
            bytes_received,
            total_bytes,
        } => UiDownloadStatus::InProgress {
            received_bytes: *bytes_received,
            total_bytes: *total_bytes,
        },
        DownloadState::Paused { .. } => UiDownloadStatus::Paused,
        DownloadState::Completed { .. } => UiDownloadStatus::Completed,
        DownloadState::Canceled => UiDownloadStatus::Cancelled,
        DownloadState::Failed { .. } => UiDownloadStatus::Failed {
            reason: String::new(),
        },
    }
}

fn download_state_to_ui_status(state: &DownloadState) -> UiDownloadStatus {
    match state {
        DownloadState::Failed { reason } => UiDownloadStatus::Failed {
            reason: reason.clone(),
        },
        other => map_download_state_to_ui_status(other),
    }
}

impl BrowserApp {
    /// Returns a shared reference to the validated, bounded [`BookmarkStore`].
    #[must_use]
    pub const fn bookmark_store(&self) -> &BookmarkStore {
        &self.bookmarks
    }

    /// Returns a shared reference to the redacted, bounded [`BrowsingHistoryStore`].
    #[must_use]
    pub const fn browsing_history_store(&self) -> &BrowsingHistoryStore {
        &self.browsing_history
    }

    /// Returns a shared reference to the fail-closed, bounded [`DownloadRegistry`].
    #[must_use]
    pub const fn download_registry(&self) -> &DownloadRegistry {
        &self.downloads
    }

    /// Synchronizes the active tab's `can_go_back`, `can_go_forward`, and `is_loading` flags
    /// from [`browser_core::InMemoryTabManager`] into [`browser_ui::HeadlessUiShell`].
    pub fn sync_active_tab_navigation_state(&mut self) {
        let nav_state = self
            .tabs
            .active_tab()
            .map_or_else(TabNavigationState::default, |tab| TabNavigationState {
                can_go_back: self.tabs.can_go_back(tab.id),
                can_go_forward: self.tabs.can_go_forward(tab.id),
                is_loading: self.tabs.is_tab_loading(tab.id),
            });
        self.ui.set_navigation_state(nav_state);
    }

    /// Projects all bookmarks from [`Self::bookmark_store`] into
    /// [`browser_ui::HeadlessUiShell::bookmarks`], preserving the active search filter.
    pub fn sync_bookmarks_drawer(&mut self) {
        let entries: Vec<UiBookmarkEntry> = self
            .bookmarks
            .list()
            .into_iter()
            .map(|entry| UiBookmarkEntry {
                id: entry.id.0,
                title: entry.title,
                url: entry.url,
                folder: (!entry.folder.is_empty()).then_some(entry.folder),
                created_at_ms: entry.created_at_ms,
            })
            .collect();
        let existing_filter = self.ui.bookmarks().filter_query.clone();
        let model = self.ui.bookmarks_mut();
        model.entries = entries;
        model.set_filter_query(existing_filter);
    }

    /// Projects all redacted visits from [`Self::browsing_history_store`] into
    /// [`browser_ui::HeadlessUiShell::history`], preserving the active search filter.
    pub fn sync_history_drawer(&mut self) {
        let entries: Vec<UiHistoryEntry> = self
            .browsing_history
            .list()
            .into_iter()
            .map(|entry| UiHistoryEntry {
                id: entry.id.0,
                title: entry.title,
                url: entry.url,
                visited_at_ms: entry.visited_at_ms,
                visit_count: 1,
            })
            .collect();
        let existing_filter = self.ui.history().filter_query.clone();
        let model = self.ui.history_mut();
        model.entries = entries;
        model.set_filter_query(existing_filter);
    }

    /// Projects all tracked downloads from [`Self::download_registry`] into
    /// [`browser_ui::HeadlessUiShell::downloads`].
    pub fn sync_downloads_drawer(&mut self) {
        let items: Vec<UiDownloadItem> = self
            .downloads
            .list()
            .into_iter()
            .map(|item| UiDownloadItem {
                id: item.id.0,
                filename: item.filename,
                source_url: item.url,
                status: download_state_to_ui_status(&item.state),
            })
            .collect();
        let model = self.ui.downloads_mut();
        model.items = items;
        let len = model.items.len();
        model.selected_index = model.selected_index.filter(|&idx| idx < len);
    }

    /// Synchronizes the Bookmarks, History, and Downloads drawer models from their backing
    /// `browser-core` stores.
    pub fn sync_browsing_drawers(&mut self) {
        self.sync_bookmarks_drawer();
        self.sync_history_drawer();
        self.sync_downloads_drawer();
    }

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

    /// Adds or updates a validated bookmark in [`Self::bookmark_store`] and synchronizes the
    /// Bookmarks drawer model.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` violates [`browser_core::NavigationPolicy`],
    /// or [`CoreError::ConfigError`] if the store capacity is zero.
    pub fn add_bookmark(
        &mut self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Result<CoreBookmarkEntry, CoreError> {
        let entry = self.bookmarks.upsert(url, title, folder)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_bookmark(&entry);
        }
        self.sync_bookmarks_drawer();
        Ok(entry)
    }

    /// Removes a bookmark by [`BookmarkId`] and synchronizes the Bookmarks drawer model.
    pub fn remove_bookmark(&mut self, id: BookmarkId) -> Option<CoreBookmarkEntry> {
        let removed = self.bookmarks.remove(id);
        if removed.is_some() {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_bookmark(id);
            }
            self.sync_bookmarks_drawer();
        }
        removed
    }

    /// Removes a single browsing history visit by [`HistoryEntryId`] and synchronizes the
    /// History drawer model.
    pub fn remove_history_entry(&mut self, id: HistoryEntryId) -> bool {
        let removed = self.browsing_history.delete_entry(id);
        if removed {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_history_entry(id);
            }
            self.sync_history_drawer();
        }
        removed
    }

    /// Clears all visits from [`Self::browsing_history_store`] and synchronizes the History
    /// drawer model.
    pub fn clear_browsing_history(&mut self) -> usize {
        let removed = self.browsing_history.clear();
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.clear_history();
        }
        self.sync_history_drawer();
        removed
    }

    /// Removes a tracked download by [`DownloadId`] and synchronizes the Downloads drawer model.
    pub fn remove_download(&mut self, id: DownloadId) -> Option<CoreDownloadItem> {
        let removed = self.downloads.remove(id);
        if removed.is_some() {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_download(id);
            }
            self.sync_downloads_drawer();
        }
        removed
    }

    /// Toggles bookmark state for the currently active tab's URL.
    ///
    /// Returns `Ok(Some(entry))` when a new bookmark is added, `Ok(None)` when an existing
    /// bookmark for the active tab is removed or no tab is active.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if the active tab URL is not permitted by
    /// [`browser_core::NavigationPolicy`].
    pub fn toggle_bookmark_for_active_tab(
        &mut self,
        folder: impl Into<String>,
    ) -> Result<Option<CoreBookmarkEntry>, CoreError> {
        let Some((url, title)) = self
            .tabs
            .active_tab()
            .map(|tab| (tab.url.clone(), tab.title.clone()))
        else {
            return Ok(None);
        };
        if self.bookmarks.get_by_url(&url).is_some() {
            if let Some(removed) = self.bookmarks.remove_by_url(&url) {
                #[cfg(feature = "persistence")]
                if let Some(ref store) = self.profile_store {
                    let _ = store.remove_bookmark(removed.id);
                }
                #[cfg(not(feature = "persistence"))]
                let _ = removed;
            }
            self.sync_bookmarks_drawer();
            return Ok(None);
        }
        let entry = self.bookmarks.upsert(url, title, folder)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_bookmark(&entry);
        }
        self.sync_bookmarks_drawer();
        Ok(Some(entry))
    }

    /// Registers a download in [`Self::download_registry`] after URL validation and fail-closed
    /// filename sanitization, emits [`LifecycleEvent::OnDownload`] on the hook bus with redacted
    /// metadata, and synchronizes the Downloads drawer model.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` is rejected by policy, or
    /// [`CoreError::ConfigError`] if `filename` fails sanitization or capacity is zero.
    pub fn register_download(
        &mut self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.register(url, filename, mime_type)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        let tab_id = self.tabs.active_tab().map_or(TabId(0), |tab| tab.id);
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::OnDownload {
                tab_id,
                url: item.url.clone(),
                filename: Some(item.filename.clone()),
                trust: TrustLevel::UserDirect,
            });
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Updates transfer progress for a tracked download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn update_download_progress(
        &mut self,
        id: DownloadId,
        bytes_received: u64,
        total_bytes: Option<u64>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self
            .downloads
            .update_progress(id, bytes_received, total_bytes)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Marks a tracked download as completed and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn complete_download(
        &mut self,
        id: DownloadId,
        total_bytes: u64,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.mark_completed(id, total_bytes)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Marks a tracked download as failed with a redacted diagnostic reason and synchronizes
    /// the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn fail_download(
        &mut self,
        id: DownloadId,
        reason: impl Into<String>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.mark_failed(id, reason)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Cancels an active download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn cancel_download(&mut self, id: DownloadId) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.cancel(id)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Resolves a policy-validated default URL for opening a new tab (`default_homepage`,
    /// falling back to `"about:blank"` when allowed by policy).
    fn resolve_new_tab_url(&self) -> Result<String, CoreError> {
        if let Ok(validated) = self
            .config
            .navigation
            .validate_url(&self.config.default_homepage)
        {
            return Ok(validated.into_inner());
        }
        self.config
            .navigation
            .validate_url("about:blank")
            .map(browser_core::ValidatedUrl::into_inner)
    }

    /// Executes a typed [`BrowserControlCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if URL validation, tab management, or navigation fails.
    pub fn handle_browser_control_command(
        &mut self,
        command: BrowserControlCommand,
    ) -> Result<(), CoreError> {
        match command {
            BrowserControlCommand::NavigateToUrl { url } => {
                let _ = self.submit_omnibox_url(url)?;
                Ok(())
            }
            BrowserControlCommand::FocusUrlBar => {
                self.ui.set_focus(ChromeFocusTarget::UrlBar);
                Ok(())
            }
            BrowserControlCommand::NavigateBack => {
                let _ = self.go_back()?;
                Ok(())
            }
            BrowserControlCommand::NavigateForward => {
                let _ = self.go_forward()?;
                Ok(())
            }
            BrowserControlCommand::ReloadPage => {
                let _ = self.reload_active_tab()?;
                Ok(())
            }
            BrowserControlCommand::StopLoading => {
                let _ = self.stop_loading_active_tab()?;
                Ok(())
            }
            BrowserControlCommand::NewTab => {
                let url = self.resolve_new_tab_url()?;
                let _ = self.open_tab(url)?;
                Ok(())
            }
            BrowserControlCommand::CloseTab(raw_id) => self.close_tab(TabId(raw_id)),
            BrowserControlCommand::ToggleDrawer { drawer, open } => {
                if open {
                    if self.ui.active_drawer() != Some(drawer) {
                        self.ui.open_drawer(drawer);
                        self.drop_self_queued_browser_control(|cmd| {
                            matches!(
                                cmd,
                                BrowserControlCommand::ToggleDrawer {
                                    drawer: d,
                                    open: true
                                } if *d == drawer
                            )
                        });
                    }
                    match drawer {
                        BrowserDrawerKind::Bookmarks => self.sync_bookmarks_drawer(),
                        BrowserDrawerKind::History => self.sync_history_drawer(),
                        BrowserDrawerKind::Downloads => self.sync_downloads_drawer(),
                        BrowserDrawerKind::ActionLog => self.sync_action_log_viewer(),
                        BrowserDrawerKind::AiInspector => {}
                    }
                } else if self.ui.active_drawer() == Some(drawer) {
                    self.ui.close_drawer();
                    self.drop_self_queued_browser_control(|cmd| {
                        matches!(
                            cmd,
                            BrowserControlCommand::ToggleDrawer {
                                drawer: d,
                                open: false
                            } if *d == drawer
                        )
                    });
                }
                Ok(())
            }
            BrowserControlCommand::ToggleTabSidebar { visible } => {
                if self.ui.is_tab_sidebar_collapsed() == visible {
                    self.ui.set_tab_sidebar_collapsed(!visible);
                    self.drop_self_queued_browser_control(|cmd| {
                        matches!(
                            cmd,
                            BrowserControlCommand::ToggleTabSidebar { visible: v } if *v == visible
                        )
                    });
                }
                Ok(())
            }
            BrowserControlCommand::OpenFindInPage => {
                let _ = self.open_find_in_page();
                Ok(())
            }
            BrowserControlCommand::UpdateFindQuery {
                query,
                case_sensitive,
            } => {
                let _ = self.find_in_page(&query, case_sensitive);
                Ok(())
            }
            BrowserControlCommand::FindNextMatch => {
                let _ = self.step_find_in_page(true);
                Ok(())
            }
            BrowserControlCommand::FindPreviousMatch => {
                let _ = self.step_find_in_page(false);
                Ok(())
            }
            BrowserControlCommand::CloseFindInPage => {
                let _ = self.close_find_in_page();
                Ok(())
            }
        }
    }

    /// Drains any [`ShellActionCommand::BrowserControl`] commands queued by
    /// [`browser_ui::HeadlessUiShell`] and executes them on [`BrowserApp`], preserving all
    /// non-browsing commands (`PreAuthDecision`, `AiInspector`, `ActionLog`) in FIFO order.
    pub(crate) fn drain_and_apply_browser_control_commands(&mut self) {
        let queued = self.ui.drain_shell_commands();
        for cmd in queued {
            match cmd {
                ShellActionCommand::BrowserControl(control) => {
                    let _ = self.handle_browser_control_command(control);
                }
                other => {
                    self.ui.push_shell_command(other);
                }
            }
        }
    }

    fn drop_self_queued_browser_control(
        &mut self,
        predicate: impl Fn(&BrowserControlCommand) -> bool,
    ) {
        let queued = self.ui.drain_shell_commands();
        let mut dropped = false;
        for cmd in queued {
            if !dropped
                && let ShellActionCommand::BrowserControl(ref control) = cmd
                && predicate(control)
            {
                dropped = true;
                continue;
            }
            self.ui.push_shell_command(cmd);
        }
    }
}

#[cfg(test)]
#[path = "browsing_tests.rs"]
mod tests;
