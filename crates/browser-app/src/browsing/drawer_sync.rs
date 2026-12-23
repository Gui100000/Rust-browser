//! Browsing store accessors and UI drawer/navigation state synchronization for [`BrowserApp`].

use browser_core::{BookmarkStore, BrowsingHistoryStore, DownloadRegistry, TabManager};
use browser_ui::browsing::{
    BookmarkEntry as UiBookmarkEntry, DownloadItem as UiDownloadItem,
    HistoryEntry as UiHistoryEntry, TabNavigationState,
};

use super::downloads::download_state_to_ui_status;
use crate::BrowserApp;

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
}
