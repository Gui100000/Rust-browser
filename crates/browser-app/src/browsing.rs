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

/// Returns `true` when `prefix` is a well-known explicit URI scheme that must never be
/// rewritten as a `host:port` bare domain.
fn is_known_uri_scheme(prefix: &str) -> bool {
    matches!(
        prefix.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "about"
            | "file"
            | "javascript"
            | "data"
            | "ftp"
            | "mailto"
            | "blob"
            | "vbscript"
            | "tel"
            | "ws"
            | "wss"
    )
}

/// Default search query URL prefix used when the user enters a non-URL search term in the omnibox.
pub(crate) const DEFAULT_OMNIBOX_SEARCH_PREFIX: &str = "https://www.google.com/search?q=";

/// Percent-encodes UTF-8 bytes for an RFC 3986 query parameter value.
fn percent_encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Splits an authority token (`host`, `host:port`, `[ipv6]`, or `[ipv6]:port`) into `(host, port)`,
/// returning `None` if a colon is followed by an invalid port or bracketed IPv6 syntax is malformed.
fn split_authority_host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port_str.parse::<u16>().ok()?)));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port_str.parse::<u16>().ok()?)));
    }
    Some((authority, None))
}

/// Returns `true` when `host` is a syntactically valid explicit `domain.tld` hostname.
fn is_explicit_domain_with_tld(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    let is_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let is_punycode_tld = tld.len() >= 6 && tld[..4].eq_ignore_ascii_case("xn--");
    is_alpha_tld || is_punycode_tld
}

/// Classifies a whitespace-free authority (before `/`, `?`, `#`) as a direct navigation target,
/// returning the default scheme (`"http"` for `localhost`/IPs, `"https"` for `domain.tld`) or
/// `None` when the input should be treated as a search query.
fn classify_direct_authority_scheme(authority: &str) -> Option<&'static str> {
    let (host, _port) = split_authority_host_and_port(authority)?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some("http");
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some("http");
    }
    if host.starts_with('[')
        && host.ends_with(']')
        && host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok()
    {
        return Some("http");
    }
    if is_explicit_domain_with_tld(host) {
        return Some("https");
    }
    None
}

/// Normalizes omnibox input into a navigable URL:
///
/// - Preserves explicit schemes (`https://`, `http://`, `about:`, `file:`, `javascript:`, `data:`,
///   etc.) and empty/control-character inputs verbatim so [`browser_core::NavigationPolicy`]
///   continues to enforce all scheme and SSRF security rules.
/// - Prepends `http://` to bare `localhost` and IPv4/IPv6 hosts (e.g., `localhost:8080`,
///   `127.0.0.1/admin`, `[::1]`) and `https://` to explicit `domain.tld` hosts (e.g., `google.com`,
///   `example.com/path`, `example.com:8443/api`).
/// - Routes non-URL queries (single words like `google` or `wikipedia`, or multi-word search
///   terms) to a percent-encoded search URL (`https://www.google.com/search?q=...`).
pub(crate) fn normalize_omnibox_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return trimmed.to_owned();
    }

    // Preserve dangerous/known explicit schemes even when followed by whitespace (e.g. "javascript: alert(1)").
    if let Some((before_colon, _)) = trimmed.split_once(':')
        && !before_colon.chars().any(char::is_whitespace)
        && is_known_uri_scheme(before_colon)
    {
        return trimmed.to_owned();
    }

    if !trimmed.chars().any(char::is_whitespace) {
        let authority_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
        let prefix = &trimmed[..authority_end];
        if !prefix.starts_with('[')
            && let Some((before_colon, after_colon)) = prefix.split_once(':')
        {
            let rest_after_colon = &trimmed[before_colon.len() + 1..];
            if rest_after_colon.starts_with("//") || is_known_uri_scheme(before_colon) {
                return trimmed.to_owned();
            }
            let valid_scheme_chars = !before_colon.is_empty()
                && before_colon
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                && before_colon
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'));
            let is_port = !after_colon.is_empty()
                && after_colon.bytes().all(|b| b.is_ascii_digit())
                && after_colon.parse::<u16>().is_ok();
            if valid_scheme_chars && !is_port {
                return trimmed.to_owned();
            }
        }

        if let Some(scheme) = classify_direct_authority_scheme(prefix) {
            return format!("{scheme}://{trimmed}");
        }
    }

    format!(
        "{DEFAULT_OMNIBOX_SEARCH_PREFIX}{}",
        percent_encode_query_component(trimmed)
    )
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
        let _ = self
            .browsing_history
            .record_visit(&final_url, title, Some(target_tab_id));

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
        self.sync_bookmarks_drawer();
        Ok(entry)
    }

    /// Removes a bookmark by [`BookmarkId`] and synchronizes the Bookmarks drawer model.
    pub fn remove_bookmark(&mut self, id: BookmarkId) -> Option<CoreBookmarkEntry> {
        let removed = self.bookmarks.remove(id);
        if removed.is_some() {
            self.sync_bookmarks_drawer();
        }
        removed
    }

    /// Removes a single browsing history visit by [`HistoryEntryId`] and synchronizes the
    /// History drawer model.
    pub fn remove_history_entry(&mut self, id: HistoryEntryId) -> bool {
        let removed = self.browsing_history.delete_entry(id);
        if removed {
            self.sync_history_drawer();
        }
        removed
    }

    /// Clears all visits from [`Self::browsing_history_store`] and synchronizes the History
    /// drawer model.
    pub fn clear_browsing_history(&mut self) -> usize {
        let removed = self.browsing_history.clear();
        self.sync_history_drawer();
        removed
    }

    /// Removes a tracked download by [`DownloadId`] and synchronizes the Downloads drawer model.
    pub fn remove_download(&mut self, id: DownloadId) -> Option<CoreDownloadItem> {
        let removed = self.downloads.remove(id);
        if removed.is_some() {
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
            let _ = self.bookmarks.remove_by_url(&url);
            self.sync_bookmarks_drawer();
            return Ok(None);
        }
        let entry = self.bookmarks.upsert(url, title, folder)?;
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
mod tests {
    use std::sync::{Arc, Mutex};

    #[cfg(feature = "desktop-profiles")]
    use browser_core::TrustLevel;
    use browser_core::{
        AuditEventKind, AuditOutcome, BrowserConfig, ClearBrowsingDataScope, CoreError,
        DownloadState, HookDecision, LifecycleEvent, LifecycleHook, MODERN_WEB_GUIDANCE_AGENT_NAME,
        MODERN_WEB_GUIDANCE_HUMAN_NAME, MODERN_WEB_GUIDANCE_LLM_NAME, SkillRegistry, TabManager,
        TabState, ViewportSize,
    };
    use browser_ui::browsing::{BrowserControlCommand, BrowserDrawerKind, DownloadStatus};
    use browser_ui::{ChromeFocusTarget, InputEvent, PointerButton};

    use crate::{AppHostTarget, BrowserApp};

    type DownloadEventLog = Arc<Mutex<Vec<(String, Option<String>)>>>;

    struct RecordingDownloadHook {
        events: DownloadEventLog,
    }

    impl LifecycleHook for RecordingDownloadHook {
        fn name(&self) -> &'static str {
            "recording-download-hook"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            if let LifecycleEvent::OnDownload { url, filename, .. } = event {
                self.events
                    .lock()
                    .expect("hook mutex")
                    .push((url.clone(), filename.clone()));
            }
            HookDecision::Continue
        }
    }

    fn desktop_app() -> BrowserApp {
        BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1440, 900, 1.0),
        )
    }

    #[test]
    fn omnibox_submission_validates_navigates_records_history_and_syncs_ui() {
        let mut app = desktop_app();
        assert!(!app.ui().navigation_state().can_go_back);
        assert!(!app.ui().navigation_state().can_go_forward);

        // Submit a valid HTTPS URL with a sensitive query parameter through the omnibox UI flow.
        app.ui_mut()
            .set_url_bar_draft("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2");
        app.ui_mut().set_focus(ChromeFocusTarget::UrlBar);
        let _ = app.handle_input_command(InputEvent::ActivateFocused);

        assert_eq!(
            app.tabs().active_tab().map(|t| t.url.as_str()),
            Some("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2")
        );
        assert!(app.ui().url_bar().is_secure);
        assert!(app.ui().navigation_state().can_go_back);
        assert!(!app.ui().navigation_state().can_go_forward);

        // History store and synced History drawer must redact sensitive query params.
        let history = app.browsing_history_store().list();
        assert_eq!(history.len(), 1);
        assert!(!history[0].url.contains("top_secret_99"));
        assert!(history[0].url.contains("access_token=[REDACTED]"));
        assert!(history[0].url.contains("page=2"));
        assert_eq!(app.ui().history().entries.len(), 1);
        assert!(!app.ui().history().entries[0].url.contains("top_secret_99"));

        // Policy-blocked SSRF, control-char, and javascript: URLs must be rejected and leave active tab unchanged.
        for blocked in [
            "javascript:alert(1)",
            "javascript: alert(1)",
            "data:text/html,<h1>x</h1>",
            "http://127.0.0.1/admin",
            "127.0.0.1/admin",
            "localhost",
            "localhost:8080",
            "[::1]",
            "   ",
            "https://example.org/bad\r\nheader",
        ] {
            assert!(
                matches!(
                    app.submit_omnibox_url(blocked),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected '{blocked}' to be blocked by NavigationPolicy"
            );
        }
        assert_eq!(
            app.tabs().active_tab().map(|t| t.url.as_str()),
            Some("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2")
        );
        assert_eq!(
            app.ui().url_bar().value,
            "https://www.rust-lang.org/learn?access_token=top_secret_99&page=2"
        );

        // Bare domains and host/path/port inputs normalize to https:// while explicit schemes stay intact.
        assert_eq!(
            app.submit_omnibox_url("google.com").expect("bare domain"),
            "https://google.com"
        );
        assert_eq!(
            app.submit_omnibox_url("example.com/docs?q=1")
                .expect("bare domain with path"),
            "https://example.com/docs?q=1"
        );
        assert_eq!(
            app.submit_omnibox_url("example.com:8443/api")
                .expect("bare domain with port"),
            "https://example.com:8443/api"
        );
        assert_eq!(
            app.submit_omnibox_url("http://example.org/plain")
                .expect("explicit http scheme preserved"),
            "http://example.org/plain"
        );
        assert_eq!(
            app.submit_omnibox_url("about:blank")
                .expect("about:blank preserved"),
            "about:blank"
        );

        // Single-word and multi-word non-URL queries resolve to percent-encoded Google Search URLs.
        assert_eq!(
            app.submit_omnibox_url("google")
                .expect("single-word search query"),
            "https://www.google.com/search?q=google"
        );
        assert_eq!(
            app.submit_omnibox_url("wikipedia")
                .expect("single-word wikipedia query"),
            "https://www.google.com/search?q=wikipedia"
        );
        assert_eq!(
            app.submit_omnibox_url("rust browser layout engine")
                .expect("multi-word search query"),
            "https://www.google.com/search?q=rust%20browser%20layout%20engine"
        );
        assert_eq!(
            app.submit_omnibox_url("c++ & rust? #1")
                .expect("special-character search query"),
            "https://www.google.com/search?q=c%2B%2B%20%26%20rust%3F%20%231"
        );
    }

    #[test]
    fn back_forward_reload_and_stop_shortcuts_update_tab_and_ui_state() {
        let mut app = desktop_app();
        app.navigate_active_tab("https://www.rust-lang.org")
            .expect("first navigation succeeds");
        app.navigate_active_tab("https://docs.rs")
            .expect("second navigation succeeds");

        assert!(app.ui().navigation_state().can_go_back);
        assert!(!app.ui().navigation_state().can_go_forward);

        // Alt+Left navigates back.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Alt+Left".to_owned(),
        });
        assert_eq!(
            app.tabs().active_tab().map(|t| t.url.as_str()),
            Some("https://www.rust-lang.org")
        );
        assert!(app.ui().navigation_state().can_go_back);
        assert!(app.ui().navigation_state().can_go_forward);

        // Alt+Right navigates forward.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Alt+Right".to_owned(),
        });
        assert_eq!(
            app.tabs().active_tab().map(|t| t.url.as_str()),
            Some("https://docs.rs")
        );
        assert!(app.ui().navigation_state().can_go_back);
        assert!(!app.ui().navigation_state().can_go_forward);

        // Ctrl+R runs synchronous reload and clears TabState::Loading on completion.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+R".to_owned(),
        });
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(!app.ui().navigation_state().is_loading);

        // Ctrl+Shift+S stops loading (TabState::Loading -> TabState::Ready).
        let active_id = app.tabs().active_tab().expect("active tab").id;
        app.tabs
            .set_tab_loading(active_id, true)
            .expect("set loading");
        app.sync_active_tab_navigation_state();
        assert!(app.ui().navigation_state().is_loading);
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Shift+S".to_owned(),
        });
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(!app.ui().navigation_state().is_loading);
    }

    #[test]
    fn new_tab_and_close_tab_shortcuts_and_pointer_controls_work() {
        let mut app = desktop_app();
        assert_eq!(app.tabs().list_tabs().len(), 1);

        // Ctrl+T opens a new tab.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+T".to_owned(),
        });
        assert_eq!(app.tabs().list_tabs().len(), 2);

        // Pointer click on New Tab button opens a third tab.
        let new_tab_rect = app.layout().new_tab_button_rect;
        let _ = app.handle_input_command(InputEvent::PointerClick {
            x: new_tab_rect.x as f32 + 4.0,
            y: new_tab_rect.y as f32 + 4.0,
            button: PointerButton::Primary,
        });
        assert_eq!(app.tabs().list_tabs().len(), 3);

        // Ctrl+W closes the active tab.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+W".to_owned(),
        });
        assert_eq!(app.tabs().list_tabs().len(), 2);
    }

    #[test]
    fn bookmarks_history_and_downloads_drawers_sync_and_toggle() {
        let mut app = desktop_app();
        let hook_events = Arc::new(Mutex::new(Vec::new()));
        app.register_hook(RecordingDownloadHook {
            events: Arc::clone(&hook_events),
        });

        app.navigate_active_tab("https://docs.rs/browser-app")
            .expect("navigate to docs.rs");

        // Toggle bookmark on and verify Bookmarks drawer sync.
        let added = app
            .toggle_bookmark_for_active_tab("Reference")
            .expect("toggle bookmark on")
            .expect("bookmark added");
        assert_eq!(app.bookmark_store().len(), 1);
        assert_eq!(app.ui().bookmarks().entries.len(), 1);
        assert_eq!(app.ui().bookmarks().entries[0].id, added.id.0);
        assert_eq!(
            app.ui().bookmarks().entries[0].folder.as_deref(),
            Some("Reference")
        );

        // Open Bookmarks drawer via Ctrl+Shift+O.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Shift+O".to_owned(),
        });
        assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::Bookmarks));

        // Toggle bookmark off removes it from both store and UI drawer.
        let removed = app
            .toggle_bookmark_for_active_tab("Reference")
            .expect("toggle bookmark off");
        assert!(removed.is_none());
        assert!(app.bookmark_store().is_empty());
        assert!(app.ui().bookmarks().entries.is_empty());

        // Open History drawer via Ctrl+H.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+H".to_owned(),
        });
        assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::History));
        assert_eq!(app.ui().history().entries.len(), 1);

        // Register download, verify OnDownload hook, update progress, and complete.
        assert!(
            app.register_download("https://docs.rs/a.pdf", "../evil.pdf", None)
                .is_err(),
            "path traversal filename must be rejected"
        );
        let dl = app
            .register_download(
                "https://docs.rs/guide.pdf?token=dl_secret",
                "guide.pdf",
                Some("application/pdf".to_owned()),
            )
            .expect("valid download registers");
        assert_eq!(app.download_registry().len(), 1);
        assert!(!dl.url.contains("dl_secret"));
        {
            let recorded = hook_events.lock().expect("hook mutex");
            assert_eq!(recorded.len(), 1);
            assert!(!recorded[0].0.contains("dl_secret"));
            assert_eq!(recorded[0].1.as_deref(), Some("guide.pdf"));
        }

        let _ = app
            .update_download_progress(dl.id, 512, Some(1024))
            .expect("progress updates");
        assert_eq!(
            app.ui().downloads().items[0].status,
            DownloadStatus::InProgress {
                received_bytes: 512,
                total_bytes: Some(1024),
            }
        );

        let completed = app.complete_download(dl.id, 1024).expect("completes");
        assert_eq!(
            completed.state,
            DownloadState::Completed { total_bytes: 1024 }
        );
        assert_eq!(
            app.ui().downloads().items[0].status,
            DownloadStatus::Completed
        );

        // Open Downloads drawer via Ctrl+J and close via Escape.
        let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+J".to_owned(),
        });
        assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::Downloads));
        let _ = app.handle_input_command(InputEvent::DismissOverlay);
        assert_eq!(app.ui().active_drawer(), None);
    }

    #[test]
    fn clear_browsing_data_history_clears_global_and_per_tab_stacks_without_leaking_urls() {
        let mut app = desktop_app();
        app.navigate_active_tab("https://example.org/private-page?token=secret123")
            .expect("nav 1");
        app.navigate_active_tab("https://docs.rs/secret-crate")
            .expect("nav 2");
        assert_eq!(app.browsing_history_store().len(), 2);
        assert!(app.ui().navigation_state().can_go_back);

        let scope = ClearBrowsingDataScope {
            history: true,
            ..ClearBrowsingDataScope::default()
        };
        let receipt = app.clear_browsing_data(scope);
        assert!(receipt.cleared_scope.history);
        assert!(app.browsing_history_store().is_empty());
        assert!(app.ui().history().entries.is_empty());
        assert!(!app.ui().navigation_state().can_go_back);
        assert!(!app.ui().navigation_state().can_go_forward);

        // Audit record must not leak raw URLs or secrets.
        let records = app.audit_sink().snapshot();
        let last = records.last().expect("audit record recorded");
        assert_eq!(last.event, AuditEventKind::DataErased);
        assert!(!last.summary.contains("example.org"));
        assert!(!last.summary.contains("secret123"));
        assert!(!last.summary.contains("secret-crate"));
        assert!(last.summary.contains("history_entries_cleared=2"));
    }

    #[test]
    fn builtin_modern_web_guidance_skills_register_when_enabled_and_respect_flag() {
        let app = desktop_app();
        assert!(
            app.skill_registry()
                .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
                .is_some()
        );
        assert!(
            app.skill_registry()
                .get(MODERN_WEB_GUIDANCE_AGENT_NAME)
                .is_some()
        );
        assert!(
            app.skill_registry()
                .get(MODERN_WEB_GUIDANCE_LLM_NAME)
                .is_some()
        );

        let mut disabled_cfg = BrowserConfig::default();
        disabled_cfg.agent.skills_enabled = false;
        let disabled_app = BrowserApp::new(
            AppHostTarget::Desktop,
            disabled_cfg,
            ViewportSize::new(1440, 900, 1.0),
        );
        assert!(
            disabled_app
                .skill_registry()
                .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
                .is_none()
        );
        assert!(disabled_app.skill_registry().list().is_empty());
    }

    #[cfg(feature = "desktop-profiles")]
    #[test]
    fn local_trusted_system_skill_directory_overrides_builtin_modern_web_guidance() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rust_browser_builtin_override_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("create temp skill dir");
        std::fs::write(
            temp_dir.join("SKILL.md"),
            "---\nname: modern-web-guidance-human\ndescription: \"Custom local override\"\naudience: human\ntriggers:\n  - on_navigate\n---\n\n# Local Override Body\n",
        )
        .expect("write override SKILL.md");

        let mut cfg = BrowserConfig::default();
        cfg.agent.skills_enabled = true;
        cfg.agent.skill_directories = vec![temp_dir.to_string_lossy().into_owned()];

        let app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1440, 900, 1.0),
        );

        let human = app
            .skill_registry()
            .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
            .expect("human skill exists");
        assert_eq!(human.description, "Custom local override");
        assert_eq!(human.trust, TrustLevel::UserDirect);
        // Other two built-in profiles remain registered.
        assert!(
            app.skill_registry()
                .get(MODERN_WEB_GUIDANCE_AGENT_NAME)
                .is_some()
        );
        assert!(
            app.skill_registry()
                .get(MODERN_WEB_GUIDANCE_LLM_NAME)
                .is_some()
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn startup_does_not_panic_when_policy_disables_fallback_and_rejects_homepage() {
        let mut cfg = BrowserConfig::default();
        cfg.navigation.allow_about_blank = false;
        cfg.default_homepage = "http://127.0.0.1/blocked-homepage".to_owned();

        // Must NOT panic.
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1440, 900, 1.0),
        );
        assert_eq!(app.status_summary().active_tab_count, 0);
        assert!(app.tabs().active_tab().is_none());

        // Redacted audit record must be recorded without leaking the raw homepage URL.
        let records = app.audit_sink().snapshot();
        assert!(!records.is_empty());
        assert_eq!(records[0].event, AuditEventKind::Navigation);
        assert!(matches!(records[0].outcome, AuditOutcome::Denied { .. }));
        assert!(!records[0].summary.contains("127.0.0.1"));
        assert!(!records[0].summary.contains("blocked-homepage"));

        // NewTab command with disabled fallback returns Err without panicking.
        assert!(matches!(
            app.handle_browser_control_command(BrowserControlCommand::NewTab),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Navigating to a valid public URL opens a tab cleanly.
        app.navigate_active_tab("https://www.rust-lang.org")
            .expect("valid URL opens tab cleanly");
        assert_eq!(app.status_summary().active_tab_count, 1);
    }
}
