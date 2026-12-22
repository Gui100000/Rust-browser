//! Core human browsing controls, tab navigation state, and drawer view models
//! (`Bookmarks`, `History`, and `Downloads`).

use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

/// Per-tab navigation state exposed to browser chrome controls and assistive technologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TabNavigationState {
    /// Whether the active tab can navigate backward in its session history.
    pub can_go_back: bool,
    /// Whether the active tab can navigate forward in its session history.
    pub can_go_forward: bool,
    /// Whether the active tab is currently loading a document or resource.
    pub is_loading: bool,
}

/// Identifies a toggleable browser utility drawer or side panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserDrawerKind {
    /// Saved bookmarks organizer drawer.
    Bookmarks,
    /// Visited browsing history drawer.
    History,
    /// Active and completed downloads drawer.
    Downloads,
    /// Live AI Inspector and step-by-step rollback panel.
    AiInspector,
    /// Segmented Action Log viewer and export/import panel.
    ActionLog,
}

impl BrowserDrawerKind {
    /// Returns the human-readable accessible landmark title for this drawer.
    #[must_use]
    pub const fn accessible_name(self) -> &'static str {
        match self {
            Self::Bookmarks => "Bookmarks",
            Self::History => "History",
            Self::Downloads => "Downloads",
            Self::AiInspector => "AI Inspector",
            Self::ActionLog => "Action Log",
        }
    }
}

/// Additive core browsing and drawer commands emitted by [`crate::HeadlessUiShell`].
///
/// Kept as a dedicated additive enum alongside [`crate::UiCommand`] so downstream crates
/// matching [`crate::UiCommand`] exhaustively remain 100% source-compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum BrowserControlCommand {
    /// Submits a URL or omnibox query for navigation in the active tab.
    NavigateToUrl {
        /// Target URL or trimmed omnibox input string.
        url: String,
    },
    /// Moves focus to the omnibox / URL bar for keyboard entry.
    FocusUrlBar,
    /// Navigates backward in the active tab's history.
    NavigateBack,
    /// Navigates forward in the active tab's history.
    NavigateForward,
    /// Reloads the current page in the active tab.
    ReloadPage,
    /// Stops an in-progress page load in the active tab.
    StopLoading,
    /// Opens a new browser tab.
    NewTab,
    /// Closes the tab identified by its numeric tab ID.
    CloseTab(u64),
    /// Opens or closes a specific browser drawer/panel.
    ToggleDrawer {
        /// Drawer or panel being toggled.
        drawer: BrowserDrawerKind,
        /// Resulting open state (`true` when opened, `false` when closed).
        open: bool,
    },
    /// Collapses or expands the docked tab sidebar (e.g., on Tablet or Desktop).
    ToggleTabSidebar {
        /// Resulting sidebar visibility (`true` when expanded, `false` when collapsed).
        visible: bool,
    },
    /// Opens and focuses the in-page Find-in-Page search bar.
    OpenFindInPage,
    /// Updates the active Find-in-Page search query and case-sensitivity flag.
    UpdateFindQuery {
        /// Raw or sanitized search query text.
        query: String,
        /// Whether case-sensitive matching is enabled.
        case_sensitive: bool,
    },
    /// Steps forward to the next in-page search match (with wrap-around).
    FindNextMatch,
    /// Steps backward to the previous in-page search match (with wrap-around).
    FindPreviousMatch,
    /// Closes the Find-in-Page bar and clears active search state.
    CloseFindInPage,
}

/// Hard upper bound on Find-in-Page query length in Unicode scalar values.
pub const MAX_FIND_QUERY_CHARS: usize = 512;

/// Toolkit-agnostic view model for the cross-platform Find-in-Page search bar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindInPageModel {
    /// Whether the Find-in-Page bar is currently open.
    pub is_open: bool,
    /// Sanitized, bounded search query text.
    #[serde(default)]
    pub query: String,
    /// Whether case-sensitive matching is enabled.
    #[serde(default)]
    pub case_sensitive: bool,
    /// Total number of visible matches on the active page (capped at engine limit).
    #[serde(default)]
    pub total_matches: usize,
    /// Zero-based index of the currently active match, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_match_index: Option<usize>,
    /// Semantic node ID of the currently active match, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_match_node_id: Option<u64>,
    /// Optional `[x, y, width, height]` document logical bounds of the active match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_match_bounds: Option<[f32; 4]>,
    /// `true` when additional matches existed beyond the bounded match cap.
    #[serde(default)]
    pub truncated: bool,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for FindInPageModel {
    fn default() -> Self {
        Self {
            is_open: false,
            query: String::new(),
            case_sensitive: false,
            total_matches: 0,
            active_match_index: None,
            active_match_node_id: None,
            active_match_bounds: None,
            truncated: false,
            lang: default_ui_language(),
        }
    }
}

impl FindInPageModel {
    /// Sanitizes and bounds a raw Find-in-Page query string to at most [`MAX_FIND_QUERY_CHARS`]
    /// Unicode scalar values, stripping ASCII control characters except spaces.
    #[must_use]
    pub fn sanitize_query(raw: &str) -> String {
        raw.chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(MAX_FIND_QUERY_CHARS)
            .collect()
    }

    /// Returns the compact visual match counter string (for example `"2 / 7"`, `"0 / 0"`, or `""`).
    #[must_use]
    pub fn counter_label(&self) -> String {
        if self.query.is_empty() {
            return String::new();
        }
        let suffix = if self.truncated { "+" } else { "" };
        if self.total_matches == 0 {
            "0 / 0".to_owned()
        } else {
            let current = self
                .active_match_index
                .map_or(1, |idx| idx.min(self.total_matches.saturating_sub(1)) + 1);
            format!("{current} / {}{suffix}", self.total_matches)
        }
    }

    /// Returns a plain-language polite screen-reader announcement describing the current match state.
    #[must_use]
    pub fn polite_announcement(&self) -> String {
        if !self.is_open {
            return "Find in page closed".to_owned();
        }
        if self.query.is_empty() {
            return "Find in page open".to_owned();
        }
        if self.total_matches == 0 {
            return "No matches found".to_owned();
        }
        let current = self
            .active_match_index
            .map_or(1, |idx| idx.min(self.total_matches.saturating_sub(1)) + 1);
        if self.truncated {
            format!("Match {current} of {} or more", self.total_matches)
        } else {
            format!("Match {current} of {}", self.total_matches)
        }
    }
}

/// A single saved bookmark displayed inside [`BookmarksDrawerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkEntry {
    /// Unique identifier for this bookmark.
    pub id: u64,
    /// Human-readable bookmark title.
    pub title: String,
    /// Target URL of the bookmark.
    pub url: String,
    /// Optional folder path or category label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// UTC creation timestamp in milliseconds since Unix epoch.
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Toolkit-agnostic view model for the Bookmarks drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarksDrawerModel {
    /// Saved bookmarks in display order.
    pub entries: Vec<BookmarkEntry>,
    /// Optional case-insensitive search filter query.
    #[serde(default)]
    pub filter_query: String,
    /// Currently selected index into [`Self::filtered_entries`], if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_index: Option<usize>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for BookmarksDrawerModel {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            filter_query: String::new(),
            selected_index: None,
            lang: default_ui_language(),
        }
    }
}

impl BookmarksDrawerModel {
    /// Adds a bookmark entry, replacing any existing bookmark with the same `id`.
    pub fn upsert_bookmark(&mut self, entry: BookmarkEntry) {
        if let Some(existing) = self.entries.iter_mut().find(|item| item.id == entry.id) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Removes the bookmark with `id`, returning `true` if one was removed.
    pub fn remove_bookmark(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|item| item.id != id);
        if self.entries.len() < before {
            self.reconcile_selection();
            true
        } else {
            false
        }
    }

    /// Updates the case-insensitive filter query and reconciles selection bounds.
    pub fn set_filter_query(&mut self, query: impl Into<String>) {
        self.filter_query = query.into();
        self.reconcile_selection();
    }

    /// Returns bookmarks matching [`Self::filter_query`] across title, URL, and folder.
    #[must_use]
    pub fn filtered_entries(&self) -> Vec<&BookmarkEntry> {
        let needle = self.filter_query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|entry| {
                entry.title.to_ascii_lowercase().contains(&needle)
                    || entry.url.to_ascii_lowercase().contains(&needle)
                    || entry
                        .folder
                        .as_deref()
                        .is_some_and(|folder| folder.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    fn reconcile_selection(&mut self) {
        let len = self.filtered_entries().len();
        self.selected_index = self.selected_index.filter(|&idx| idx < len);
    }
}

/// A single visited page entry displayed inside [`HistoryDrawerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Unique identifier for this history item.
    pub id: u64,
    /// Display title of the visited page.
    pub title: String,
    /// Visited URL.
    pub url: String,
    /// UTC timestamp of the most recent visit in milliseconds.
    #[serde(default)]
    pub visited_at_ms: u64,
    /// Number of visits recorded for this entry.
    #[serde(default = "default_visit_count")]
    pub visit_count: u32,
}

const fn default_visit_count() -> u32 {
    1
}

/// Toolkit-agnostic view model for the History drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryDrawerModel {
    /// Visited history entries (most-recent first by convention).
    pub entries: Vec<HistoryEntry>,
    /// Optional case-insensitive search filter query.
    #[serde(default)]
    pub filter_query: String,
    /// Currently selected index into [`Self::filtered_entries`], if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_index: Option<usize>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for HistoryDrawerModel {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            filter_query: String::new(),
            selected_index: None,
            lang: default_ui_language(),
        }
    }
}

impl HistoryDrawerModel {
    /// Prepends a newly visited page to the history list.
    pub fn record_visit(&mut self, entry: HistoryEntry) {
        self.entries.insert(0, entry);
    }

    /// Removes a single history entry by `id`, returning `true` if removed.
    pub fn remove_entry(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|item| item.id != id);
        if self.entries.len() < before {
            self.reconcile_selection();
            true
        } else {
            false
        }
    }

    /// Clears all history entries and resets selection.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.selected_index = None;
    }

    /// Updates the case-insensitive search filter query.
    pub fn set_filter_query(&mut self, query: impl Into<String>) {
        self.filter_query = query.into();
        self.reconcile_selection();
    }

    /// Returns history entries matching [`Self::filter_query`] across title and URL.
    #[must_use]
    pub fn filtered_entries(&self) -> Vec<&HistoryEntry> {
        let needle = self.filter_query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|entry| {
                entry.title.to_ascii_lowercase().contains(&needle)
                    || entry.url.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    fn reconcile_selection(&mut self) {
        let len = self.filtered_entries().len();
        self.selected_index = self.selected_index.filter(|&idx| idx < len);
    }
}

/// Transfer status for an item in [`DownloadsDrawerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DownloadStatus {
    /// Download is currently active.
    InProgress {
        /// Bytes received so far.
        received_bytes: u64,
        /// Expected total size in bytes, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_bytes: Option<u64>,
    },
    /// Download completed successfully.
    Completed,
    /// Download was paused by the user.
    Paused,
    /// Download was cancelled by the user.
    Cancelled,
    /// Download failed with a diagnostic error message.
    Failed {
        /// Human-readable error explanation.
        reason: String,
    },
}

/// A single download item displayed inside [`DownloadsDrawerModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadItem {
    /// Unique identifier for this download.
    pub id: u64,
    /// Target display filename (without untrusted path traversal segments).
    pub filename: String,
    /// Source URL from which the download originated.
    pub source_url: String,
    /// Current transfer status.
    pub status: DownloadStatus,
}

/// Toolkit-agnostic view model for the Downloads drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadsDrawerModel {
    /// Tracked download items in display order.
    pub items: Vec<DownloadItem>,
    /// Currently selected index into [`Self::items`], if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_index: Option<usize>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for DownloadsDrawerModel {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            selected_index: None,
            lang: default_ui_language(),
        }
    }
}

impl DownloadsDrawerModel {
    /// Inserts a new download item or updates an existing item with the same `id`.
    pub fn upsert_download(&mut self, item: DownloadItem) {
        if let Some(existing) = self.items.iter_mut().find(|entry| entry.id == item.id) {
            *existing = item;
        } else {
            self.items.insert(0, item);
        }
    }

    /// Removes a download item by `id`, returning `true` if removed.
    pub fn remove_download(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|item| item.id != id);
        if self.items.len() < before {
            self.selected_index = self.selected_index.filter(|&idx| idx < self.items.len());
            true
        } else {
            false
        }
    }

    /// Returns the count of downloads currently in [`DownloadStatus::InProgress`].
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| matches!(item.status, DownloadStatus::InProgress { .. }))
            .count()
    }
}

/// Display-safe summary of an active human pre-authorization grant surfaced in Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthGrantSummary {
    /// Unique identifier for this grant used when revoking it.
    pub grant_id: String,
    /// Normalized target origin or domain covered by this grant.
    pub origin: String,
    /// Action kind permitted by this grant (exact match or `"*"`).
    pub action_kind: String,
    /// Optional agent actor identifier scoped to this grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Human operator rationale recorded when this grant was approved.
    #[serde(default)]
    pub human_rationale: String,
    /// Human-readable lifetime/budget summary (e.g., `"Once"`, `"3 remaining"`, `"Session"`, `"Permanent"`).
    pub duration_label: String,
    /// Human-readable maximum risk ceiling (e.g., `"Low"`, `"Medium"`, `"High"`, `"Critical"`).
    pub max_risk_label: String,
}

impl PreAuthGrantSummary {
    /// Returns `true` if `query` is empty/whitespace or matches `origin`, `action_kind`, `actor`,
    /// or `human_rationale` case-insensitively.
    #[must_use]
    pub fn matches_search_query(&self, query: &str) -> bool {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        self.origin.to_ascii_lowercase().contains(&needle)
            || self.action_kind.to_ascii_lowercase().contains(&needle)
            || self
                .actor
                .as_deref()
                .is_some_and(|actor| actor.to_ascii_lowercase().contains(&needle))
            || self.human_rationale.to_ascii_lowercase().contains(&needle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmarks_history_and_downloads_drawers_manage_items_and_filters() {
        let mut bookmarks = BookmarksDrawerModel::default();
        bookmarks.upsert_bookmark(BookmarkEntry {
            id: 1,
            title: "Rust Lang".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Dev".to_owned()),
            created_at_ms: 1_000,
        });
        bookmarks.upsert_bookmark(BookmarkEntry {
            id: 2,
            title: "Docs.rs".to_owned(),
            url: "https://docs.rs".to_owned(),
            folder: Some("Reference".to_owned()),
            created_at_ms: 2_000,
        });
        bookmarks.set_filter_query("dev");
        assert_eq!(bookmarks.filtered_entries().len(), 1);
        assert_eq!(bookmarks.filtered_entries()[0].id, 1);
        assert!(bookmarks.remove_bookmark(1));
        assert!(bookmarks.filtered_entries().is_empty());

        let mut history = HistoryDrawerModel::default();
        history.record_visit(HistoryEntry {
            id: 10,
            title: "Example".to_owned(),
            url: "https://example.org".to_owned(),
            visited_at_ms: 100,
            visit_count: 1,
        });
        history.record_visit(HistoryEntry {
            id: 11,
            title: "Rust Book".to_owned(),
            url: "https://doc.rust-lang.org/book/".to_owned(),
            visited_at_ms: 200,
            visit_count: 2,
        });
        history.set_filter_query("book");
        assert_eq!(history.filtered_entries().len(), 1);
        assert_eq!(history.filtered_entries()[0].id, 11);
        history.clear();
        assert!(history.entries.is_empty());

        let mut downloads = DownloadsDrawerModel::default();
        downloads.upsert_download(DownloadItem {
            id: 1,
            filename: "report.pdf".to_owned(),
            source_url: "https://example.org/report.pdf".to_owned(),
            status: DownloadStatus::InProgress {
                received_bytes: 512,
                total_bytes: Some(1024),
            },
        });
        assert_eq!(downloads.active_count(), 1);
        downloads.upsert_download(DownloadItem {
            id: 1,
            filename: "report.pdf".to_owned(),
            source_url: "https://example.org/report.pdf".to_owned(),
            status: DownloadStatus::Completed,
        });
        assert_eq!(downloads.active_count(), 0);
        assert!(downloads.remove_download(1));
        assert!(downloads.items.is_empty());
    }
}
