//! Platform-agnostic, bounded core browsing data stores.
//!
//! Provides zero-new-dependency, `Send + Sync`, `#![forbid(unsafe_code)]` stores for:
//!
//! - [`BookmarkStore`]: validated, searchable bookmarks with folder organization and upsert.
//! - [`BrowsingHistoryStore`]: bounded FIFO ring buffer of visited pages with query-string
//!   and fragment secret redaction and single/time-range/full deletion.
//! - [`DownloadRegistry`]: bounded download lifecycle tracker with fail-closed filename
//!   sanitization preventing path-traversal and Windows device-name attacks.

use std::collections::VecDeque;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;
use crate::tab::TabId;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of bookmarks retained by [`BookmarkStore`].
pub const DEFAULT_BOOKMARK_CAPACITY: usize = 2048;

/// Default maximum number of visits retained by [`BrowsingHistoryStore`].
pub const DEFAULT_HISTORY_CAPACITY: usize = 4096;

/// Default maximum number of downloads retained by [`DownloadRegistry`].
pub const DEFAULT_DOWNLOAD_CAPACITY: usize = 512;

/// Maximum permitted byte length of a sanitized download filename.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 255;

/// Sensitive URL query-string and fragment parameter names whose values are redacted
/// before persisting browsing history or download metadata.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "client_secret",
    "code",
    "cookie",
    "credential",
    "id_token",
    "jwt",
    "key",
    "oauth_token",
    "passwd",
    "password",
    "private_key",
    "pwd",
    "refresh_token",
    "secret",
    "session",
    "session_id",
    "session_token",
    "sid",
    "sig",
    "signature",
    "token",
];

/// Windows reserved device filenames rejected by [`sanitize_download_filename`].
const WINDOWS_RESERVED_FILENAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Redacts sensitive query-string and fragment parameter values from `url`.
///
/// Non-sensitive query parameters and ordinary fragment anchors (without `key=value` pairs)
/// are preserved intact.
///
/// # Examples
///
/// ```
/// use browser_core::redact_url_query_secrets;
///
/// let safe = redact_url_query_secrets(
///     "https://example.org/callback?access_token=gho_secret123&page=2#id_token=jwt_xyz",
/// );
/// assert!(!safe.contains("gho_secret123"));
/// assert!(!safe.contains("jwt_xyz"));
/// assert!(safe.contains("access_token=[REDACTED]"));
/// assert!(safe.contains("page=2"));
/// assert!(safe.contains("id_token=[REDACTED]"));
/// ```
#[must_use]
pub fn redact_url_query_secrets(url: &str) -> String {
    let (before_frag, frag_opt) = match url.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (url, None),
    };

    let (base, query_opt) = match before_frag.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (before_frag, None),
    };

    let mut out = String::with_capacity(url.len());
    out.push_str(base);

    if let Some(query) = query_opt {
        out.push('?');
        out.push_str(&redact_param_pairs(query));
    }

    if let Some(frag) = frag_opt {
        out.push('#');
        if frag.contains('=') {
            out.push_str(&redact_param_pairs(frag));
        } else {
            out.push_str(frag);
        }
    }

    out
}

fn redact_param_pairs(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for (idx, pair) in segment.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, value)) = pair.split_once('=') {
            if !value.is_empty() && is_sensitive_query_key(key) {
                out.push_str(key);
                out.push_str("=[REDACTED]");
            } else {
                out.push_str(pair);
            }
        } else {
            out.push_str(pair);
        }
    }
    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    let trimmed = key.trim();
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|sensitive| trimmed.eq_ignore_ascii_case(sensitive))
}

/// Returns `true` if `ch` is a Unicode bidirectional control character (Trojan Source / RLO
/// spoofing) or an invisible zero-width format character that must be stripped from download
/// filenames.
const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        // Unicode bidirectional control characters
        '\u{061C}' // ARABIC LETTER MARK
            | '\u{200E}' // LEFT-TO-RIGHT MARK
            | '\u{200F}' // RIGHT-TO-LEFT MARK
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
            // Zero-width and invisible format characters
            | '\u{00AD}' // SOFT HYPHEN
            | '\u{200B}'..='\u{200D}' // ZWSP, ZWNJ, ZWJ
            | '\u{2060}' // WORD JOINER
            | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE / BOM
    )
}

/// Validates and sanitizes a candidate download filename, failing closed on path traversal,
/// separators, control characters, percent-encoded traversal, or Windows reserved names.
///
/// Unicode bidirectional control characters (e.g., `\u{202E}` RLO) and zero-width format
/// characters are stripped to prevent extension spoofing, and leading dots (`.`) are
/// stripped so downloads cannot create hidden dotfiles on Unix filesystems (falling back
/// safely to `"download"` if nothing remains after sanitization).
///
/// # Errors
///
/// Returns [`CoreError::ConfigError`] if the filename is empty, exceeds
/// [`MAX_DOWNLOAD_FILENAME_LEN`], contains path separators or traversal sequences, contains
/// control characters or colons, ends with a dot, or matches a Windows reserved device name.
///
/// # Examples
///
/// ```
/// use browser_core::sanitize_download_filename;
///
/// assert_eq!(
///     sanitize_download_filename("report-2026.pdf").expect("valid filename"),
///     "report-2026.pdf"
/// );
/// assert_eq!(
///     sanitize_download_filename("invoice_\u{202E}fdp.exe").expect("bidi stripped"),
///     "invoice_fdp.exe"
/// );
/// assert_eq!(
///     sanitize_download_filename(".bashrc").expect("leading dot stripped"),
///     "bashrc"
/// );
/// assert!(sanitize_download_filename("../etc/passwd").is_err());
/// assert!(sanitize_download_filename("nested/file.txt").is_err());
/// assert!(sanitize_download_filename("CON.txt").is_err());
/// ```
pub fn sanitize_download_filename(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "download filename must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_DOWNLOAD_FILENAME_LEN {
        return Err(CoreError::ConfigError(
            "download filename exceeds maximum permitted length".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '\0'))
    {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path separator or control character".to_owned(),
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") || trimmed.ends_with('.') {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path traversal or trailing dot".to_owned(),
        ));
    }

    let raw_lower = trimmed.to_ascii_lowercase();
    if raw_lower.contains("%2f") || raw_lower.contains("%5c") || raw_lower.contains("%2e%2e") {
        return Err(CoreError::ConfigError(
            "download filename contains percent-encoded path traversal".to_owned(),
        ));
    }

    // Strip Unicode bidirectional control and zero-width format characters, then re-validate
    // fail-closed so invisible characters cannot smuggle traversal sequences or trailing dots.
    let stripped: String = trimmed
        .chars()
        .filter(|&ch| !is_bidi_or_zero_width(ch))
        .collect();
    let stripped = stripped.trim();

    if stripped == "." || stripped == ".." || stripped.contains("..") || stripped.ends_with('.') {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path traversal or trailing dot".to_owned(),
        ));
    }

    let stripped_lower = stripped.to_ascii_lowercase();
    if stripped_lower.contains("%2f")
        || stripped_lower.contains("%5c")
        || stripped_lower.contains("%2e%2e")
    {
        return Err(CoreError::ConfigError(
            "download filename contains percent-encoded path traversal".to_owned(),
        ));
    }

    // Neutralize leading dots (and any interleaved leading whitespace) to prevent hidden dotfiles.
    let neutralized = stripped
        .trim_start_matches(|ch: char| ch == '.' || ch.is_whitespace())
        .trim_end();

    if neutralized.is_empty() {
        return Ok("download".to_owned());
    }

    let lower = neutralized.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower);
    if WINDOWS_RESERVED_FILENAMES.contains(&stem) {
        return Err(CoreError::ConfigError(
            "download filename uses a reserved device name".to_owned(),
        ));
    }

    Ok(neutralized.to_owned())
}

// ============================================================================
// BookmarkStore
// ============================================================================

/// Unique identifier for a stored bookmark entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BookmarkId(pub u64);

/// Validated bookmark record stored in [`BookmarkStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkEntry {
    /// Unique monotonic identifier assigned by the store.
    pub id: BookmarkId,
    /// Validated target URL of the bookmark.
    pub url: String,
    /// Display title of the bookmark (defaults to [`Self::url`] when omitted).
    pub title: String,
    /// Optional folder name (empty string for root/unfiled bookmarks).
    pub folder: String,
    /// UTC timestamp in milliseconds when the bookmark was first created.
    pub created_at_ms: u64,
    /// UTC timestamp in milliseconds when the bookmark was last updated.
    pub updated_at_ms: u64,
}

#[derive(Debug)]
struct BookmarkStoreState {
    entries: VecDeque<BookmarkEntry>,
    max_entries: usize,
    next_id: u64,
}

/// Thread-safe, bounded bookmark store with [`NavigationPolicy`] URL validation.
///
/// When the store reaches capacity and a new URL is inserted, the oldest bookmark is evicted
/// to maintain strict memory bounds. Updating an existing URL via [`Self::upsert`] updates
/// the entry in place without consuming additional capacity.
#[derive(Debug)]
pub struct BookmarkStore {
    state: RwLock<BookmarkStoreState>,
    navigation_policy: NavigationPolicy,
}

impl Default for BookmarkStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BookmarkStore {
    /// Creates a new [`BookmarkStore`] with [`DEFAULT_BOOKMARK_CAPACITY`] and the default
    /// [`NavigationPolicy`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_BOOKMARK_CAPACITY)
    }

    /// Creates a new [`BookmarkStore`] bounded to at most `max_entries` bookmarks.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BookmarkStoreState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_BOOKMARK_CAPACITY)),
                max_entries,
                next_id: 1,
            }),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced when adding or updating bookmarks.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the maximum number of bookmarks retained by this store.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of bookmarks currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no bookmarks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Adds a new bookmark or updates an existing bookmark matching the validated `url`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation,
    /// or [`CoreError::ConfigError`] if the store capacity is zero.
    pub fn upsert(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Result<BookmarkEntry, CoreError> {
        let raw_url = url.into();
        let validated_url = self.navigation_policy.validate_url(&raw_url)?.into_inner();
        let raw_title = title.into();
        let clean_title = if raw_title.trim().is_empty() {
            validated_url.clone()
        } else {
            raw_title.trim().to_owned()
        };
        let clean_folder = folder.into().trim().to_owned();
        let now = current_utc_timestamp_ms();

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard
            .entries
            .iter_mut()
            .find(|entry| entry.url == validated_url)
        {
            existing.title = clean_title;
            existing.folder = clean_folder;
            existing.updated_at_ms = now;
            return Ok(existing.clone());
        }

        if guard.max_entries == 0 {
            return Err(CoreError::ConfigError(
                "bookmark store capacity is zero".to_owned(),
            ));
        }

        while guard.entries.len() >= guard.max_entries {
            guard.entries.pop_front();
        }

        let id = BookmarkId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let entry = BookmarkEntry {
            id,
            url: validated_url,
            title: clean_title,
            folder: clean_folder,
            created_at_ms: now,
            updated_at_ms: now,
        };
        guard.entries.push_back(entry.clone());
        Ok(entry)
    }

    /// Retrieves a bookmark by its [`BookmarkId`].
    #[must_use]
    pub fn get(&self, id: BookmarkId) -> Option<BookmarkEntry> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
    }

    /// Retrieves a bookmark by its exact URL string.
    #[must_use]
    pub fn get_by_url(&self, url: &str) -> Option<BookmarkEntry> {
        let trimmed = url.trim();
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .find(|entry| entry.url == trimmed)
            .cloned()
    }

    /// Removes and returns the bookmark identified by `id`, if present.
    #[must_use]
    pub fn remove(&self, id: BookmarkId) -> Option<BookmarkEntry> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard.entries.iter().position(|entry| entry.id == id)?;
        guard.entries.remove(pos)
    }

    /// Removes and returns the bookmark matching `url`, if present.
    #[must_use]
    pub fn remove_by_url(&self, url: &str) -> Option<BookmarkEntry> {
        let trimmed = url.trim();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard
            .entries
            .iter()
            .position(|entry| entry.url == trimmed)?;
        guard.entries.remove(pos)
    }

    /// Returns all retained bookmarks in deterministic insertion order.
    #[must_use]
    pub fn list(&self) -> Vec<BookmarkEntry> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .cloned()
            .collect()
    }

    /// Returns all bookmarks belonging to `folder` (case-insensitive match).
    #[must_use]
    pub fn list_by_folder(&self, folder: &str) -> Vec<BookmarkEntry> {
        let target = folder.trim();
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.folder.eq_ignore_ascii_case(target))
            .cloned()
            .collect()
    }

    /// Searches bookmarks by case-insensitive substring match against title, URL, or folder.
    ///
    /// An empty or whitespace-only `query` returns all bookmarks.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<BookmarkEntry> {
        let needle = query.trim().to_ascii_lowercase();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if needle.is_empty() {
            return guard.entries.iter().cloned().collect();
        }
        guard
            .entries
            .iter()
            .filter(|entry| {
                entry.title.to_ascii_lowercase().contains(&needle)
                    || entry.url.to_ascii_lowercase().contains(&needle)
                    || entry.folder.to_ascii_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    /// Removes all bookmarks from the store and returns the number of removed entries.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        removed
    }
}

// ============================================================================
// BrowsingHistoryStore
// ============================================================================

/// Unique identifier for a recorded browsing history visit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HistoryEntryId(pub u64);

/// Redacted browsing history visit record stored in [`BrowsingHistoryStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowsingHistoryEntry {
    /// Unique monotonic identifier assigned by the store.
    pub id: HistoryEntryId,
    /// Validated URL with sensitive query-string and fragment secrets redacted.
    pub url: String,
    /// Redacted display title of the visited page.
    pub title: String,
    /// UTC timestamp in milliseconds when the visit occurred.
    pub visited_at_ms: u64,
    /// Optional [`TabId`] in which the visit occurred.
    pub tab_id: Option<TabId>,
}

#[derive(Debug)]
struct BrowsingHistoryState {
    entries: VecDeque<BrowsingHistoryEntry>,
    max_entries: usize,
    next_id: u64,
}

/// Thread-safe, bounded ring-buffer store of browsing history visits.
///
/// Validates all URLs via [`NavigationPolicy`] and automatically redacts sensitive query-string
/// and fragment parameters via [`redact_url_query_secrets`] before persistence.
#[derive(Debug)]
pub struct BrowsingHistoryStore {
    state: RwLock<BrowsingHistoryState>,
    navigation_policy: NavigationPolicy,
}

impl Default for BrowsingHistoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowsingHistoryStore {
    /// Creates a new [`BrowsingHistoryStore`] with [`DEFAULT_HISTORY_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_HISTORY_CAPACITY)
    }

    /// Creates a new [`BrowsingHistoryStore`] bounded to at most `max_entries` visits.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BrowsingHistoryState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_HISTORY_CAPACITY)),
                max_entries,
                next_id: 1,
            }),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced when recording visits.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the maximum number of history visits retained by this ring buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of history visits currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no history visits are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records a page visit stamped with the current UTC millisecond timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation.
    pub fn record_visit(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        tab_id: Option<TabId>,
    ) -> Result<BrowsingHistoryEntry, CoreError> {
        self.record_visit_at(url, title, tab_id, current_utc_timestamp_ms())
    }

    /// Records a page visit with an explicit `visited_at_ms` UTC timestamp.
    ///
    /// Sensitive query-string and fragment parameters are redacted via
    /// [`redact_url_query_secrets`] before storage. When full, the oldest entry is evicted.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation.
    pub fn record_visit_at(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        tab_id: Option<TabId>,
        visited_at_ms: u64,
    ) -> Result<BrowsingHistoryEntry, CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let redacted_url = redact_url_query_secrets(validated.as_str());

        let raw_title = title.into();
        let safe_title = if raw_title.trim().is_empty() {
            redacted_url.clone()
        } else {
            redact_sensitive_text(raw_title.trim())
        };

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let id = HistoryEntryId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);

        let entry = BrowsingHistoryEntry {
            id,
            url: redacted_url,
            title: safe_title,
            visited_at_ms,
            tab_id,
        };

        if guard.max_entries > 0 {
            while guard.entries.len() >= guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry.clone());
        }

        Ok(entry)
    }

    /// Returns all retained history entries ordered most-recent first.
    #[must_use]
    pub fn list(&self) -> Vec<BrowsingHistoryEntry> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .rev()
            .cloned()
            .collect()
    }

    /// Searches history entries by case-insensitive substring match against title or URL,
    /// ordered most-recent first.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<BrowsingHistoryEntry> {
        let needle = query.trim().to_ascii_lowercase();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if needle.is_empty() {
            return guard.entries.iter().rev().cloned().collect();
        }
        guard
            .entries
            .iter()
            .rev()
            .filter(|entry| {
                entry.title.to_ascii_lowercase().contains(&needle)
                    || entry.url.to_ascii_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    /// Deletes a single history entry by its [`HistoryEntryId`].
    ///
    /// Returns `true` if the entry was found and removed.
    pub fn delete_entry(&self, id: HistoryEntryId) -> bool {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = guard.entries.iter().position(|entry| entry.id == id) {
            guard.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Deletes all history entries whose `visited_at_ms` falls within `[start_ms, end_ms]`
    /// (inclusive) and returns the number of removed entries.
    pub fn delete_time_range(&self, start_ms: u64, end_ms: u64) -> usize {
        if start_ms > end_ms {
            return 0;
        }
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard
            .entries
            .retain(|entry| entry.visited_at_ms < start_ms || entry.visited_at_ms > end_ms);
        before.saturating_sub(guard.entries.len())
    }

    /// Deletes all history entries and returns the number of removed entries.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        removed
    }
}

// ============================================================================
// DownloadRegistry
// ============================================================================

/// Unique identifier for a tracked download item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DownloadId(pub u64);

/// Lifecycle state of a tracked download item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DownloadState {
    /// Download has been registered and is awaiting transfer start.
    Pending,
    /// Download is actively transferring bytes.
    InProgress {
        /// Number of bytes received so far.
        bytes_received: u64,
        /// Optional expected total byte length if known.
        total_bytes: Option<u64>,
    },
    /// Download completed successfully.
    Completed {
        /// Final byte size of the completed download.
        total_bytes: u64,
    },
    /// Download failed with a redacted diagnostic reason.
    Failed {
        /// Redacted error explanation.
        reason: String,
    },
    /// Download was canceled before completion.
    Canceled,
}

impl DownloadState {
    /// Returns `true` if this state is terminal (`Completed`, `Failed`, or `Canceled`).
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. } | Self::Failed { .. } | Self::Canceled
        )
    }
}

/// Metadata and lifecycle state of a tracked download in [`DownloadRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadItem {
    /// Unique monotonic identifier assigned by the registry.
    pub id: DownloadId,
    /// Validated source URL with sensitive query-string secrets redacted.
    pub url: String,
    /// Sanitized, single-component destination filename.
    pub filename: String,
    /// Optional MIME media type reported for the download.
    pub mime_type: Option<String>,
    /// Current lifecycle state of the download.
    pub state: DownloadState,
    /// UTC timestamp in milliseconds when the download was registered.
    pub started_at_ms: u64,
    /// UTC timestamp in milliseconds when the download state was last updated.
    pub updated_at_ms: u64,
}

#[derive(Debug)]
struct DownloadRegistryState {
    items: VecDeque<DownloadItem>,
    max_entries: usize,
    next_id: u64,
}

/// Thread-safe, bounded registry of browser downloads with URL validation and fail-closed
/// filename path-traversal rejection.
#[derive(Debug)]
pub struct DownloadRegistry {
    state: RwLock<DownloadRegistryState>,
    navigation_policy: NavigationPolicy,
}

impl Default for DownloadRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloadRegistry {
    /// Creates a new [`DownloadRegistry`] with [`DEFAULT_DOWNLOAD_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DOWNLOAD_CAPACITY)
    }

    /// Creates a new [`DownloadRegistry`] bounded to at most `max_entries` downloads.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(DownloadRegistryState {
                items: VecDeque::with_capacity(max_entries.min(DEFAULT_DOWNLOAD_CAPACITY)),
                max_entries,
                next_id: 1,
            }),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced when registering downloads.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the maximum number of downloads retained by this registry.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of downloads currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .len()
    }

    /// Returns `true` when no downloads are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a new download after validating `url` and sanitizing `filename`.
    ///
    /// When the registry is at capacity, the oldest terminal download is evicted first;
    /// if all entries are active, the oldest entry is evicted.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation,
    /// or [`CoreError::ConfigError`] if `filename` fails [`sanitize_download_filename`] or the
    /// registry capacity is zero.
    pub fn register(
        &self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<DownloadItem, CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let safe_url = redact_url_query_secrets(validated.as_str());
        let safe_filename = sanitize_download_filename(&filename.into())?;
        let clean_mime = mime_type.and_then(|m| {
            let trimmed = m.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        let now = current_utc_timestamp_ms();

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if guard.max_entries == 0 {
            return Err(CoreError::ConfigError(
                "download registry capacity is zero".to_owned(),
            ));
        }

        while guard.items.len() >= guard.max_entries {
            if let Some(pos) = guard.items.iter().position(|item| item.state.is_terminal()) {
                guard.items.remove(pos);
            } else {
                guard.items.pop_front();
            }
        }

        let id = DownloadId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let item = DownloadItem {
            id,
            url: safe_url,
            filename: safe_filename,
            mime_type: clean_mime,
            state: DownloadState::Pending,
            started_at_ms: now,
            updated_at_ms: now,
        };
        guard.items.push_back(item.clone());
        Ok(item)
    }

    /// Updates transfer progress for an active download.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn update_progress(
        &self,
        id: DownloadId,
        bytes_received: u64,
        total_bytes: Option<u64>,
    ) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id:?} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot update progress of a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::InProgress {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Marks an active download as [`DownloadState::Completed`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn mark_completed(
        &self,
        id: DownloadId,
        total_bytes: u64,
    ) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id:?} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot complete a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Completed { total_bytes };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Marks an active download as [`DownloadState::Failed`] with a redacted reason.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn mark_failed(
        &self,
        id: DownloadId,
        reason: impl Into<String>,
    ) -> Result<DownloadItem, CoreError> {
        let safe_reason = redact_sensitive_text(reason.into().trim());
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id:?} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot fail a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Failed {
            reason: safe_reason,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Cancels an active download, transitioning it to [`DownloadState::Canceled`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn cancel(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id:?} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot cancel a finished or already canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Canceled;
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Retrieves a download item by its [`DownloadId`].
    #[must_use]
    pub fn get(&self, id: DownloadId) -> Option<DownloadItem> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    /// Removes and returns the download item identified by `id`, if present.
    #[must_use]
    pub fn remove(&self, id: DownloadId) -> Option<DownloadItem> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let pos = guard.items.iter().position(|item| item.id == id)?;
        guard.items.remove(pos)
    }

    /// Returns all tracked downloads ordered most-recent first.
    #[must_use]
    pub fn list(&self) -> Vec<DownloadItem> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .items
            .iter()
            .rev()
            .cloned()
            .collect()
    }

    /// Removes all terminal (`Completed`, `Failed`, `Canceled`) downloads and returns the
    /// number of removed items.
    pub fn clear_finished(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.items.len();
        guard.items.retain(|item| !item.state.is_terminal());
        before.saturating_sub(guard.items.len())
    }

    /// Removes all downloads from the registry and returns the number of removed items.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.items.len();
        guard.items.clear();
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn stores_are_send_and_sync() {
        assert_send_sync::<BookmarkStore>();
        assert_send_sync::<BrowsingHistoryStore>();
        assert_send_sync::<DownloadRegistry>();
    }

    #[test]
    fn bookmark_store_crud_upsert_search_and_capacity_eviction() {
        let store = BookmarkStore::with_capacity(2);
        assert!(store.is_empty());
        assert_eq!(store.capacity(), 2);

        let b1 = store
            .upsert("https://rust-lang.org", "Rust Programming", "Dev")
            .expect("insert b1");
        let b2 = store
            .upsert("https://docs.rs", "Docs.rs", "Reference")
            .expect("insert b2");
        assert_eq!(store.len(), 2);

        // Upsert existing URL updates in place without evicting.
        let b1_updated = store
            .upsert(
                "https://rust-lang.org",
                "The Rust Language",
                "Bookmarks Bar",
            )
            .expect("upsert b1");
        assert_eq!(b1_updated.id, b1.id);
        assert_eq!(b1_updated.title, "The Rust Language");
        assert_eq!(b1_updated.folder, "Bookmarks Bar");
        assert_eq!(store.len(), 2);

        // Search by title, URL, and folder (case-insensitive).
        assert_eq!(store.search("rust language").len(), 1);
        assert_eq!(store.search("DOCS.RS").len(), 1);
        assert_eq!(store.search("bookmarks bar").len(), 1);
        assert_eq!(store.search("   ").len(), 2);
        assert_eq!(store.list_by_folder("reference").len(), 1);

        // Inserting a third distinct URL evicts the oldest entry (b1).
        let b3 = store
            .upsert("https://crates.io", "Crates.io", "Dev")
            .expect("insert b3");
        assert_eq!(store.len(), 2);
        assert!(store.get(b1.id).is_none());
        assert!(store.get(b2.id).is_some());
        assert!(store.get(b3.id).is_some());

        // Remove by ID and by URL.
        assert_eq!(store.remove(b2.id).map(|b| b.id), Some(b2.id));
        assert_eq!(
            store.remove_by_url("https://crates.io").map(|b| b.id),
            Some(b3.id)
        );
        assert!(store.is_empty());
    }

    #[test]
    fn bookmark_store_rejects_invalid_and_ssrf_urls() {
        let store = BookmarkStore::new();
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/admin",
            "http://[::1]/secret",
            "",
        ] {
            assert!(
                matches!(
                    store.upsert(bad_url, "Bad", "Folder"),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "BookmarkStore must reject '{bad_url}'"
            );
        }
        assert!(store.is_empty());
    }

    #[test]
    fn history_store_redacts_query_and_fragment_secrets() {
        let store = BrowsingHistoryStore::new();
        let entry = store
            .record_visit_at(
                "https://example.org/auth?access_token=topsecret123&api_key=k_live_999&page=4#id_token=jwt_secret&state=ok",
                "Callback token=title_secret",
                Some(TabId(1)),
                1_700_000_000_000,
            )
            .expect("visit recorded");

        assert!(!entry.url.contains("topsecret123"));
        assert!(!entry.url.contains("k_live_999"));
        assert!(!entry.url.contains("jwt_secret"));
        assert!(entry.url.contains("access_token=[REDACTED]"));
        assert!(entry.url.contains("api_key=[REDACTED]"));
        assert!(entry.url.contains("page=4"));
        assert!(entry.url.contains("id_token=[REDACTED]"));
        assert!(entry.url.contains("state=ok"));
        assert!(!entry.title.contains("title_secret"));

        // Plain fragment anchors without '=' are preserved verbatim.
        let anchor_entry = store
            .record_visit_at(
                "https://example.org/guide#getting-started",
                "Guide",
                None,
                1_700_000_000_100,
            )
            .expect("anchor visit recorded");
        assert_eq!(
            anchor_entry.url,
            "https://example.org/guide#getting-started"
        );
    }

    #[test]
    fn history_store_search_eviction_and_deletion_modes() {
        let store = BrowsingHistoryStore::with_capacity(3);
        let e1 = store
            .record_visit_at("https://example.org/1", "First Page", None, 100)
            .expect("e1");
        let e2 = store
            .record_visit_at("https://example.org/2", "Second Rust Page", None, 200)
            .expect("e2");
        let e3 = store
            .record_visit_at("https://example.org/3", "Third Page", None, 300)
            .expect("e3");
        let e4 = store
            .record_visit_at("https://example.org/4", "Fourth Rust Page", None, 400)
            .expect("e4");

        // Bounded ring evicted e1; list is ordered most-recent first.
        let listed = store.list();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].id, e4.id);
        assert_eq!(listed[1].id, e3.id);
        assert_eq!(listed[2].id, e2.id);
        assert!(!store.delete_entry(e1.id));

        // Search matches case-insensitively.
        let matches = store.search("rust");
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].id, e4.id);
        assert_eq!(matches[1].id, e2.id);

        // Delete time range [200, 300] removes e2 and e3, leaving e4.
        assert_eq!(store.delete_time_range(200, 300), 2);
        assert_eq!(store.len(), 1);
        assert_eq!(store.list()[0].id, e4.id);

        // Single delete and clear.
        assert!(store.delete_entry(e4.id));
        assert!(store.is_empty());

        store
            .record_visit_at("https://example.org/5", "Five", None, 500)
            .expect("e5");
        assert_eq!(store.clear(), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn history_store_rejects_ssrf_and_dangerous_urls() {
        let store = BrowsingHistoryStore::new();
        for bad_url in [
            "http://169.254.169.254/ssrf",
            "http://localhost/private",
            "javascript:void(0)",
            "data:text/html,hi",
        ] {
            assert!(matches!(
                store.record_visit(bad_url, "Bad", None),
                Err(CoreError::NavigationBlocked(_))
            ));
        }
        assert!(store.is_empty());
    }

    #[test]
    fn download_registry_lifecycle_cancel_remove_and_capacity() {
        let registry = DownloadRegistry::with_capacity(2);
        let d1 = registry
            .register(
                "https://example.org/file.zip?token=secret_dl",
                "archive-2026.zip",
                Some("application/zip".to_owned()),
            )
            .expect("register d1");
        assert_eq!(d1.state, DownloadState::Pending);
        assert!(!d1.url.contains("secret_dl"));
        assert!(d1.url.contains("token=[REDACTED]"));

        let d1 = registry
            .update_progress(d1.id, 512, Some(1024))
            .expect("progress");
        assert_eq!(
            d1.state,
            DownloadState::InProgress {
                bytes_received: 512,
                total_bytes: Some(1024),
            }
        );

        let d1 = registry.mark_completed(d1.id, 1024).expect("complete");
        assert_eq!(d1.state, DownloadState::Completed { total_bytes: 1024 });

        // Terminal downloads reject further state transitions.
        assert!(matches!(
            registry.update_progress(d1.id, 2048, Some(2048)),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.cancel(d1.id),
            Err(CoreError::InvalidTransition(_))
        ));

        let d2 = registry
            .register("https://example.org/a.pdf", "doc.pdf", None)
            .expect("register d2");
        let d2 = registry.cancel(d2.id).expect("cancel d2");
        assert_eq!(d2.state, DownloadState::Canceled);

        // Registering d3 at capacity=2 evicts oldest terminal item (d1).
        let d3 = registry
            .register("https://example.org/b.pdf", "notes.pdf", None)
            .expect("register d3");
        assert_eq!(registry.len(), 2);
        assert!(registry.get(d1.id).is_none());
        assert!(registry.get(d2.id).is_some());
        assert!(registry.get(d3.id).is_some());

        // Mark d3 failed and verify secret redaction in failure reason.
        let d3 = registry
            .mark_failed(d3.id, "upstream error Authorization: Bearer secret_tok_42")
            .expect("fail d3");
        match &d3.state {
            DownloadState::Failed { reason } => {
                assert!(!reason.contains("secret_tok_42"));
                assert!(reason.contains("[REDACTED]"));
            }
            other => panic!("expected Failed state, got {other:?}"),
        }

        // Remove single item and clear finished.
        assert!(registry.remove(d2.id).is_some());
        assert_eq!(registry.clear_finished(), 1);
        assert!(registry.is_empty());
    }

    #[test]
    fn download_registry_rejects_path_traversal_and_unsafe_filenames() {
        let registry = DownloadRegistry::new();
        let bad_filenames = [
            "",
            "   ",
            ".",
            "..",
            "../etc/passwd",
            "..\\windows\\system32\\cmd.exe",
            "sub/dir/file.txt",
            "sub\\dir\\file.txt",
            "C:\\Users\\alice\\evil.exe",
            "report.pdf:Zone.Identifier",
            "bad\0name.txt",
            "line\nbreak.txt",
            "file..traversal.txt",
            "trailing-dot.",
            "%2e%2e%2fpasswd",
            "foo%2fbar.txt",
            "foo%5cbar.txt",
            "CON",
            "con.txt",
            "NUL",
            "COM1.pdf",
            "lpt9.zip",
        ];

        for bad_name in bad_filenames {
            assert!(
                matches!(
                    registry.register("https://example.org/file", bad_name, None),
                    Err(CoreError::ConfigError(_))
                ),
                "DownloadRegistry must reject unsafe filename '{bad_name}'"
            );
        }

        // Oversized filename (> 255 bytes) is also rejected.
        let oversized = "a".repeat(MAX_DOWNLOAD_FILENAME_LEN + 1);
        assert!(matches!(
            registry.register("https://example.org/file", oversized, None),
            Err(CoreError::ConfigError(_))
        ));

        // SSRF URL is rejected.
        assert!(matches!(
            registry.register("http://169.254.169.254/meta", "meta.txt", None),
            Err(CoreError::NavigationBlocked(_))
        ));
        assert!(registry.is_empty());
    }

    #[test]
    fn sanitize_download_filename_strips_bidi_zero_width_and_neutralizes_dotfiles() {
        // RLO extension spoofing and all Unicode bidi control / zero-width codepoints are stripped.
        assert_eq!(
            sanitize_download_filename("invoice_\u{202E}fdp.exe").expect("RLO stripped"),
            "invoice_fdp.exe"
        );
        let all_bidi_and_zw = "\u{061C}a\u{200E}b\u{200F}c\u{202A}d\u{202B}e\u{202C}f\
            \u{202D}g\u{202E}h\u{2066}i\u{2067}j\u{2068}k\u{2069}l\
            \u{200B}m\u{200C}n\u{200D}o\u{2060}p\u{FEFF}q\u{00AD}r.txt";
        assert_eq!(
            sanitize_download_filename(all_bidi_and_zw).expect("all bidi/zw stripped"),
            "abcdefghijklmnopqr.txt"
        );

        // Leading dots (including after bidi/zero-width or interleaved spaces) are neutralized.
        assert_eq!(
            sanitize_download_filename(".bashrc").expect("dotfile neutralized"),
            "bashrc"
        );
        assert_eq!(
            sanitize_download_filename(".env").expect("dotfile neutralized"),
            "env"
        );
        assert_eq!(
            sanitize_download_filename(".ssh").expect("dotfile neutralized"),
            "ssh"
        );
        assert_eq!(
            sanitize_download_filename("\u{202E}.env").expect("bidi + dotfile neutralized"),
            "env"
        );
        assert_eq!(
            sanitize_download_filename("\u{FEFF}.bashrc").expect("BOM + dotfile neutralized"),
            "bashrc"
        );
        assert_eq!(
            sanitize_download_filename(". .env").expect("spaced dotfile neutralized"),
            "env"
        );

        // Input containing only bidi/zero-width characters falls back safely to "download".
        assert_eq!(
            sanitize_download_filename("\u{202E}").expect("bidi-only fallback"),
            "download"
        );
        assert_eq!(
            sanitize_download_filename("\u{200B}\u{200E}\u{2066}\u{FEFF}")
                .expect("invisible-only fallback"),
            "download"
        );

        // Invisible chars or leading dots cannot smuggle traversal, trailing dots, or reserved names.
        for smuggled in [
            ".\u{200B}.",
            ".\u{202E}.",
            "file.\u{202E}",
            "CO\u{200B}N.txt",
            "\u{202E}NUL",
            ".CON",
            ".prn.txt",
            "a%2\u{200B}fb.txt",
            "%2e\u{202E}%2e",
        ] {
            assert!(
                matches!(
                    sanitize_download_filename(smuggled),
                    Err(CoreError::ConfigError(_))
                ),
                "sanitize_download_filename must reject smuggled payload '{smuggled:?}'"
            );
        }
    }
}
