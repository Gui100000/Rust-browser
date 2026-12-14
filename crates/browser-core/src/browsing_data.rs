//! Core browsing data stores: bookmarks, global visit history, and download tracking.
//!
//! All stores in this module are 100% Pure Rust (`#![forbid(unsafe_code)]`), thread-safe
//! (`Send + Sync`), bounded in memory, and enforce centralized [`NavigationPolicy`] validation
//! and [`TrustLevel::UntrustedWebContent`] provenance labeling without external dependencies.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::rights::split_http_origin_and_path;
use crate::tab::{ClearBrowsingDataScope, TabId};
use crate::taint::{TaintedValue, TrustLevel};
use crate::url_policy::NavigationPolicy;

/// Current JSON schema version used by [`BookmarkStore::export_json`] and [`BookmarkStore::import_json`].
pub const BOOKMARK_EXPORT_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of bookmarks stored in a [`BookmarkStore`].
pub const DEFAULT_MAX_BOOKMARKS: usize = 10_000;

/// Maximum byte size accepted by [`BookmarkStore::import_json`] to prevent unbounded allocations.
pub const MAX_BOOKMARK_IMPORT_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum number of visit entries retained in a [`BrowsingHistoryStore`].
pub const DEFAULT_MAX_HISTORY_ENTRIES: usize = 50_000;

/// Default maximum number of download records retained in a [`DownloadRegistry`].
pub const DEFAULT_MAX_DOWNLOADS: usize = 1_024;

/// Maximum sanitized download filename length in UTF-8 bytes.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 255;

/// Maximum JSON nesting depth accepted by the built-in Pure-Rust JSON parser.
const MAX_JSON_DEPTH: usize = 32;

/// Default navigation policy for persisted browsing stores (HTTP/HTTPS only, SSRF-protected,
/// rejecting `javascript:`, `data:`, `file:`, and `about:blank`).
fn default_browsing_store_policy() -> NavigationPolicy {
    NavigationPolicy {
        allow_about_blank: false,
        ..NavigationPolicy::default()
    }
}

/// Normalizes an origin string (or full HTTP(S) URL) to lowercase `scheme://host[:port]`.
fn normalize_origin(input: &str) -> Option<String> {
    if let Some((origin, _)) = split_http_origin_and_path(input) {
        return Some(origin);
    }
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// BookmarkStore
// ---------------------------------------------------------------------------

/// Unique identifier for a saved bookmark within a [`BookmarkStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BookmarkId(pub u64);

/// Saved web bookmark with folder organization, tags, and UTC timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    /// Unique identifier of this bookmark.
    pub id: BookmarkId,
    /// Validated HTTP(S) target URL.
    pub url: String,
    /// Human-readable display title.
    pub title: String,
    /// Logical folder name or path (empty string for root).
    pub folder: String,
    /// Normalized deduplicated tag labels.
    pub tags: Vec<String>,
    /// UTC Unix timestamp in milliseconds when the bookmark was created.
    pub created_at_ms: u64,
    /// UTC Unix timestamp in milliseconds when the bookmark was last updated.
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone)]
struct BookmarkStoreInner {
    next_id: u64,
    bookmarks: BTreeMap<BookmarkId, Bookmark>,
}

/// Bounded, thread-safe (`Send + Sync`) bookmark registry with URL policy validation,
/// folder/tag organization, search, and pure-Rust JSON export/import.
///
/// # Examples
///
/// ```
/// use browser_core::BookmarkStore;
///
/// let store = BookmarkStore::new();
/// let bm = store
///     .add(
///         "https://www.rust-lang.org",
///         "Rust",
///         "Dev",
///         vec!["systems".to_owned()],
///     )
///     .expect("valid HTTPS bookmark");
/// assert_eq!(store.search("rust").len(), 1);
///
/// let json = store.export_json();
/// let restored = BookmarkStore::new();
/// assert_eq!(restored.import_json(&json).expect("valid JSON"), 1);
/// assert_eq!(restored.list()[0].url, bm.url);
/// ```
#[derive(Debug)]
pub struct BookmarkStore {
    max_bookmarks: usize,
    policy: NavigationPolicy,
    inner: RwLock<BookmarkStoreInner>,
}

impl Default for BookmarkStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BookmarkStore {
    /// Creates an empty [`BookmarkStore`] with [`DEFAULT_MAX_BOOKMARKS`] capacity and fail-closed
    /// SSRF/scheme validation.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_BOOKMARKS)
    }

    /// Creates an empty [`BookmarkStore`] with an explicit maximum bookmark capacity.
    #[must_use]
    pub fn with_capacity(max_bookmarks: usize) -> Self {
        Self {
            max_bookmarks,
            policy: default_browsing_store_policy(),
            inner: RwLock::new(BookmarkStoreInner {
                next_id: 1,
                bookmarks: BTreeMap::new(),
            }),
        }
    }

    /// Overrides the [`NavigationPolicy`] enforced on bookmark additions, updates, and imports.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Returns the configured maximum bookmark capacity.
    #[must_use]
    pub const fn max_bookmarks(&self) -> usize {
        self.max_bookmarks
    }

    /// Adds a new validated bookmark to the store.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation
    /// (for example `javascript:`, `data:`, `file:`, or private/SSRF targets), or
    /// [`CoreError::InvalidTransition`] if the store has reached [`Self::max_bookmarks`].
    pub fn add(
        &self,
        url: impl AsRef<str>,
        title: impl Into<String>,
        folder: impl Into<String>,
        tags: Vec<String>,
    ) -> Result<Bookmark, CoreError> {
        let validated_url = self.policy.validate_url(url.as_ref())?.into_inner();
        let raw_title = title.into();
        let resolved_title = if raw_title.trim().is_empty() {
            validated_url.clone()
        } else {
            raw_title.trim().to_owned()
        };
        let normalized_folder = folder.into().trim().to_owned();
        let normalized_tags = normalize_tags(tags);
        let now = current_utc_timestamp_ms();

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.bookmarks.len() >= self.max_bookmarks {
            return Err(CoreError::InvalidTransition(format!(
                "bookmark store capacity of {} exceeded",
                self.max_bookmarks
            )));
        }

        let id = BookmarkId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let bookmark = Bookmark {
            id,
            url: validated_url,
            title: resolved_title,
            folder: normalized_folder,
            tags: normalized_tags,
            created_at_ms: now,
            updated_at_ms: now,
        };
        guard.bookmarks.insert(id, bookmark.clone());
        Ok(bookmark)
    }

    /// Retrieves a bookmark by its [`BookmarkId`].
    #[must_use]
    pub fn get(&self, id: BookmarkId) -> Option<Bookmark> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.bookmarks.get(&id).cloned()
    }

    /// Updates one or more fields on an existing bookmark identified by `id`.
    ///
    /// If `url` is `Some`, it is validated through [`NavigationPolicy`] before mutating state.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if the new URL is rejected, or
    /// [`CoreError::InvalidTransition`] if `id` does not exist.
    pub fn update(
        &self,
        id: BookmarkId,
        url: Option<&str>,
        title: Option<String>,
        folder: Option<String>,
        tags: Option<Vec<String>>,
    ) -> Result<Bookmark, CoreError> {
        let validated_url = match url {
            Some(raw) => Some(self.policy.validate_url(raw)?.into_inner()),
            None => None,
        };

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let bm = guard
            .bookmarks
            .get_mut(&id)
            .ok_or_else(|| CoreError::InvalidTransition(format!("bookmark {:?} not found", id)))?;

        if let Some(new_url) = validated_url {
            bm.url = new_url;
        }
        if let Some(new_title) = title {
            let trimmed = new_title.trim();
            bm.title = if trimmed.is_empty() {
                bm.url.clone()
            } else {
                trimmed.to_owned()
            };
        }
        if let Some(new_folder) = folder {
            bm.folder = new_folder.trim().to_owned();
        }
        if let Some(new_tags) = tags {
            bm.tags = normalize_tags(new_tags);
        }
        bm.updated_at_ms = current_utc_timestamp_ms();
        Ok(bm.clone())
    }

    /// Removes and returns the bookmark with `id`, if present.
    #[must_use]
    pub fn remove(&self, id: BookmarkId) -> Option<Bookmark> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.bookmarks.remove(&id)
    }

    /// Returns all bookmarks in deterministic [`BookmarkId`] order.
    #[must_use]
    pub fn list(&self) -> Vec<Bookmark> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.bookmarks.values().cloned().collect()
    }

    /// Returns all bookmarks matching `folder` (case-insensitive trimmed match).
    #[must_use]
    pub fn list_in_folder(&self, folder: &str) -> Vec<Bookmark> {
        let target = folder.trim();
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .bookmarks
            .values()
            .filter(|bm| bm.folder.eq_ignore_ascii_case(target))
            .cloned()
            .collect()
    }

    /// Returns all bookmarks containing `tag` (case-insensitive trimmed match).
    #[must_use]
    pub fn list_by_tag(&self, tag: &str) -> Vec<Bookmark> {
        let target = tag.trim();
        if target.is_empty() {
            return Vec::new();
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .bookmarks
            .values()
            .filter(|bm| bm.tags.iter().any(|t| t.eq_ignore_ascii_case(target)))
            .cloned()
            .collect()
    }

    /// Searches bookmarks case-insensitively across `title`, `url`, `folder`, and `tags`.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<Bookmark> {
        let needle = query.trim().to_ascii_lowercase();
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if needle.is_empty() {
            return guard.bookmarks.values().cloned().collect();
        }
        guard
            .bookmarks
            .values()
            .filter(|bm| {
                bm.title.to_ascii_lowercase().contains(&needle)
                    || bm.url.to_ascii_lowercase().contains(&needle)
                    || bm.folder.to_ascii_lowercase().contains(&needle)
                    || bm
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&needle))
            })
            .cloned()
            .collect()
    }

    /// Returns the number of bookmarks currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.bookmarks.len()
    }

    /// Returns `true` if no bookmarks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all bookmarks and returns the number of entries cleared.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let count = guard.bookmarks.len();
        guard.bookmarks.clear();
        count
    }

    /// Exports all bookmarks as a versioned RFC 8259 JSON bundle.
    #[must_use]
    pub fn export_json(&self) -> String {
        let bookmarks = self.list();
        let mut out = String::with_capacity(bookmarks.len().saturating_mul(128) + 64);
        let _ = write!(
            out,
            "{{\"schema_version\":{},\"bookmarks\":[",
            BOOKMARK_EXPORT_SCHEMA_VERSION
        );
        for (idx, bm) in bookmarks.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"url\":");
            push_json_string(&mut out, &bm.url);
            out.push_str(",\"title\":");
            push_json_string(&mut out, &bm.title);
            out.push_str(",\"folder\":");
            push_json_string(&mut out, &bm.folder);
            out.push_str(",\"tags\":[");
            for (t_idx, tag) in bm.tags.iter().enumerate() {
                if t_idx > 0 {
                    out.push(',');
                }
                push_json_string(&mut out, tag);
            }
            let _ = write!(
                out,
                "],\"created_at_ms\":{},\"updated_at_ms\":{}}}",
                bm.created_at_ms, bm.updated_at_ms
            );
        }
        out.push_str("]}");
        out
    }

    /// Imports bookmarks from a JSON bundle produced by [`Self::export_json`].
    ///
    /// Validation is all-or-nothing: every bookmark URL is checked against [`NavigationPolicy`]
    /// and capacity is verified before any entries are inserted.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the JSON is oversized, malformed, or uses an
    /// unsupported schema version; [`CoreError::NavigationBlocked`] if any bookmark URL fails
    /// validation; or [`CoreError::InvalidTransition`] if importing would exceed capacity.
    pub fn import_json(&self, raw_json: &str) -> Result<usize, CoreError> {
        if raw_json.len() > MAX_BOOKMARK_IMPORT_BYTES {
            return Err(CoreError::ConfigError(format!(
                "bookmark JSON exceeds maximum size of {MAX_BOOKMARK_IMPORT_BYTES} bytes"
            )));
        }

        let stripped = raw_json.strip_prefix('\u{feff}').unwrap_or(raw_json);
        let parsed = parse_json(stripped)?;
        let JsonValue::Object(root) = parsed else {
            return Err(CoreError::ConfigError(
                "bookmark JSON root must be an object".to_owned(),
            ));
        };

        if let Some(version_val) = root.get("schema_version") {
            let version = match version_val {
                JsonValue::Number(n) => n.parse::<u32>().map_err(|_| {
                    CoreError::ConfigError("invalid bookmark schema_version".to_owned())
                })?,
                _ => {
                    return Err(CoreError::ConfigError(
                        "bookmark schema_version must be an integer".to_owned(),
                    ));
                }
            };
            if version != BOOKMARK_EXPORT_SCHEMA_VERSION {
                return Err(CoreError::ConfigError(format!(
                    "unsupported bookmark schema_version {version}"
                )));
            }
        }

        let Some(JsonValue::Array(items)) = root.get("bookmarks") else {
            return Err(CoreError::ConfigError(
                "bookmark JSON is missing a 'bookmarks' array".to_owned(),
            ));
        };

        let now = current_utc_timestamp_ms();
        let mut staged: Vec<Bookmark> = Vec::with_capacity(items.len());

        for (idx, item) in items.iter().enumerate() {
            let JsonValue::Object(obj) = item else {
                return Err(CoreError::ConfigError(format!(
                    "bookmark entry {idx} must be a JSON object"
                )));
            };

            let raw_url = match obj.get("url") {
                Some(JsonValue::String(s)) => s.as_str(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "bookmark entry {idx} is missing string field 'url'"
                    )));
                }
            };
            let validated_url = self.policy.validate_url(raw_url)?.into_inner();

            let title = match obj.get("title") {
                Some(JsonValue::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
                None | Some(JsonValue::Null) | Some(JsonValue::String(_)) => validated_url.clone(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "bookmark entry {idx} has non-string field 'title'"
                    )));
                }
            };

            let folder = match obj.get("folder") {
                Some(JsonValue::String(s)) => s.trim().to_owned(),
                None | Some(JsonValue::Null) => String::new(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "bookmark entry {idx} has non-string field 'folder'"
                    )));
                }
            };

            let tags = match obj.get("tags") {
                Some(JsonValue::Array(arr)) => {
                    let mut parsed_tags = Vec::with_capacity(arr.len());
                    for tag_val in arr {
                        match tag_val {
                            JsonValue::String(s) => parsed_tags.push(s.clone()),
                            _ => {
                                return Err(CoreError::ConfigError(format!(
                                    "bookmark entry {idx} contains non-string tag"
                                )));
                            }
                        }
                    }
                    normalize_tags(parsed_tags)
                }
                None | Some(JsonValue::Null) => Vec::new(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "bookmark entry {idx} has non-array field 'tags'"
                    )));
                }
            };

            let created_at_ms =
                parse_optional_u64(obj.get("created_at_ms"), "created_at_ms", idx)?.unwrap_or(now);
            let updated_at_ms = parse_optional_u64(obj.get("updated_at_ms"), "updated_at_ms", idx)?
                .unwrap_or(created_at_ms);

            staged.push(Bookmark {
                id: BookmarkId(0),
                url: validated_url,
                title,
                folder,
                tags,
                created_at_ms,
                updated_at_ms,
            });
        }

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.bookmarks.len().saturating_add(staged.len()) > self.max_bookmarks {
            return Err(CoreError::InvalidTransition(format!(
                "importing {} bookmarks would exceed capacity of {}",
                staged.len(),
                self.max_bookmarks
            )));
        }

        let imported = staged.len();
        for mut bm in staged {
            let id = BookmarkId(guard.next_id);
            guard.next_id = guard.next_id.saturating_add(1);
            bm.id = id;
            guard.bookmarks.insert(id, bm);
        }
        Ok(imported)
    }
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn parse_optional_u64(
    val: Option<&JsonValue>,
    field: &str,
    idx: usize,
) -> Result<Option<u64>, CoreError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(n)) => n.parse::<u64>().map(Some).map_err(|_| {
            CoreError::ConfigError(format!(
                "bookmark entry {idx} has invalid integer field '{field}'"
            ))
        }),
        _ => Err(CoreError::ConfigError(format!(
            "bookmark entry {idx} has non-integer field '{field}'"
        ))),
    }
}

// ---------------------------------------------------------------------------
// BrowsingHistoryStore
// ---------------------------------------------------------------------------

/// Unique identifier for a recorded history visit within a [`BrowsingHistoryStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VisitId(pub u64);

/// Single recorded page visit in global browsing history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitEntry {
    /// Unique identifier of this visit record.
    pub id: VisitId,
    /// Validated visited URL.
    pub url: String,
    /// Page title recorded at the time of the visit.
    pub title: String,
    /// UTC Unix timestamp in milliseconds when the visit occurred.
    pub timestamp_ms: u64,
    /// Cumulative visit count recorded for [`Self::url`] at the time of this visit.
    pub visit_count: u64,
    /// Optional [`TabId`] in which this visit occurred.
    pub tab_id: Option<TabId>,
}

#[derive(Debug, Clone)]
struct BrowsingHistoryInner {
    next_id: u64,
    entries: VecDeque<VisitEntry>,
    url_counts: HashMap<String, u64>,
}

/// Bounded, thread-safe (`Send + Sync`) global visit history store supporting search by
/// query/origin, selective deletion by ID/origin/time-range, and GDPR/CCPA scoped erasure.
///
/// # Examples
///
/// ```
/// use browser_core::{BrowsingHistoryStore, ClearBrowsingDataScope, TabId};
///
/// let history = BrowsingHistoryStore::new();
/// let visit = history
///     .record_visit_at("https://example.org/docs", "Docs", 1_700_000_000_000, Some(TabId(1)))
///     .expect("valid URL");
/// assert_eq!(visit.visit_count, 1);
/// assert_eq!(history.search("docs").len(), 1);
///
/// let erased = history.apply_erasure_scope(ClearBrowsingDataScope::session_only());
/// assert_eq!(erased, 1);
/// assert!(history.is_empty());
/// ```
#[derive(Debug)]
pub struct BrowsingHistoryStore {
    max_entries: usize,
    policy: NavigationPolicy,
    inner: RwLock<BrowsingHistoryInner>,
}

impl Default for BrowsingHistoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowsingHistoryStore {
    /// Creates an empty [`BrowsingHistoryStore`] with [`DEFAULT_MAX_HISTORY_ENTRIES`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_HISTORY_ENTRIES)
    }

    /// Creates an empty [`BrowsingHistoryStore`] with an explicit maximum entry bound.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries,
            policy: default_browsing_store_policy(),
            inner: RwLock::new(BrowsingHistoryInner {
                next_id: 1,
                entries: VecDeque::new(),
                url_counts: HashMap::new(),
            }),
        }
    }

    /// Overrides the [`NavigationPolicy`] enforced when recording visits.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Returns the configured maximum number of retained visit entries.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Records a visit at the current UTC timestamp.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation.
    pub fn record_visit(
        &self,
        url: impl AsRef<str>,
        title: impl Into<String>,
        tab_id: Option<TabId>,
    ) -> Result<VisitEntry, CoreError> {
        self.record_visit_at(url, title, current_utc_timestamp_ms(), tab_id)
    }

    /// Records a visit with an explicit UTC millisecond timestamp.
    ///
    /// When the store is at [`Self::max_entries`], the oldest entry is evicted.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation.
    pub fn record_visit_at(
        &self,
        url: impl AsRef<str>,
        title: impl Into<String>,
        timestamp_ms: u64,
        tab_id: Option<TabId>,
    ) -> Result<VisitEntry, CoreError> {
        let validated_url = self.policy.validate_url(url.as_ref())?.into_inner();
        let raw_title = title.into();
        let resolved_title = if raw_title.trim().is_empty() {
            validated_url.clone()
        } else {
            raw_title.trim().to_owned()
        };

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let id = VisitId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);

        let count_entry = guard.url_counts.entry(validated_url.clone()).or_insert(0);
        *count_entry = count_entry.saturating_add(1);
        let visit_count = *count_entry;

        let entry = VisitEntry {
            id,
            url: validated_url,
            title: resolved_title,
            timestamp_ms,
            visit_count,
            tab_id,
        };

        if self.max_entries > 0 {
            while guard.entries.len() >= self.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry.clone());
        }

        Ok(entry)
    }

    /// Retrieves a single visit entry by [`VisitId`].
    #[must_use]
    pub fn get(&self, id: VisitId) -> Option<VisitEntry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.iter().find(|entry| entry.id == id).cloned()
    }

    /// Returns all retained visits ordered newest-first.
    #[must_use]
    pub fn list(&self) -> Vec<VisitEntry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.iter().rev().cloned().collect()
    }

    /// Searches visits case-insensitively by `title` or `url`, returning matches newest-first.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<VisitEntry> {
        let needle = query.trim().to_ascii_lowercase();
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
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

    /// Returns all visits whose normalized HTTP(S) origin matches `origin`, newest-first.
    #[must_use]
    pub fn search_by_origin(&self, origin: &str) -> Vec<VisitEntry> {
        let Some(target_origin) = normalize_origin(origin) else {
            return Vec::new();
        };
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .iter()
            .rev()
            .filter(|entry| {
                split_http_origin_and_path(&entry.url)
                    .is_some_and(|(entry_origin, _)| entry_origin == target_origin)
            })
            .cloned()
            .collect()
    }

    /// Deletes a single visit entry by [`VisitId`]. Returns `true` if an entry was removed.
    pub fn delete_by_id(&self, id: VisitId) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.entries.len();
        guard.entries.retain(|entry| entry.id != id);
        let removed = before - guard.entries.len();
        if removed > 0 {
            recompute_url_counts(&mut guard);
        }
        removed > 0
    }

    /// Deletes all visits matching the normalized HTTP(S) `origin` and returns the removed count.
    pub fn delete_by_origin(&self, origin: &str) -> usize {
        let Some(target_origin) = normalize_origin(origin) else {
            return 0;
        };
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.entries.len();
        guard.entries.retain(|entry| {
            split_http_origin_and_path(&entry.url)
                .is_none_or(|(entry_origin, _)| entry_origin != target_origin)
        });
        let removed = before - guard.entries.len();
        if removed > 0 {
            recompute_url_counts(&mut guard);
        }
        removed
    }

    /// Deletes all visits with `timestamp_ms` inside the inclusive range `[start_ms, end_ms]`
    /// and returns the number of removed entries.
    pub fn delete_in_time_range(&self, start_ms: u64, end_ms: u64) -> usize {
        if start_ms > end_ms {
            return 0;
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.entries.len();
        guard
            .entries
            .retain(|entry| !(entry.timestamp_ms >= start_ms && entry.timestamp_ms <= end_ms));
        let removed = before - guard.entries.len();
        if removed > 0 {
            recompute_url_counts(&mut guard);
        }
        removed
    }

    /// Erases all retained browsing history and URL visit counters, returning the number of
    /// entries cleared.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let count = guard.entries.len();
        guard.entries.clear();
        guard.url_counts.clear();
        count
    }

    /// Integrates with GDPR/CCPA [`ClearBrowsingDataScope`] erasure semantics.
    ///
    /// Clears all retained history when `scope.history` is `true` and returns the number of
    /// erased visit entries; returns `0` without modifying state otherwise.
    pub fn apply_erasure_scope(&self, scope: ClearBrowsingDataScope) -> usize {
        if scope.history { self.clear() } else { 0 }
    }

    /// Returns the number of retained visit entries.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.len()
    }

    /// Returns `true` if no visits are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn recompute_url_counts(inner: &mut BrowsingHistoryInner) {
    inner.url_counts.clear();
    for entry in &inner.entries {
        let count = inner.url_counts.entry(entry.url.clone()).or_insert(0);
        *count = count.saturating_add(1);
    }
}

// ---------------------------------------------------------------------------
// DownloadRegistry
// ---------------------------------------------------------------------------

/// Unique identifier for a tracked download within a [`DownloadRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DownloadId(pub u64);

/// Lifecycle state of a tracked download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    /// Download has been registered and is awaiting transfer start.
    Pending,
    /// Download is actively receiving bytes.
    InProgress,
    /// Download completed successfully.
    Completed,
    /// Download failed with a diagnostic reason.
    Failed {
        /// Human-readable error explanation.
        reason: String,
    },
    /// Download was cancelled by the user or policy.
    Cancelled,
}

impl DownloadState {
    /// Returns `true` if the download has reached a terminal state (`Completed`, `Failed`, or `Cancelled`).
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed { .. } | Self::Cancelled
        )
    }
}

/// Metadata record for a tracked browser download.
///
/// Every download record carries [`TrustLevel::UntrustedWebContent`] provenance because both the
/// remote payload and suggested filename originate from untrusted web sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRecord {
    /// Unique identifier of this download.
    pub id: DownloadId,
    /// Validated source URL for the download.
    pub url: String,
    /// Path-traversal-sanitized leaf filename.
    pub filename: String,
    /// Current lifecycle state of the download.
    pub state: DownloadState,
    /// Number of payload bytes received so far.
    pub bytes_received: u64,
    /// Expected total payload size in bytes, if advertised by the server.
    pub total_bytes: Option<u64>,
    /// Normalized source origin (`scheme://host[:port]`) of the download.
    pub source_origin: String,
    /// Immutable taint provenance label (always [`TrustLevel::UntrustedWebContent`]).
    pub taint: TrustLevel,
    /// UTC Unix timestamp in milliseconds when the download was registered.
    pub started_at_ms: u64,
    /// UTC Unix timestamp in milliseconds when the download was last updated.
    pub updated_at_ms: u64,
}

impl DownloadRecord {
    /// Wraps [`Self::filename`] in a [`TaintedValue`] carrying [`Self::taint`] and source origin
    /// provenance for downstream taint-firewall checks.
    #[must_use]
    pub fn tainted_filename(&self) -> TaintedValue<String> {
        TaintedValue::new(
            self.filename.clone(),
            self.taint,
            format!("download:{}", self.source_origin),
        )
    }

    /// Returns completion progress as an integer percentage (`0..=100`) when [`Self::total_bytes`]
    /// is known and non-zero.
    #[must_use]
    pub const fn progress_percent(&self) -> Option<u8> {
        match self.total_bytes {
            Some(total) if total > 0 => {
                let pct = self.bytes_received.saturating_mul(100) / total;
                if pct > 100 {
                    Some(100)
                } else {
                    Some(pct as u8)
                }
            }
            _ => None,
        }
    }
}

/// Sanitizes an untrusted download filename against path traversal, OS path separators,
/// control characters, NUL bytes, Windows reserved device names, and excessive length.
///
/// Always returns a non-empty leaf filename containing no `/` or `\` separators (defaulting to
/// `"download"` if no safe characters remain).
///
/// # Examples
///
/// ```
/// use browser_core::sanitize_download_filename;
///
/// assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
/// assert_eq!(sanitize_download_filename(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
/// assert_eq!(sanitize_download_filename(".."), "download");
/// assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
/// ```
#[must_use]
pub fn sanitize_download_filename(raw: &str) -> String {
    // Strip any directory components across both POSIX (`/`) and Windows (`\`) separators.
    let leaf = raw
        .split(['/', '\\'])
        .rev()
        .find(|segment| !segment.trim().is_empty())
        .unwrap_or("");

    let mut cleaned = String::with_capacity(leaf.len().min(MAX_DOWNLOAD_FILENAME_LEN));
    for ch in leaf.chars() {
        if ch == '\0'
            || ch.is_control()
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            continue;
        }
        cleaned.push(ch);
    }

    // Strip leading/trailing whitespace and dots to block hidden dotfiles (`.env`), traversal
    // markers (`.` / `..`), and Windows trailing-dot anomalies.
    let trimmed = cleaned.trim_matches(|c: char| c.is_whitespace() || c == '.');
    if trimmed.is_empty() {
        return "download".to_owned();
    }

    let mut result = trimmed.to_owned();

    // Neutralize Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
    // `LPT1`..`LPT9`), with or without an extension.
    let stem = result
        .split_once('.')
        .map_or(result.as_str(), |(before, _)| before);
    if is_windows_reserved_name(stem) {
        result.insert(0, '_');
    }

    // Truncate cleanly at a UTF-8 character boundary to `MAX_DOWNLOAD_FILENAME_LEN`.
    if result.len() > MAX_DOWNLOAD_FILENAME_LEN {
        let mut end = MAX_DOWNLOAD_FILENAME_LEN;
        while end > 0 && !result.is_char_boundary(end) {
            end -= 1;
        }
        result.truncate(end);
        let final_trimmed = result.trim_matches(|c: char| c.is_whitespace() || c == '.');
        if final_trimmed.is_empty() {
            return "download".to_owned();
        }
        return final_trimmed.to_owned();
    }

    result
}

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[derive(Debug, Clone)]
struct DownloadRegistryInner {
    next_id: u64,
    downloads: BTreeMap<DownloadId, DownloadRecord>,
}

/// Bounded, thread-safe (`Send + Sync`) download tracker with path-traversal filename
/// sanitization, [`NavigationPolicy`] validation, and [`TrustLevel::UntrustedWebContent`]
/// taint labeling.
///
/// # Examples
///
/// ```
/// use browser_core::{DownloadRegistry, DownloadState, TrustLevel};
///
/// let registry = DownloadRegistry::new();
/// let dl = registry
///     .start("https://example.org/files/report.pdf", "../../report.pdf", Some(1024))
///     .expect("download started");
/// assert_eq!(dl.filename, "report.pdf");
/// assert_eq!(dl.taint, TrustLevel::UntrustedWebContent);
/// assert_eq!(dl.state, DownloadState::Pending);
///
/// let dl = registry.update_progress(dl.id, 512, None).expect("progress updated");
/// assert_eq!(dl.state, DownloadState::InProgress);
/// assert_eq!(dl.progress_percent(), Some(50));
///
/// let dl = registry.complete(dl.id).expect("completed");
/// assert_eq!(dl.state, DownloadState::Completed);
/// ```
#[derive(Debug)]
pub struct DownloadRegistry {
    max_downloads: usize,
    policy: NavigationPolicy,
    inner: RwLock<DownloadRegistryInner>,
}

impl Default for DownloadRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloadRegistry {
    /// Creates an empty [`DownloadRegistry`] with [`DEFAULT_MAX_DOWNLOADS`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_DOWNLOADS)
    }

    /// Creates an empty [`DownloadRegistry`] with an explicit maximum record capacity.
    #[must_use]
    pub fn with_capacity(max_downloads: usize) -> Self {
        Self {
            max_downloads,
            policy: default_browsing_store_policy(),
            inner: RwLock::new(DownloadRegistryInner {
                next_id: 1,
                downloads: BTreeMap::new(),
            }),
        }
    }

    /// Overrides the [`NavigationPolicy`] enforced on download source URLs.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Returns the configured maximum number of tracked download records.
    #[must_use]
    pub const fn max_downloads(&self) -> usize {
        self.max_downloads
    }

    /// Registers a new download in [`DownloadState::Pending`] with a sanitized filename and
    /// [`TrustLevel::UntrustedWebContent`] taint label.
    ///
    /// When the registry is full, the oldest terminal download is evicted to make room. If all
    /// slots are occupied by active (`Pending` / `InProgress`) downloads, returns
    /// [`CoreError::InvalidTransition`].
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` fails [`NavigationPolicy`] validation,
    /// or [`CoreError::InvalidTransition`] if capacity is exhausted by active downloads.
    pub fn start(
        &self,
        url: impl AsRef<str>,
        suggested_filename: impl AsRef<str>,
        total_bytes: Option<u64>,
    ) -> Result<DownloadRecord, CoreError> {
        let validated_url = self.policy.validate_url(url.as_ref())?.into_inner();
        let source_origin = split_http_origin_and_path(&validated_url)
            .map_or_else(|| "unknown".to_owned(), |(origin, _)| origin);
        let filename = sanitize_download_filename(suggested_filename.as_ref());
        let now = current_utc_timestamp_ms();

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if self.max_downloads == 0 {
            return Err(CoreError::InvalidTransition(
                "download registry capacity is zero".to_owned(),
            ));
        }
        if guard.downloads.len() >= self.max_downloads {
            let evict_id = guard
                .downloads
                .iter()
                .find(|(_, record)| record.state.is_terminal())
                .map(|(id, _)| *id);
            if let Some(oldest_terminal) = evict_id {
                guard.downloads.remove(&oldest_terminal);
            } else {
                return Err(CoreError::InvalidTransition(format!(
                    "download registry capacity of {} exceeded by active downloads",
                    self.max_downloads
                )));
            }
        }

        let id = DownloadId(guard.next_id);
        guard.next_id = guard.next_id.saturating_add(1);
        let record = DownloadRecord {
            id,
            url: validated_url,
            filename,
            state: DownloadState::Pending,
            bytes_received: 0,
            total_bytes,
            source_origin,
            taint: TrustLevel::UntrustedWebContent,
            started_at_ms: now,
            updated_at_ms: now,
        };
        guard.downloads.insert(id, record.clone());
        Ok(record)
    }

    /// Updates transfer progress for an active download and transitions [`DownloadState::Pending`]
    /// to [`DownloadState::InProgress`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if `id` does not exist or is already in a
    /// terminal state.
    pub fn update_progress(
        &self,
        id: DownloadId,
        bytes_received: u64,
        total_bytes: Option<u64>,
    ) -> Result<DownloadRecord, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let record = guard
            .downloads
            .get_mut(&id)
            .ok_or_else(|| CoreError::InvalidTransition(format!("download {:?} not found", id)))?;
        if record.state.is_terminal() {
            return Err(CoreError::InvalidTransition(format!(
                "cannot update progress for terminal download {:?}",
                id
            )));
        }
        record.state = DownloadState::InProgress;
        record.bytes_received = bytes_received;
        if let Some(total) = total_bytes {
            record.total_bytes = Some(total);
        }
        record.updated_at_ms = current_utc_timestamp_ms();
        Ok(record.clone())
    }

    /// Marks an active download as [`DownloadState::Completed`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if `id` does not exist or is already terminal.
    pub fn complete(&self, id: DownloadId) -> Result<DownloadRecord, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let record = guard
            .downloads
            .get_mut(&id)
            .ok_or_else(|| CoreError::InvalidTransition(format!("download {:?} not found", id)))?;
        if record.state.is_terminal() {
            return Err(CoreError::InvalidTransition(format!(
                "cannot complete terminal download {:?}",
                id
            )));
        }
        if let Some(total) = record.total_bytes
            && record.bytes_received < total
        {
            record.bytes_received = total;
        }
        record.state = DownloadState::Completed;
        record.updated_at_ms = current_utc_timestamp_ms();
        Ok(record.clone())
    }

    /// Marks an active download as [`DownloadState::Failed`] with `reason`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if `id` does not exist or is already terminal.
    pub fn fail(
        &self,
        id: DownloadId,
        reason: impl Into<String>,
    ) -> Result<DownloadRecord, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let record = guard
            .downloads
            .get_mut(&id)
            .ok_or_else(|| CoreError::InvalidTransition(format!("download {:?} not found", id)))?;
        if record.state.is_terminal() {
            return Err(CoreError::InvalidTransition(format!(
                "cannot fail terminal download {:?}",
                id
            )));
        }
        record.state = DownloadState::Failed {
            reason: reason.into(),
        };
        record.updated_at_ms = current_utc_timestamp_ms();
        Ok(record.clone())
    }

    /// Marks an active download as [`DownloadState::Cancelled`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if `id` does not exist or is already terminal.
    pub fn cancel(&self, id: DownloadId) -> Result<DownloadRecord, CoreError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let record = guard
            .downloads
            .get_mut(&id)
            .ok_or_else(|| CoreError::InvalidTransition(format!("download {:?} not found", id)))?;
        if record.state.is_terminal() {
            return Err(CoreError::InvalidTransition(format!(
                "cannot cancel terminal download {:?}",
                id
            )));
        }
        record.state = DownloadState::Cancelled;
        record.updated_at_ms = current_utc_timestamp_ms();
        Ok(record.clone())
    }

    /// Retrieves a download record by [`DownloadId`].
    #[must_use]
    pub fn get(&self, id: DownloadId) -> Option<DownloadRecord> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.downloads.get(&id).cloned()
    }

    /// Returns all tracked downloads in deterministic [`DownloadId`] order.
    #[must_use]
    pub fn list(&self) -> Vec<DownloadRecord> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.downloads.values().cloned().collect()
    }

    /// Removes and returns a download record by [`DownloadId`].
    #[must_use]
    pub fn remove(&self, id: DownloadId) -> Option<DownloadRecord> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.downloads.remove(&id)
    }

    /// Removes all download records and returns the count cleared.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let count = guard.downloads.len();
        guard.downloads.clear();
        count
    }

    /// Removes all terminal (`Completed`, `Failed`, `Cancelled`) download records and returns
    /// the count cleared.
    pub fn clear_completed(&self) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.downloads.len();
        guard
            .downloads
            .retain(|_, record| !record.state.is_terminal());
        before - guard.downloads.len()
    }

    /// Returns the number of tracked download records.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.downloads.len()
    }

    /// Returns `true` if no downloads are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RFC 8259 JSON serializer/parser (zero external deps)
// ---------------------------------------------------------------------------

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Result<JsonValue, CoreError> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::ConfigError(format!(
            "unexpected trailing characters in JSON at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CoreError::ConfigError(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(CoreError::ConfigError(
                "unexpected end of JSON input".to_owned(),
            ));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(CoreError::ConfigError(format!(
                "unexpected JSON byte '{}' at offset {}",
                other as char, self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, CoreError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(CoreError::ConfigError(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::ConfigError(format!(
                    "expected string key in JSON object at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CoreError::ConfigError(format!(
                    "expected ':' after JSON object key at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(CoreError::ConfigError(
                            "unterminated escape sequence in JSON string".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(CoreError::ConfigError(
                                        "unpaired high surrogate in JSON string".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CoreError::ConfigError(
                                        "invalid low surrogate in JSON string".to_owned(),
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                char::from_u32(scalar).ok_or_else(|| {
                                    CoreError::ConfigError(
                                        "invalid Unicode scalar in JSON string".to_owned(),
                                    )
                                })?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(CoreError::ConfigError(
                                    "unexpected low surrogate in JSON string".to_owned(),
                                ));
                            } else {
                                char::from_u32(u32::from(code)).ok_or_else(|| {
                                    CoreError::ConfigError(
                                        "invalid Unicode escape in JSON string".to_owned(),
                                    )
                                })?
                            };
                            out.push(ch);
                        }
                        _ => {
                            return Err(CoreError::ConfigError(
                                "invalid escape sequence in JSON string".to_owned(),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(CoreError::ConfigError(
                        "unescaped control character in JSON string".to_owned(),
                    ));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        CoreError::ConfigError("invalid UTF-8 in JSON string".to_owned())
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        CoreError::ConfigError("unterminated JSON string".to_owned())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(CoreError::ConfigError(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, CoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(CoreError::ConfigError(
                "truncated \\u escape in JSON string".to_owned(),
            ));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| CoreError::ConfigError("invalid UTF-8 in \\u escape".to_owned()))?;
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| CoreError::ConfigError("invalid hex digits in \\u escape".to_owned()))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, CoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::ConfigError(format!(
                    "invalid JSON number at offset {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::ConfigError(format!(
                    "invalid fractional JSON number at offset {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::ConfigError(format!(
                    "invalid exponent in JSON number at offset {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CoreError::ConfigError("invalid UTF-8 in JSON number".to_owned()))?;
        Ok(s.to_owned())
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
    fn bookmark_crud_search_validation_and_json_round_trip() {
        let store = BookmarkStore::new();

        // Reject dangerous schemes and SSRF targets.
        for bad in [
            "javascript:alert(1)",
            "JavaScript:void(0)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "about:blank",
        ] {
            assert!(
                matches!(
                    store.add(bad, "Bad", "Root", vec![]),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "bookmark store must reject '{bad}'"
            );
        }
        assert!(store.is_empty());

        let b1 = store
            .add(
                "https://www.rust-lang.org",
                "Rust \"Systems\" Lang",
                "Dev/Rust",
                vec!["rust".to_owned(), "RUST".to_owned(), "systems".to_owned()],
            )
            .expect("valid bookmark 1");
        assert_eq!(b1.tags, vec!["rust", "systems"]);

        let b2 = store
            .add(
                "https://docs.rs/serde",
                "Serde Docs",
                "Dev/Rust",
                vec!["serde".to_owned()],
            )
            .expect("valid bookmark 2");

        assert_eq!(store.len(), 2);
        assert_eq!(store.get(b1.id), Some(b1.clone()));
        assert_eq!(store.list_in_folder("dev/rust").len(), 2);
        assert_eq!(store.list_by_tag("SYSTEMS").len(), 1);
        assert_eq!(store.search("serde").len(), 1);
        assert_eq!(store.search("rust-lang").len(), 1);

        // Update bookmark and verify URL policy still applies.
        assert!(matches!(
            store.update(b2.id, Some("javascript:void(0)"), None, None, None),
            Err(CoreError::NavigationBlocked(_))
        ));
        let updated = store
            .update(
                b2.id,
                Some("https://docs.rs/serde/latest/serde/"),
                Some("Serde Latest".to_owned()),
                Some("Docs".to_owned()),
                Some(vec!["serialization".to_owned()]),
            )
            .expect("update should succeed");
        assert_eq!(updated.url, "https://docs.rs/serde/latest/serde/");
        assert_eq!(updated.title, "Serde Latest");
        assert_eq!(updated.folder, "Docs");
        assert_eq!(updated.tags, vec!["serialization"]);

        // Export and round-trip into a fresh store.
        let json = store.export_json();
        let restored = BookmarkStore::new();
        let imported = restored.import_json(&json).expect("import should succeed");
        assert_eq!(imported, 2);
        let list = restored.list();
        assert_eq!(list[0].url, "https://www.rust-lang.org");
        assert_eq!(list[0].title, "Rust \"Systems\" Lang");
        assert_eq!(list[0].tags, vec!["rust", "systems"]);
        assert_eq!(list[1].url, "https://docs.rs/serde/latest/serde/");
        assert_eq!(list[1].folder, "Docs");

        // All-or-nothing import rejection when a payload contains a javascript: URL.
        let malicious = r#"{"schema_version":1,"bookmarks":[{"url":"https://example.org","title":"OK"},{"url":"javascript:alert(1)","title":"Bad"}]}"#;
        let clean_store = BookmarkStore::new();
        assert!(matches!(
            clean_store.import_json(malicious),
            Err(CoreError::NavigationBlocked(_))
        ));
        assert!(clean_store.is_empty());

        // Remove and clear.
        assert!(store.remove(b1.id).is_some());
        assert_eq!(store.len(), 1);
        assert_eq!(store.clear(), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn history_recording_search_selective_deletion_and_erasure() {
        let history = BrowsingHistoryStore::with_capacity(4);

        assert!(matches!(
            history.record_visit("javascript:alert(1)", "XSS", None),
            Err(CoreError::NavigationBlocked(_))
        ));

        let v1 = history
            .record_visit_at("https://example.org/a", "Alpha", 1_000, Some(TabId(1)))
            .expect("v1");
        let v2 = history
            .record_visit_at(
                "https://rust-lang.org/learn",
                "Learn Rust",
                2_000,
                Some(TabId(2)),
            )
            .expect("v2");
        let v3 = history
            .record_visit_at(
                "https://example.org/a",
                "Alpha Reload",
                3_000,
                Some(TabId(1)),
            )
            .expect("v3");
        let v4 = history
            .record_visit_at("https://docs.rs/tokio", "Tokio", 4_000, Some(TabId(3)))
            .expect("v4");

        assert_eq!(v1.visit_count, 1);
        assert_eq!(v3.visit_count, 2);
        assert_eq!(history.len(), 4);

        // Newest-first ordering.
        let listed = history.list();
        assert_eq!(listed[0].id, v4.id);
        assert_eq!(listed[3].id, v1.id);

        // Search by query and origin.
        assert_eq!(history.search("alpha").len(), 2);
        assert_eq!(history.search_by_origin("https://example.org").len(), 2);
        assert_eq!(history.search_by_origin("https://RUST-LANG.ORG/").len(), 1);

        // Delete by ID.
        assert!(history.delete_by_id(v2.id));
        assert!(!history.delete_by_id(v2.id));
        assert_eq!(history.len(), 3);

        // Delete by time range [2_500, 3_500] removes v3.
        assert_eq!(history.delete_in_time_range(2_500, 3_500), 1);
        assert!(history.get(v3.id).is_none());

        // Delete by origin removes remaining example.org visit (v1).
        assert_eq!(history.delete_by_origin("https://example.org"), 1);
        assert_eq!(history.len(), 1);

        // Capacity bound evicts oldest visits.
        for ts in 5_000..=8_000 {
            if ts % 1_000 == 0 {
                history
                    .record_visit_at(format!("https://example.org/{ts}"), "Page", ts, None)
                    .expect("record");
            }
        }
        assert_eq!(history.len(), 4);

        // GDPR/CCPA scoped erasure: cookies-only scope preserves history; history scope clears it.
        let cookies_only = ClearBrowsingDataScope {
            cookies: true,
            ..ClearBrowsingDataScope::default()
        };
        assert_eq!(history.apply_erasure_scope(cookies_only), 0);
        assert_eq!(history.len(), 4);

        let erased = history.apply_erasure_scope(ClearBrowsingDataScope::session_only());
        assert_eq!(erased, 4);
        assert!(history.is_empty());
    }

    #[test]
    fn download_lifecycle_filename_sanitization_and_taint_labeling() {
        // Path traversal & OS hazard sanitization checks.
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_download_filename(r"..\..\..\Windows\System32\drivers\etc\hosts"),
            "hosts"
        );
        assert_eq!(sanitize_download_filename(".."), "download");
        assert_eq!(sanitize_download_filename("."), "download");
        assert_eq!(sanitize_download_filename("   ...   "), "download");
        assert_eq!(sanitize_download_filename("report\0.pdf\r\n"), "report.pdf");
        assert_eq!(sanitize_download_filename("CON"), "_CON");
        assert_eq!(sanitize_download_filename("lpt1.log"), "_lpt1.log");
        assert_eq!(
            sanitize_download_filename("a:b*c?d<e>f|g.txt"),
            "abcdefg.txt"
        );
        let long_name = "a".repeat(400);
        assert_eq!(
            sanitize_download_filename(&long_name).len(),
            MAX_DOWNLOAD_FILENAME_LEN
        );

        let registry = DownloadRegistry::with_capacity(2);

        // Reject SSRF/dangerous download URLs.
        assert!(matches!(
            registry.start("http://127.0.0.1/secret.bin", "secret.bin", None),
            Err(CoreError::NavigationBlocked(_))
        ));
        assert!(matches!(
            registry.start("javascript:alert(1)", "x.js", None),
            Err(CoreError::NavigationBlocked(_))
        ));

        let d1 = registry
            .start(
                "https://downloads.example.org/releases/app.tar.gz",
                "../../app.tar.gz",
                Some(2_000),
            )
            .expect("start d1");
        assert_eq!(d1.filename, "app.tar.gz");
        assert_eq!(d1.source_origin, "https://downloads.example.org");
        assert_eq!(d1.taint, TrustLevel::UntrustedWebContent);
        assert_eq!(d1.state, DownloadState::Pending);
        let tainted = d1.tainted_filename();
        assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
        assert_eq!(
            tainted.provenance(),
            "download:https://downloads.example.org"
        );

        let d1 = registry
            .update_progress(d1.id, 1_000, None)
            .expect("progress");
        assert_eq!(d1.state, DownloadState::InProgress);
        assert_eq!(d1.progress_percent(), Some(50));

        let d1 = registry.complete(d1.id).expect("complete");
        assert_eq!(d1.state, DownloadState::Completed);
        assert_eq!(d1.bytes_received, 2_000);
        assert_eq!(d1.progress_percent(), Some(100));

        // Terminal download cannot transition again.
        assert!(matches!(
            registry.cancel(d1.id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Start second download and cancel it, start third -> evicts oldest terminal (d1).
        let d2 = registry
            .start("https://example.org/b.zip", "b.zip", Some(500))
            .expect("start d2");
        let d2 = registry.cancel(d2.id).expect("cancel d2");
        assert_eq!(d2.state, DownloadState::Cancelled);

        let d3 = registry
            .start("https://example.org/c.zip", "c.zip", None)
            .expect("start d3 evicting d1");
        assert!(registry.get(d1.id).is_none());
        let d3 = registry.fail(d3.id, "network reset").expect("fail d3");
        assert_eq!(
            d3.state,
            DownloadState::Failed {
                reason: "network reset".to_owned()
            }
        );

        assert_eq!(registry.clear_completed(), 2);
        assert!(registry.is_empty());
    }
}
