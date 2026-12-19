use std::collections::VecDeque;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;
use crate::tab::TabId;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of visits retained by [`BrowsingHistoryStore`].
pub const DEFAULT_HISTORY_CAPACITY: usize = 4096;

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

    /// Replaces the in-memory browsing history entries and monotonic ID counter with persisted
    /// records loaded from durable profile storage (ordered oldest-to-newest), clamping to the
    /// configured capacity.
    pub fn hydrate_from_persisted(&self, entries: Vec<BrowsingHistoryEntry>, next_id: u64) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
        let cap = guard.max_entries;
        let skip = entries.len().saturating_sub(cap);
        let mut max_seen_id = 0u64;
        for entry in entries.into_iter().skip(skip) {
            max_seen_id = max_seen_id.max(entry.id.0);
            guard.entries.push_back(entry);
        }
        guard.next_id = next_id.max(max_seen_id.saturating_add(1)).max(1);
    }
}
