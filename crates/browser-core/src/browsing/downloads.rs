use std::collections::VecDeque;
use std::fmt;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use super::history::redact_url_query_secrets;
use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Default maximum number of downloads retained by [`DownloadRegistry`].
pub const DEFAULT_DOWNLOAD_CAPACITY: usize = 512;

/// Maximum permitted byte length of a sanitized download filename.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 255;

/// Windows reserved device filenames rejected by [`sanitize_download_filename`].
const WINDOWS_RESERVED_FILENAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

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
// DownloadRegistry
// ============================================================================

/// Unique identifier for a tracked download item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DownloadId(pub u64);

impl fmt::Display for DownloadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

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
    /// Download is paused and can be resumed or canceled.
    Paused {
        /// Number of bytes received prior to pausing.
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
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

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
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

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
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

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
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot cancel a finished or already canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Canceled;
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Pauses an active (`Pending` or `InProgress`) download, transitioning it to
    /// [`DownloadState::Paused`] while preserving received and total byte counts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already paused or in a terminal state.
    pub fn pause(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        let (bytes_received, total_bytes) = match item.state {
            DownloadState::Pending => (0, None),
            DownloadState::InProgress {
                bytes_received,
                total_bytes,
            } => (bytes_received, total_bytes),
            DownloadState::Paused { .. } => {
                return Err(CoreError::InvalidTransition(
                    "download is already paused".to_owned(),
                ));
            }
            DownloadState::Completed { .. }
            | DownloadState::Failed { .. }
            | DownloadState::Canceled => {
                return Err(CoreError::InvalidTransition(
                    "cannot pause a finished or canceled download".to_owned(),
                ));
            }
        };

        item.state = DownloadState::Paused {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Resumes a [`DownloadState::Paused`] download, transitioning it back to
    /// [`DownloadState::InProgress`] with its preserved byte counts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is not currently paused.
    pub fn resume(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        let DownloadState::Paused {
            bytes_received,
            total_bytes,
        } = item.state
        else {
            return Err(CoreError::InvalidTransition(
                "only paused downloads can be resumed".to_owned(),
            ));
        };

        item.state = DownloadState::InProgress {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Retries a [`DownloadState::Failed`] or [`DownloadState::Canceled`] download,
    /// resetting it to [`DownloadState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is not in a failed or canceled state.
    pub fn retry(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if !matches!(
            item.state,
            DownloadState::Failed { .. } | DownloadState::Canceled
        ) {
            return Err(CoreError::InvalidTransition(
                "only failed or canceled downloads can be retried".to_owned(),
            ));
        }

        item.state = DownloadState::Pending;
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

    /// Replaces the in-memory download items and monotonic ID counter with persisted records
    /// loaded from durable profile storage (ordered oldest-to-newest), clamping to the
    /// configured capacity.
    pub fn hydrate_from_persisted(&self, items: Vec<DownloadItem>, next_id: u64) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.items.clear();
        let cap = guard.max_entries;
        let skip = items.len().saturating_sub(cap);
        let mut max_seen_id = 0u64;
        for item in items.into_iter().skip(skip) {
            max_seen_id = max_seen_id.max(item.id.0);
            guard.items.push_back(item);
        }
        guard.next_id = next_id.max(max_seen_id.saturating_add(1)).max(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_resume_and_retry_validate_transitions_and_preserve_progress() {
        let registry = DownloadRegistry::new();
        let item = registry
            .register("https://example.org/archive.tar.gz", "archive.tar.gz", None)
            .expect("register download");
        let id = item.id;

        // Cannot resume or retry while Pending.
        assert!(matches!(
            registry.resume(id),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.retry(id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Update progress, then pause and verify progress is preserved.
        let _ = registry
            .update_progress(id, 512, Some(2048))
            .expect("update progress");
        let paused = registry.pause(id).expect("pause in-progress download");
        assert_eq!(
            paused.state,
            DownloadState::Paused {
                bytes_received: 512,
                total_bytes: Some(2048),
            }
        );
        assert!(!paused.state.is_terminal());

        // Cannot pause an already paused download or retry it.
        assert!(matches!(
            registry.pause(id),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.retry(id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Resume restores InProgress with preserved byte counts.
        let resumed = registry.resume(id).expect("resume paused download");
        assert_eq!(
            resumed.state,
            DownloadState::InProgress {
                bytes_received: 512,
                total_bytes: Some(2048),
            }
        );

        // Fail, then retry resets to Pending.
        let _ = registry.mark_failed(id, "network reset").expect("fail");
        assert!(matches!(
            registry.pause(id),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.resume(id),
            Err(CoreError::InvalidTransition(_))
        ));
        let retried = registry.retry(id).expect("retry failed download");
        assert_eq!(retried.state, DownloadState::Pending);

        // Pause from Pending starts at 0 / None, cancel from Paused succeeds, then retry succeeds.
        let paused_pending = registry.pause(id).expect("pause pending");
        assert_eq!(
            paused_pending.state,
            DownloadState::Paused {
                bytes_received: 0,
                total_bytes: None,
            }
        );
        let canceled = registry.cancel(id).expect("cancel paused");
        assert_eq!(canceled.state, DownloadState::Canceled);
        let retried_canceled = registry.retry(id).expect("retry canceled");
        assert_eq!(retried_canceled.state, DownloadState::Pending);

        // Completed downloads cannot be paused, resumed, or retried.
        let _ = registry.mark_completed(id, 2048).expect("complete");
        assert!(matches!(
            registry.pause(id),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.resume(id),
            Err(CoreError::InvalidTransition(_))
        ));
        assert!(matches!(
            registry.retry(id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Unknown download ID returns ConfigError.
        assert!(matches!(
            registry.pause(DownloadId(999)),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            registry.resume(DownloadId(999)),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            registry.retry(DownloadId(999)),
            Err(CoreError::ConfigError(_))
        ));
    }

    #[test]
    fn download_state_paused_serde_round_trip() {
        let state = DownloadState::Paused {
            bytes_received: 1024,
            total_bytes: Some(4096),
        };
        let json = serde_json::to_string(&state).expect("serialize paused");
        assert!(json.contains("\"status\":\"paused\""));
        let decoded: DownloadState = serde_json::from_str(&json).expect("deserialize paused");
        assert_eq!(decoded, state);
    }
}
