use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use super::serialization::{parse_json_bundle, parse_single_entry_json, push_entry_json};
use super::types::{
    ACTION_LOG_SCHEMA_VERSION, ActionLogError, ActionLogFilter, BrowserActionLogEntry,
    DEFAULT_ACTION_LOG_CAPACITY, DEFAULT_MAX_IMPORT_ENTRIES, DEFAULT_MAX_IMPORT_FILE_BYTES,
};
use crate::audit::current_utc_timestamp_ms;

/// Strategy used when importing action log entries into [`BrowserActionLogStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Keep existing entries and append imported entries with fresh monotonic IDs.
    Append,
    /// Clear existing entries before importing the new entries.
    Replace,
}

/// File serialization format supported by [`BrowserActionLogStore`] file helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionLogFileFormat {
    /// Structured JSON bundle containing `schema_version`, metadata, and `entries` array.
    Json,
    /// Newline-delimited JSON (one redacted entry object per line).
    Ndjson,
}

/// Summary returned after importing entries into [`BrowserActionLogStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Total number of entries parsed and processed from the import payload.
    pub imported_count: usize,
    /// Number of previously stored entries cleared when [`ImportMode::Replace`] was used.
    pub replaced_count: usize,
    /// Number of entries evicted due to the store's bounded ring-buffer capacity.
    pub evicted_count: usize,
}

#[derive(Debug)]
struct ActionLogStoreState {
    entries: VecDeque<BrowserActionLogEntry>,
    max_entries: usize,
    next_entry_id: u64,
}

/// Thread-safe, bounded ring-buffer store for segmented browser action logs.
///
/// Supports concurrent reads/queries, automatic secret redaction, partial and full
/// deletion, error-detection analysis, and bounded JSON/NDJSON export and import.
///
/// Note: Deleting entries from [`BrowserActionLogStore`] only affects user-facing action
/// logs and does **not** alter or pause the compliance [`crate::audit::AuditSink`].
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity,
///     BrowserActionLogEntry, BrowserActionLogStore,
/// };
///
/// let store = BrowserActionLogStore::with_capacity(100);
/// store.record(
///     BrowserActionLogEntry::new(
///         ActionActorSegment::AiAgent,
///         "navigate",
///         "Opened https://example.com?token=secret123",
///         ActionSeverity::Info,
///         ActionOutcome::Succeeded,
///     )
///     .with_session_id("sess-1")
///     .with_tab_id(1),
/// );
///
/// let results = store.query(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent));
/// assert_eq!(results.len(), 1);
/// assert!(!results[0].summary.contains("secret123"));
/// assert!(results[0].summary.contains("[REDACTED]"));
/// ```
#[derive(Debug)]
pub struct BrowserActionLogStore {
    state: RwLock<ActionLogStoreState>,
}

impl Default for BrowserActionLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserActionLogStore {
    /// Creates a new [`BrowserActionLogStore`] with [`DEFAULT_ACTION_LOG_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ACTION_LOG_CAPACITY)
    }

    /// Creates a new [`BrowserActionLogStore`] bounded to at most `max_entries` entries.
    ///
    /// When full, recording a new entry evicts the oldest entry (FIFO ring buffer).
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(ActionLogStoreState {
                entries: VecDeque::with_capacity(max_entries.min(DEFAULT_ACTION_LOG_CAPACITY)),
                max_entries,
                next_entry_id: 1,
            }),
        }
    }

    /// Returns the maximum number of entries retained by this ring buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries
    }

    /// Returns the number of entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records a [`BrowserActionLogEntry`] after redacting all sensitive fields.
    ///
    /// Assigns a monotonic `entry_id` when `entry.entry_id == 0`. Returns the stored,
    /// redacted entry.
    pub fn record(&self, entry: BrowserActionLogEntry) -> BrowserActionLogEntry {
        let mut safe_entry = entry.redacted();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if safe_entry.entry_id == 0 {
            safe_entry.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);
        } else {
            guard.next_entry_id = guard
                .next_entry_id
                .max(safe_entry.entry_id.saturating_add(1));
        }

        if guard.max_entries > 0 {
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(safe_entry.clone());
        }

        safe_entry
    }

    /// Records a [`BrowserActionLogEntry`] after redacting all sensitive fields without
    /// cloning the stored entry back to the caller.
    ///
    /// Assigns a monotonic `entry_id` when `entry.entry_id == 0`.
    pub fn record_discard(&self, entry: BrowserActionLogEntry) {
        let mut safe_entry = entry.redacted();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if safe_entry.entry_id == 0 {
            safe_entry.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);
        } else {
            guard.next_entry_id = guard
                .next_entry_id
                .max(safe_entry.entry_id.saturating_add(1));
        }

        if guard.max_entries > 0 {
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
            }
            guard.entries.push_back(safe_entry);
        }
    }

    /// Looks up a single entry by its `entry_id`.
    #[must_use]
    pub fn get(&self, entry_id: u64) -> Option<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .find(|entry| entry.entry_id == entry_id)
            .cloned()
    }

    /// Returns a point-in-time snapshot of all retained entries in insertion order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.entries.iter().cloned().collect()
    }

    /// Queries entries matching `filter`, applying `offset` and `limit` pagination.
    #[must_use]
    pub fn query(&self, filter: &ActionLogFilter) -> Vec<BrowserActionLogEntry> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let iter = guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .skip(filter.offset);

        match filter.limit {
            Some(limit) => iter.take(limit).cloned().collect(),
            None => iter.cloned().collect(),
        }
    }

    /// Counts all entries matching `filter` (ignoring `offset` and `limit`).
    #[must_use]
    pub fn count(&self, filter: &ActionLogFilter) -> usize {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .count()
    }

    /// Returns both the total count of entries matching `filter` (ignoring pagination) and
    /// the paginated entries (`offset`/`limit`) in a single pass under one read lock.
    #[must_use]
    pub fn query_with_total(
        &self,
        filter: &ActionLogFilter,
    ) -> (usize, Vec<BrowserActionLogEntry>) {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut total_matching = 0usize;
        let mut page = match filter.limit {
            Some(limit) => Vec::with_capacity(limit.min(guard.entries.len())),
            None => Vec::new(),
        };
        for entry in &guard.entries {
            if !filter.matches(entry) {
                continue;
            }
            if total_matching >= filter.offset
                && filter.limit.is_none_or(|limit| page.len() < limit)
            {
                page.push(entry.clone());
            }
            total_matching = total_matching.saturating_add(1);
        }
        (total_matching, page)
    }

    /// Deletes all entries whose `entry_id` appears in `ids`.
    ///
    /// Returns the number of entries actually removed.
    pub fn delete_by_ids(&self, ids: &[u64]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let id_set: HashSet<u64> = ids.iter().copied().collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard
            .entries
            .retain(|entry| !id_set.contains(&entry.entry_id));
        before - guard.entries.len()
    }

    /// Deletes all entries matching `filter` (ignoring pagination `offset` and `limit`).
    ///
    /// Returns the number of entries removed.
    pub fn delete_by_filter(&self, filter: &ActionLogFilter) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard.entries.retain(|entry| !filter.matches(entry));
        before - guard.entries.len()
    }

    /// Deletes all retained entries without resetting the monotonic `entry_id` counter.
    ///
    /// Returns the number of entries removed.
    pub fn clear_all(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.entries.len();
        guard.entries.clear();
        removed
    }

    /// Exports entries matching `filter` as a versioned RFC 8259 JSON bundle with redaction.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if serialization fails (infallible for valid in-memory entries).
    pub fn export_json(&self, filter: &ActionLogFilter) -> Result<String, ActionLogError> {
        let entries = self.query(filter);
        let exported_at_ms = current_utc_timestamp_ms();
        let mut out = String::with_capacity(entries.len().saturating_mul(256).saturating_add(128));
        out.push_str("{\"schema_version\":");
        out.push_str(&ACTION_LOG_SCHEMA_VERSION.to_string());
        out.push_str(",\"exported_at_ms\":");
        out.push_str(&exported_at_ms.to_string());
        out.push_str(",\"entry_count\":");
        out.push_str(&entries.len().to_string());
        out.push_str(",\"entries\":[");
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_entry_json(&mut out, entry);
        }
        out.push_str("]}");
        Ok(out)
    }

    /// Imports entries from a versioned JSON bundle using [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// All imported entries are automatically re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the JSON is malformed, uses an unsupported schema
    /// version, contains invalid entries, or exceeds [`DEFAULT_MAX_IMPORT_ENTRIES`].
    pub fn import_json(
        &self,
        json: &str,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_json_with_cap(json, mode, DEFAULT_MAX_IMPORT_ENTRIES)
    }

    /// Imports entries from a versioned JSON bundle enforcing an explicit `max_entries` cap.
    ///
    /// All imported entries are automatically re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the JSON is malformed, uses an unsupported schema
    /// version, contains invalid entries, or exceeds `max_entries`.
    pub fn import_json_with_cap(
        &self,
        json: &str,
        mode: ImportMode,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let parsed = parse_json_bundle(json, max_entries)?;
        Ok(self.apply_imported_entries(parsed, mode))
    }

    /// Exports entries matching `filter` as newline-delimited JSON (NDJSON) with redaction.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if serialization fails (infallible for valid in-memory entries).
    pub fn export_ndjson(&self, filter: &ActionLogFilter) -> Result<String, ActionLogError> {
        let entries = self.query(filter);
        let mut out = String::with_capacity(entries.len().saturating_mul(256));
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            push_entry_json(&mut out, entry);
        }
        Ok(out)
    }

    /// Imports entries from newline-delimited JSON (NDJSON) using [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// Blank/whitespace-only lines are ignored, and every imported entry is automatically
    /// re-redacted before being stored.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if any line is invalid JSON, fails entry validation, or
    /// the payload exceeds [`DEFAULT_MAX_IMPORT_ENTRIES`].
    pub fn import_ndjson(
        &self,
        ndjson: &str,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_ndjson_with_cap(ndjson, mode, DEFAULT_MAX_IMPORT_ENTRIES)
    }

    /// Imports entries from NDJSON enforcing an explicit `max_entries` cap.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if any line is invalid JSON, fails entry validation, or
    /// the payload exceeds `max_entries`.
    pub fn import_ndjson_with_cap(
        &self,
        ndjson: &str,
        mode: ImportMode,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let mut parsed = Vec::new();
        for (line_idx, raw_line) in ndjson.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if parsed.len() >= max_entries {
                return Err(ActionLogError::ImportLimitExceeded { max_entries });
            }
            let entry = parse_single_entry_json(trimmed).map_err(|err| match err {
                ActionLogError::InvalidJson(msg) => {
                    ActionLogError::InvalidJson(format!("line {}: {msg}", line_idx + 1))
                }
                ActionLogError::InvalidEntry(msg) => {
                    ActionLogError::InvalidEntry(format!("line {}: {msg}", line_idx + 1))
                }
                other => other,
            })?;
            parsed.push(entry);
        }
        Ok(self.apply_imported_entries(parsed, mode))
    }

    /// Exports filtered entries to `path` in the requested [`ActionLogFileFormat`].
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    /// Returns [`ActionLogError::IoError`] if creating or writing the file fails.
    pub fn export_to_file(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        filter: &ActionLogFilter,
    ) -> Result<usize, ActionLogError> {
        crate::path_guard::validate_output_file_path(path, "action log export")
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        let payload = match format {
            ActionLogFileFormat::Json => self.export_json(filter)?,
            ActionLogFileFormat::Ndjson => self.export_ndjson(filter)?,
        };
        let mut file = crate::path_guard::open_private_output_file(path, "action log export")
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        file.write_all(payload.as_bytes())
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        Ok(payload.len())
    }

    /// Imports entries from `path` using [`DEFAULT_MAX_IMPORT_FILE_BYTES`] and
    /// [`DEFAULT_MAX_IMPORT_ENTRIES`].
    ///
    /// Uses a bounded read so untrusted or oversized files cannot exhaust memory.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the file cannot be read, exceeds the byte limit,
    /// contains invalid data, or exceeds the entry cap.
    pub fn import_from_file(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        mode: ImportMode,
    ) -> Result<ImportReport, ActionLogError> {
        self.import_from_file_with_limits(
            path,
            format,
            mode,
            DEFAULT_MAX_IMPORT_FILE_BYTES,
            DEFAULT_MAX_IMPORT_ENTRIES,
        )
    }

    /// Imports entries from `path` enforcing explicit `max_file_bytes` and `max_entries` limits.
    ///
    /// # Errors
    /// Returns [`ActionLogError`] if the file cannot be read, exceeds `max_file_bytes`,
    /// contains invalid UTF-8/JSON, or exceeds `max_entries`.
    pub fn import_from_file_with_limits(
        &self,
        path: &Path,
        format: ActionLogFileFormat,
        mode: ImportMode,
        max_file_bytes: u64,
        max_entries: usize,
    ) -> Result<ImportReport, ActionLogError> {
        let file = File::open(path)
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;
        let mut buffer = Vec::new();
        let read_limit = max_file_bytes.saturating_add(1);
        file.take(read_limit)
            .read_to_end(&mut buffer)
            .map_err(|err| ActionLogError::IoError(format!("{}: {err}", path.display())))?;

        if (buffer.len() as u64) > max_file_bytes {
            return Err(ActionLogError::FileTooLarge {
                max_bytes: max_file_bytes,
            });
        }

        let content = String::from_utf8(buffer).map_err(|err| {
            ActionLogError::InvalidJson(format!("file is not valid UTF-8: {err}"))
        })?;

        match format {
            ActionLogFileFormat::Json => self.import_json_with_cap(&content, mode, max_entries),
            ActionLogFileFormat::Ndjson => self.import_ndjson_with_cap(&content, mode, max_entries),
        }
    }

    fn apply_imported_entries(
        &self,
        entries: Vec<BrowserActionLogEntry>,
        mode: ImportMode,
    ) -> ImportReport {
        let redacted_entries: Vec<BrowserActionLogEntry> = entries
            .into_iter()
            .map(BrowserActionLogEntry::redacted)
            .collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        let replaced_count = match mode {
            ImportMode::Append => 0,
            ImportMode::Replace => {
                let removed = guard.entries.len();
                guard.entries.clear();
                removed
            }
        };

        let imported_count = redacted_entries.len();
        let mut evicted_count = 0usize;

        for mut safe in redacted_entries {
            safe.entry_id = guard.next_entry_id;
            guard.next_entry_id = guard.next_entry_id.saturating_add(1);

            if guard.max_entries == 0 {
                evicted_count = evicted_count.saturating_add(1);
                continue;
            }
            if guard.entries.len() == guard.max_entries {
                guard.entries.pop_front();
                evicted_count = evicted_count.saturating_add(1);
            }
            guard.entries.push_back(safe);
        }

        ImportReport {
            imported_count,
            replaced_count,
            evicted_count,
        }
    }
}
