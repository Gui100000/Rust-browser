use serde::{Deserialize, Serialize};

/// Strategy used when importing action log entries into [`BrowserActionLogStore`](super::BrowserActionLogStore).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Keep existing entries and append imported entries with fresh monotonic IDs.
    Append,
    /// Clear existing entries before importing the new entries.
    Replace,
}

/// File serialization format supported by [`BrowserActionLogStore`](super::BrowserActionLogStore) file helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionLogFileFormat {
    /// Structured JSON bundle containing `schema_version`, metadata, and `entries` array.
    Json,
    /// Newline-delimited JSON (one redacted entry object per line).
    Ndjson,
}

/// Summary returned after importing entries into [`BrowserActionLogStore`](super::BrowserActionLogStore).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Total number of entries parsed and processed from the import payload.
    pub imported_count: usize,
    /// Number of previously stored entries cleared when [`ImportMode::Replace`] was used.
    pub replaced_count: usize,
    /// Number of entries evicted due to the store's bounded ring-buffer capacity.
    pub evicted_count: usize,
}
