//! Platform-agnostic, bounded core browsing data stores.
//!
//! Provides zero-new-dependency, `Send + Sync`, `#![forbid(unsafe_code)]` stores for:
//!
//! - [`BookmarkStore`]: validated, searchable bookmarks with folder organization and upsert.
//! - [`BrowsingHistoryStore`]: bounded FIFO ring buffer of visited pages with query-string
//!   and fragment secret redaction and single/time-range/full deletion.
//! - [`DownloadRegistry`]: bounded download lifecycle tracker with fail-closed filename
//!   sanitization preventing path-traversal and Windows device-name attacks.

mod bookmarks;
mod downloads;
mod history;

#[cfg(test)]
mod tests;

pub use self::bookmarks::{BookmarkEntry, BookmarkId, BookmarkStore, DEFAULT_BOOKMARK_CAPACITY};
pub use self::downloads::{
    DEFAULT_DOWNLOAD_CAPACITY, DownloadId, DownloadItem, DownloadRegistry, DownloadState,
    MAX_DOWNLOAD_FILENAME_LEN, sanitize_download_filename,
};
pub use self::history::{
    BrowsingHistoryEntry, BrowsingHistoryStore, DEFAULT_HISTORY_CAPACITY, HistoryEntryId,
    redact_url_query_secrets,
};
