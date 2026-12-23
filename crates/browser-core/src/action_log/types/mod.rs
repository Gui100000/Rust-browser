mod entry;
mod enums;
mod filter;
mod redaction;

use thiserror::Error;

pub use self::entry::BrowserActionLogEntry;
pub use self::enums::{ActionActorSegment, ActionOutcome, ActionSeverity};
pub use self::filter::ActionLogFilter;
pub use self::redaction::{redact_action_log_text, redact_action_log_text_cow};

/// Current schema version for JSON export/import bundles.
pub const ACTION_LOG_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of entries retained by [`super::BrowserActionLogStore`].
pub const DEFAULT_ACTION_LOG_CAPACITY: usize = 4_096;

/// Default maximum number of entries accepted during a single JSON or NDJSON import.
pub const DEFAULT_MAX_IMPORT_ENTRIES: usize = 10_000;

/// Default maximum file size in bytes read by [`super::BrowserActionLogStore::import_from_file`].
pub const DEFAULT_MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Errors returned by action log export, import, and file I/O operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ActionLogError {
    /// Input JSON or NDJSON could not be parsed.
    #[error("invalid action log JSON: {0}")]
    InvalidJson(String),

    /// An entry object was missing a required field or had an invalid field value.
    #[error("invalid action log entry: {0}")]
    InvalidEntry(String),

    /// JSON bundle declared an unsupported `schema_version`.
    #[error("unsupported action log schema_version {found} (supported: {supported})")]
    UnsupportedSchemaVersion {
        /// Schema version found in the imported payload.
        found: u32,
        /// Schema version supported by this build.
        supported: u32,
    },

    /// Import payload contained more entries than the configured cap.
    #[error("action log import exceeded maximum entry cap of {max_entries}")]
    ImportLimitExceeded {
        /// Maximum number of entries allowed for the import operation.
        max_entries: usize,
    },

    /// Source file exceeded the bounded read limit before parsing.
    #[error("action log file exceeded maximum read size of {max_bytes} bytes")]
    FileTooLarge {
        /// Maximum number of bytes allowed when reading a file.
        max_bytes: u64,
    },

    /// Filesystem read or write operation failed.
    #[error("action log I/O error: {0}")]
    IoError(String),
}
