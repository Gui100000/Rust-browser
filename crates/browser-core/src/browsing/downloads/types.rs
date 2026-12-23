use std::fmt;

use serde::{Deserialize, Serialize};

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

/// Metadata and lifecycle state of a tracked download in
/// [`DownloadRegistry`](super::DownloadRegistry).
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
