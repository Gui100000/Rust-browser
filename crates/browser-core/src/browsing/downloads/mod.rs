//! Bounded download lifecycle tracker and fail-closed filename sanitization.

mod registry;
mod sanitize;
mod transitions;
mod types;

#[cfg(test)]
mod tests;

pub use self::registry::{DEFAULT_DOWNLOAD_CAPACITY, DownloadRegistry};
pub use self::sanitize::{MAX_DOWNLOAD_FILENAME_LEN, sanitize_download_filename};
pub use self::types::{DownloadId, DownloadItem, DownloadState};
