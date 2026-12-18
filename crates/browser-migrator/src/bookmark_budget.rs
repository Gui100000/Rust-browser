//! Internal shared memory and count budget enforcement for bookmark extractors.
//!
//! Prevents heap-amplification DoS across Netscape HTML import, Gecko SQLite
//! extraction, and Chromium JSON extraction without altering public bundle types.

use crate::portable::{MAX_PORTABLE_BUNDLE_BYTES, MigrationError};

/// Maximum number of bookmarks extracted from a single source.
pub(crate) const MAX_EXTRACTED_BOOKMARKS: usize = 100_000;

/// Maximum cumulative retained bytes across `title`, `url`, and `folder` fields
/// for all bookmarks extracted from a single source (10 MiB).
pub(crate) const MAX_EXTRACTED_BOOKMARK_BYTES: usize = MAX_PORTABLE_BUNDLE_BYTES;

/// Maximum byte length permitted for a single bookmark folder name or path (4 KiB).
pub(crate) const MAX_FOLDER_NAME_BYTES: usize = 4 * 1024;

/// Maximum byte length permitted for a single bookmark title (4 KiB).
pub(crate) const MAX_TITLE_BYTES: usize = 4 * 1024;

/// Tracks extracted bookmark count and cumulative retained string bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExtractedBookmarkBudget {
    bookmark_count: usize,
    retained_bytes: usize,
    max_bookmarks: usize,
    max_bytes: usize,
    max_folder_bytes: usize,
    max_title_bytes: usize,
}

impl Default for ExtractedBookmarkBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtractedBookmarkBudget {
    /// Creates a new budget tracker using the crate-wide default limits.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            bookmark_count: 0,
            retained_bytes: 0,
            max_bookmarks: MAX_EXTRACTED_BOOKMARKS,
            max_bytes: MAX_EXTRACTED_BOOKMARK_BYTES,
            max_folder_bytes: MAX_FOLDER_NAME_BYTES,
            max_title_bytes: MAX_TITLE_BYTES,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_limits(
        max_bookmarks: usize,
        max_bytes: usize,
        max_folder_bytes: usize,
        max_title_bytes: usize,
    ) -> Self {
        Self {
            bookmark_count: 0,
            retained_bytes: 0,
            max_bookmarks,
            max_bytes,
            max_folder_bytes,
            max_title_bytes,
        }
    }

    /// Validates that a single folder name or joined folder path fits within the
    /// per-folder byte limit without leaking the folder string in error output.
    pub(crate) fn check_folder_len(
        &self,
        source: &str,
        folder_len: usize,
    ) -> Result<(), MigrationError> {
        if folder_len > self.max_folder_bytes {
            return Err(MigrationError::Validation(format!(
                "{source} folder name exceeds maximum length of {} bytes",
                self.max_folder_bytes
            )));
        }
        Ok(())
    }

    /// Reserves count and cumulative byte budget for one extracted bookmark before
    /// cloning or pushing its strings.
    pub(crate) fn reserve(
        &mut self,
        source: &str,
        title_len: usize,
        url_len: usize,
        folder_len: usize,
    ) -> Result<(), MigrationError> {
        if self.bookmark_count >= self.max_bookmarks {
            return Err(MigrationError::Validation(format!(
                "{source} exceeds maximum supported count of {}",
                self.max_bookmarks
            )));
        }

        if title_len > self.max_title_bytes {
            return Err(MigrationError::Validation(format!(
                "{source} title exceeds maximum length of {} bytes",
                self.max_title_bytes
            )));
        }

        self.check_folder_len(source, folder_len)?;

        let entry_bytes = title_len.saturating_add(url_len).saturating_add(folder_len);
        let next_bytes = self.retained_bytes.saturating_add(entry_bytes);
        if next_bytes > self.max_bytes {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: next_bytes,
                max_bytes: self.max_bytes,
            });
        }

        self.bookmark_count += 1;
        self.retained_bytes = next_bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_enforces_count_field_and_cumulative_byte_limits() {
        let mut count_budget = ExtractedBookmarkBudget::with_limits(2, 1024, 64, 64);
        count_budget
            .reserve("test", 10, 20, 5)
            .expect("first within count");
        count_budget
            .reserve("test", 10, 20, 5)
            .expect("second within count");
        assert!(matches!(
            count_budget.reserve("test", 10, 20, 5),
            Err(MigrationError::Validation(_))
        ));

        let mut field_budget = ExtractedBookmarkBudget::with_limits(10, 1024, 16, 32);
        assert!(matches!(
            field_budget.reserve("test", 33, 10, 0),
            Err(MigrationError::Validation(_))
        ));
        assert!(matches!(
            field_budget.reserve("test", 10, 10, 17),
            Err(MigrationError::Validation(_))
        ));

        let mut bytes_budget = ExtractedBookmarkBudget::with_limits(10, 50, 64, 64);
        bytes_budget
            .reserve("test", 10, 15, 5)
            .expect("30 bytes within 50");
        assert!(matches!(
            bytes_budget.reserve("test", 10, 15, 5),
            Err(MigrationError::PayloadTooLarge {
                actual_bytes: 60,
                max_bytes: 50,
            })
        ));
    }
}
