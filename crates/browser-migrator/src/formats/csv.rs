use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;

use crate::bookmark_budget::{ExtractedBookmarkBudget, MAX_EXTRACTED_BOOKMARKS, MAX_TITLE_BYTES};
use crate::portable::{
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
};

use super::csv_io::{
    finish_csv_writer, new_bounded_csv_writer, new_csv_reader, prepare_csv_input, write_csv_record,
};

/// Exports bookmarks to RFC 4180 CSV format with header `title,url,folder`.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableBookmark, export_bookmarks_csv, import_bookmarks_csv,
/// };
///
/// let bookmarks = vec![PortableBookmark {
///     title: "Rust, Systems \"Language\"".to_owned(),
///     url: "https://www.rust-lang.org/".to_owned(),
///     folder: Some("Dev".to_owned()),
/// }];
/// let csv = export_bookmarks_csv(&bookmarks).expect("CSV export should succeed");
/// let parsed = import_bookmarks_csv(&csv).expect("CSV import should succeed");
/// assert_eq!(parsed, bookmarks);
/// ```
pub fn export_bookmarks_csv(bookmarks: &[PortableBookmark]) -> Result<String, MigrationError> {
    let mut writer = new_bounded_csv_writer();
    write_csv_record(&mut writer, ["title", "url", "folder"])?;

    for (index, bm) in bookmarks.iter().enumerate() {
        validate_safe_url(&bm.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed CSV bookmark URL at index {index}: {err}"
            ))
        })?;
        let safe_url = redact_url_query_secrets(&bm.url);
        write_csv_record(
            &mut writer,
            [
                bm.title.as_str(),
                safe_url.as_str(),
                bm.folder.as_deref().unwrap_or_default(),
            ],
        )?;
    }

    finish_csv_writer(writer)
}

/// Imports bookmarks from an RFC 4180 CSV document with header `title,url,folder`.
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`] and validates every URL with
/// `validate_safe_url`.
pub fn import_bookmarks_csv(csv: &str) -> Result<Vec<PortableBookmark>, MigrationError> {
    let input = prepare_csv_input(csv)?;
    if input.is_empty() {
        return Err(MigrationError::Validation(
            "bookmarks CSV is empty (missing header row)".to_owned(),
        ));
    }

    let mut reader = new_csv_reader(input);
    let mut record = ::csv::StringRecord::new();
    let has_header = reader
        .read_record(&mut record)
        .map_err(|_| MigrationError::Validation("failed to parse bookmarks CSV".to_owned()))?;
    if !has_header {
        return Err(MigrationError::Validation(
            "bookmarks CSV is empty (missing header row)".to_owned(),
        ));
    }

    if record.len() != 3
        || !record
            .get(0)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("title"))
        || !record
            .get(1)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("url"))
        || !record
            .get(2)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("folder"))
    {
        return Err(MigrationError::Validation(
            "bookmarks CSV header must be 'title,url,folder'".to_owned(),
        ));
    }

    let mut bookmarks = Vec::new();
    let mut budget = ExtractedBookmarkBudget::new();
    let mut index = 0usize;

    while reader
        .read_record(&mut record)
        .map_err(|_| MigrationError::Validation("failed to parse bookmarks CSV".to_owned()))?
    {
        if record.len() != 3 {
            return Err(MigrationError::Validation(format!(
                "bookmarks CSV row {index} has {} columns (expected 3)",
                record.len()
            )));
        }

        let title = record.get(0).unwrap_or_default().to_owned();
        let url = record.get(1).unwrap_or_default().to_owned();
        let folder_raw = record.get(2).unwrap_or_default();
        let folder = if folder_raw.is_empty() {
            None
        } else {
            Some(folder_raw.to_owned())
        };

        validate_safe_url(&url).map_err(|err| {
            MigrationError::Validation(format!("disallowed CSV bookmark URL at row {index}: {err}"))
        })?;

        let folder_len = folder.as_deref().map_or(0, str::len);
        budget.reserve("CSV bookmarks", title.len(), url.len(), folder_len)?;

        bookmarks.push(PortableBookmark { title, url, folder });
        index += 1;
    }

    Ok(bookmarks)
}

/// Exports browsing history entries to RFC 4180 CSV format with header
/// `url,title,visit_count`.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableHistoryEntry, export_history_csv, import_history_csv,
/// };
///
/// let history = vec![PortableHistoryEntry {
///     url: "https://docs.rs/".to_owned(),
///     title: "Docs.rs".to_owned(),
///     visit_count: 12,
/// }];
/// let csv = export_history_csv(&history).expect("CSV export should succeed");
/// let parsed = import_history_csv(&csv).expect("CSV import should succeed");
/// assert_eq!(parsed, history);
/// ```
pub fn export_history_csv(history: &[PortableHistoryEntry]) -> Result<String, MigrationError> {
    let mut writer = new_bounded_csv_writer();
    write_csv_record(&mut writer, ["url", "title", "visit_count"])?;

    for (index, entry) in history.iter().enumerate() {
        validate_safe_url(&entry.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed CSV history URL at index {index}: {err}"
            ))
        })?;
        let safe_url = redact_url_query_secrets(&entry.url);
        let visits = entry.visit_count.to_string();
        write_csv_record(
            &mut writer,
            [safe_url.as_str(), entry.title.as_str(), visits.as_str()],
        )?;
    }

    finish_csv_writer(writer)
}

/// Imports browsing history entries from an RFC 4180 CSV document with header
/// `url,title,visit_count`.
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`] and validates every URL with
/// `validate_safe_url`.
pub fn import_history_csv(csv: &str) -> Result<Vec<PortableHistoryEntry>, MigrationError> {
    let input = prepare_csv_input(csv)?;
    if input.is_empty() {
        return Err(MigrationError::Validation(
            "history CSV is empty (missing header row)".to_owned(),
        ));
    }

    let mut reader = new_csv_reader(input);
    let mut record = ::csv::StringRecord::new();
    let has_header = reader
        .read_record(&mut record)
        .map_err(|_| MigrationError::Validation("failed to parse history CSV".to_owned()))?;
    if !has_header {
        return Err(MigrationError::Validation(
            "history CSV is empty (missing header row)".to_owned(),
        ));
    }

    if record.len() != 3
        || !record
            .get(0)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("url"))
        || !record
            .get(1)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("title"))
        || !record
            .get(2)
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("visit_count"))
    {
        return Err(MigrationError::Validation(
            "history CSV header must be 'url,title,visit_count'".to_owned(),
        ));
    }

    let mut history = Vec::new();
    let mut retained_bytes = 0usize;
    let mut index = 0usize;

    while reader
        .read_record(&mut record)
        .map_err(|_| MigrationError::Validation("failed to parse history CSV".to_owned()))?
    {
        if record.len() != 3 {
            return Err(MigrationError::Validation(format!(
                "history CSV row {index} has {} columns (expected 3)",
                record.len()
            )));
        }

        if history.len() >= MAX_EXTRACTED_BOOKMARKS {
            return Err(MigrationError::Validation(format!(
                "CSV history exceeds maximum supported count of {MAX_EXTRACTED_BOOKMARKS}"
            )));
        }

        let url = record.get(0).unwrap_or_default().to_owned();
        let title = record.get(1).unwrap_or_default().to_owned();
        let visit_count = record
            .get(2)
            .unwrap_or_default()
            .trim()
            .parse::<u64>()
            .map_err(|_| {
                MigrationError::Validation(format!(
                    "invalid visit_count integer in history CSV at row {index}"
                ))
            })?;

        if title.len() > MAX_TITLE_BYTES {
            return Err(MigrationError::Validation(format!(
                "CSV history title exceeds maximum length of {MAX_TITLE_BYTES} bytes"
            )));
        }

        let next_bytes = retained_bytes
            .saturating_add(url.len())
            .saturating_add(title.len());
        if next_bytes > MAX_PORTABLE_BUNDLE_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: next_bytes,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }

        validate_safe_url(&url).map_err(|err| {
            MigrationError::Validation(format!("disallowed CSV history URL at row {index}: {err}"))
        })?;

        retained_bytes = next_bytes;
        history.push(PortableHistoryEntry {
            url,
            title,
            visit_count,
        });
        index += 1;
    }

    Ok(history)
}
