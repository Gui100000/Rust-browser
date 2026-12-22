//! Pure-Rust portable Netscape HTML bookmark and RFC 4180 CSV import/export.
//!
//! This module provides standard browser-interoperable outbound export and inbound
//! import formats backed by workspace-locked Pure-Rust `html5ever` and `csv`
//! (`#![forbid(unsafe_code)]`, `default-features = false`). It is always available
//! on Desktop, Tablet, and Phone builds (`--no-default-features`).
//!
//! All inbound parsers and outbound exporters enforce [`MAX_PORTABLE_BUNDLE_BYTES`]
//! and validate every URL via `browser_core::config::validate_safe_url` without ever
//! leaking raw URLs or titles in error messages. Outbound exporters also scrub
//! sensitive query and fragment parameters with `browser_core::redact_url_query_secrets`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

use crate::bookmark_budget::{ExtractedBookmarkBudget, MAX_EXTRACTED_BOOKMARKS, MAX_TITLE_BYTES};
use crate::portable::{
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
};

const MAX_HTML_FOLDER_DEPTH: usize = 64;

/// Exports bookmarks to the standard Netscape Bookmark HTML format
/// (`<!DOCTYPE NETSCAPE-Bookmark-file-1>`).
///
/// Bookmarks with `folder: None` are emitted at the root level, while bookmarks
/// with `folder: Some(name)` are grouped under `<DT><H3>name</H3><DL><p>...</DL><p>`.
/// All HTML special characters in titles, folder names, and URLs are escaped.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableBookmark, export_bookmarks_html, import_bookmarks_html,
/// };
///
/// let bookmarks = vec![PortableBookmark {
///     title: "Rust & Cargo".to_owned(),
///     url: "https://www.rust-lang.org/".to_owned(),
///     folder: Some("Dev".to_owned()),
/// }];
/// let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
/// let parsed = import_bookmarks_html(&html).expect("HTML import should succeed");
/// assert_eq!(parsed, bookmarks);
/// ```
pub fn export_bookmarks_html(bookmarks: &[PortableBookmark]) -> Result<String, MigrationError> {
    let mut sanitized_urls = Vec::with_capacity(bookmarks.len());
    for (index, bm) in bookmarks.iter().enumerate() {
        validate_safe_url(&bm.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed HTML bookmark URL at index {index}: {err}"
            ))
        })?;
        sanitized_urls.push(redact_url_query_secrets(&bm.url));
    }

    let mut out = String::new();
    out.push_str("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
    out.push_str("<!-- This is an automatically generated file. -->\n");
    out.push_str("<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n");
    out.push_str("<TITLE>Bookmarks</TITLE>\n");
    out.push_str("<H1>Bookmarks</H1>\n");
    out.push_str("<DL><p>\n");

    // Preserve encounter order of folders while grouping entries in O(B) time.
    let mut folder_order: Vec<&str> = Vec::new();
    let mut seen_folders: HashSet<&str> = HashSet::new();
    let mut root_indices: Vec<usize> = Vec::new();
    let mut by_folder: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, bm) in bookmarks.iter().enumerate() {
        match bm.folder.as_deref() {
            Some(folder) if !folder.is_empty() => {
                if seen_folders.insert(folder) {
                    folder_order.push(folder);
                }
                by_folder.entry(folder).or_default().push(index);
            }
            _ => root_indices.push(index),
        }
    }

    // Emit root-level bookmarks first.
    for index in root_indices {
        let bm = &bookmarks[index];
        out.push_str("    <DT><A HREF=\"");
        push_html_escaped(&mut out, &sanitized_urls[index]);
        out.push_str("\">");
        push_html_escaped(&mut out, &bm.title);
        out.push_str("</A>\n");
        check_html_export_len(&out)?;
    }

    // Emit each folder group.
    for folder in folder_order {
        out.push_str("    <DT><H3>");
        push_html_escaped(&mut out, folder);
        out.push_str("</H3>\n");
        out.push_str("    <DL><p>\n");
        check_html_export_len(&out)?;
        if let Some(indices) = by_folder.get(folder) {
            for &index in indices {
                let bm = &bookmarks[index];
                out.push_str("        <DT><A HREF=\"");
                push_html_escaped(&mut out, &sanitized_urls[index]);
                out.push_str("\">");
                push_html_escaped(&mut out, &bm.title);
                out.push_str("</A>\n");
                check_html_export_len(&out)?;
            }
        }
        out.push_str("    </DL><p>\n");
        check_html_export_len(&out)?;
    }

    out.push_str("</DL><p>\n");
    check_html_export_len(&out)?;

    Ok(out)
}

/// Imports bookmarks from a Netscape Bookmark HTML document
/// (`<!DOCTYPE NETSCAPE-Bookmark-file-1>`).
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`], tracks `<H3>` / `<DL>` folder nesting,
/// unescapes HTML entities, and validates every URL with `validate_safe_url`.
pub fn import_bookmarks_html(html: &str) -> Result<Vec<PortableBookmark>, MigrationError> {
    if html.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: html.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let sink = BookmarkTokenSink::new();
    let tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    let buffer = BufferQueue::default();
    buffer.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&buffer);
    tokenizer.end();

    tokenizer.sink.into_result()
}

enum ActiveHtmlElement {
    H3(String),
    A {
        href: String,
        title: String,
        had_parse_error: bool,
    },
}

struct BookmarkSinkState {
    bookmarks: Vec<PortableBookmark>,
    budget: ExtractedBookmarkBudget,
    folder_stack: Vec<Option<String>>,
    pending_folder: Option<String>,
    active: Option<ActiveHtmlElement>,
    pending_tag_parse_error: bool,
    error: Option<MigrationError>,
}

struct BookmarkTokenSink {
    state: RefCell<BookmarkSinkState>,
}

impl BookmarkTokenSink {
    fn new() -> Self {
        Self {
            state: RefCell::new(BookmarkSinkState {
                bookmarks: Vec::new(),
                budget: ExtractedBookmarkBudget::new(),
                folder_stack: Vec::new(),
                pending_folder: None,
                active: None,
                pending_tag_parse_error: false,
                error: None,
            }),
        }
    }

    fn into_result(self) -> Result<Vec<PortableBookmark>, MigrationError> {
        let mut state = self.state.into_inner();
        state.finalize_active();
        if let Some(err) = state.error {
            return Err(err);
        }
        Ok(state.bookmarks)
    }
}

impl BookmarkSinkState {
    fn finalize_active(&mut self) {
        if self.error.is_some() {
            self.active = None;
            return;
        }
        let Some(active) = self.active.take() else {
            return;
        };

        match active {
            ActiveHtmlElement::H3(raw_text) => {
                let decoded = raw_text.trim();
                if let Err(err) = self
                    .budget
                    .check_folder_len("HTML bookmarks", decoded.len())
                {
                    self.error = Some(err);
                    return;
                }
                self.pending_folder = if decoded.is_empty() {
                    None
                } else {
                    Some(decoded.to_owned())
                };
            }
            ActiveHtmlElement::A {
                href,
                title,
                had_parse_error,
            } => {
                let url = href.trim().to_owned();
                let title = title.trim().to_owned();
                let index = self.bookmarks.len();

                // WHATWG HTML5 replaces raw NUL (`\0`) or `&#0;` inside attributes with
                // `U+FFFD` while emitting a parse error. Fail closed so NUL-injected URLs
                // cannot bypass `validate_safe_url`'s control-character check.
                if had_parse_error && url.contains('\u{FFFD}') {
                    self.error = Some(MigrationError::Validation(format!(
                        "disallowed HTML bookmark URL at index {index}: URL must not contain control characters or whitespace"
                    )));
                    return;
                }

                if let Err(err) = validate_safe_url(&url) {
                    self.error = Some(MigrationError::Validation(format!(
                        "disallowed HTML bookmark URL at index {index}: {err}"
                    )));
                    return;
                }

                let mut folder_len = 0usize;
                let mut folder_parts_count = 0usize;
                for part in self
                    .folder_stack
                    .iter()
                    .filter_map(|opt| opt.as_deref())
                    .filter(|s| !s.is_empty())
                {
                    if folder_parts_count > 0 {
                        folder_len = folder_len.saturating_add(1);
                    }
                    folder_len = folder_len.saturating_add(part.len());
                    folder_parts_count += 1;
                }

                if let Err(err) =
                    self.budget
                        .reserve("HTML bookmarks", title.len(), url.len(), folder_len)
                {
                    self.error = Some(err);
                    return;
                }

                let folder = if folder_parts_count == 0 {
                    None
                } else {
                    let mut joined = String::with_capacity(folder_len);
                    for (part_idx, part) in self
                        .folder_stack
                        .iter()
                        .filter_map(|opt| opt.as_deref())
                        .filter(|s| !s.is_empty())
                        .enumerate()
                    {
                        if part_idx > 0 {
                            joined.push('/');
                        }
                        joined.push_str(part);
                    }
                    Some(joined)
                };

                self.bookmarks.push(PortableBookmark { title, url, folder });
            }
        }
    }

    fn handle_tag(&mut self, tag: Tag) {
        let had_parse_error = std::mem::take(&mut self.pending_tag_parse_error);
        let tag_name: &str = &tag.name;

        match tag.kind {
            TagKind::StartTag => {
                if tag_name.eq_ignore_ascii_case("dl") {
                    self.finalize_active();
                    if self.error.is_some() {
                        return;
                    }
                    if self.folder_stack.len() >= MAX_HTML_FOLDER_DEPTH {
                        self.error = Some(MigrationError::Validation(format!(
                            "HTML bookmark folder nesting exceeds maximum depth of {MAX_HTML_FOLDER_DEPTH}"
                        )));
                        return;
                    }
                    let next_folder = self.pending_folder.take();
                    self.folder_stack.push(next_folder);
                } else if tag_name.eq_ignore_ascii_case("dt") {
                    self.finalize_active();
                } else if tag_name.eq_ignore_ascii_case("h3") {
                    self.finalize_active();
                    if self.error.is_some() {
                        return;
                    }
                    self.active = Some(ActiveHtmlElement::H3(String::new()));
                } else if tag_name.eq_ignore_ascii_case("a") {
                    self.finalize_active();
                    if self.error.is_some() {
                        return;
                    }
                    let href = tag
                        .attrs
                        .iter()
                        .find(|attr| str::eq_ignore_ascii_case(&attr.name.local, "href"))
                        .map(|attr| attr.value.to_string());
                    if let Some(href) = href {
                        self.active = Some(ActiveHtmlElement::A {
                            href,
                            title: String::new(),
                            had_parse_error,
                        });
                    }
                }
            }
            TagKind::EndTag => {
                if tag_name.eq_ignore_ascii_case("dl") {
                    self.finalize_active();
                    if self.error.is_some() {
                        return;
                    }
                    self.folder_stack.pop();
                    self.pending_folder = None;
                } else if tag_name.eq_ignore_ascii_case("h3") {
                    if matches!(self.active, Some(ActiveHtmlElement::H3(_))) {
                        self.finalize_active();
                    }
                } else if tag_name.eq_ignore_ascii_case("a")
                    && matches!(self.active, Some(ActiveHtmlElement::A { .. }))
                {
                    self.finalize_active();
                }
            }
        }
    }
}

impl TokenSink for BookmarkTokenSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        let mut state = self.state.borrow_mut();
        if state.error.is_some() {
            return TokenSinkResult::Continue;
        }

        match token {
            Token::ParseError(_) => {
                state.pending_tag_parse_error = true;
            }
            Token::TagToken(tag) => {
                state.handle_tag(tag);
            }
            Token::CharacterTokens(text) => {
                state.pending_tag_parse_error = false;
                match state.active.as_mut() {
                    Some(ActiveHtmlElement::H3(buf)) => buf.push_str(&text),
                    Some(ActiveHtmlElement::A { title, .. }) => title.push_str(&text),
                    None => {}
                }
            }
            Token::EOFToken => {
                state.finalize_active();
            }
            Token::CommentToken(_) | Token::DoctypeToken(_) | Token::NullCharacterToken => {
                state.pending_tag_parse_error = false;
            }
        }

        TokenSinkResult::Continue
    }

    fn end(&self) {
        self.state.borrow_mut().finalize_active();
    }
}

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
    let mut record = csv::StringRecord::new();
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
    let mut record = csv::StringRecord::new();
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

fn check_html_export_len(out: &str) -> Result<(), MigrationError> {
    if out.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: out.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(())
}

fn push_html_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

struct BoundedCsvWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    exceeded: Option<usize>,
}

impl BoundedCsvWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            exceeded: None,
        }
    }
}

impl Write for BoundedCsvWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().saturating_add(data.len());
        if new_len > self.max_bytes {
            self.exceeded = Some(new_len);
            return Err(io::Error::other(
                "CSV export exceeds MAX_PORTABLE_BUNDLE_BYTES",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn new_bounded_csv_writer() -> csv::Writer<BoundedCsvWriter> {
    csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(BoundedCsvWriter::new(MAX_PORTABLE_BUNDLE_BYTES))
}

fn write_csv_record<I, T>(
    writer: &mut csv::Writer<BoundedCsvWriter>,
    record: I,
) -> Result<(), MigrationError>
where
    I: IntoIterator<Item = T>,
    T: AsRef<[u8]>,
{
    if writer.write_record(record).is_err() {
        if let Some(actual_bytes) = writer.get_ref().exceeded {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }
        return Err(MigrationError::Validation(
            "failed to serialize CSV record".to_owned(),
        ));
    }
    Ok(())
}

fn finish_csv_writer(mut writer: csv::Writer<BoundedCsvWriter>) -> Result<String, MigrationError> {
    if writer.flush().is_err() {
        if let Some(actual_bytes) = writer.get_ref().exceeded {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }
        return Err(MigrationError::Validation(
            "failed to flush CSV export".to_owned(),
        ));
    }

    let inner = match writer.into_inner() {
        Ok(inner) => inner,
        Err(err) => {
            if let Some(actual_bytes) = err.into_inner().get_ref().exceeded {
                return Err(MigrationError::PayloadTooLarge {
                    actual_bytes,
                    max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
                });
            }
            return Err(MigrationError::Validation(
                "failed to finalize CSV export".to_owned(),
            ));
        }
    };

    if let Some(actual_bytes) = inner.exceeded {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    String::from_utf8(inner.buf)
        .map_err(|_| MigrationError::Validation("CSV export produced invalid UTF-8".to_owned()))
}

fn prepare_csv_input(input: &str) -> Result<&str, MigrationError> {
    if input.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    if !stripped.is_empty() {
        validate_rfc4180_quotes(stripped)?;
    }
    Ok(stripped)
}

fn new_csv_reader(input: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input.as_bytes())
}

fn validate_rfc4180_quotes(input: &str) -> Result<(), MigrationError> {
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut just_closed_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            }
            continue;
        }
        if just_closed_quote {
            match ch {
                ',' | '\r' | '\n' => {
                    just_closed_quote = false;
                    at_field_start = true;
                }
                _ => {
                    return Err(MigrationError::Validation(
                        "unexpected character after closing quote in CSV field".to_owned(),
                    ));
                }
            }
            continue;
        }
        match ch {
            '"' => {
                if at_field_start {
                    in_quotes = true;
                    at_field_start = false;
                } else {
                    return Err(MigrationError::Validation(
                        "unexpected quote inside unquoted CSV field".to_owned(),
                    ));
                }
            }
            ',' | '\r' | '\n' => {
                at_field_start = true;
            }
            _ => {
                at_field_start = false;
            }
        }
    }

    if in_quotes {
        return Err(MigrationError::Validation(
            "unterminated quoted field in CSV input".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_entities_round_trip() {
        let raw = "Rust <2026> & \"Cargo\" 'Tools'";
        let mut escaped = String::new();
        push_html_escaped(&mut escaped, raw);
        assert_eq!(
            escaped,
            "Rust &lt;2026&gt; &amp; &quot;Cargo&quot; &#39;Tools&#39;"
        );
        let html = format!(
            "<DL><DT><A HREF=\"https://example.org/\">{escaped}</A><DT><A HREF=\"https://example.org/2\">&#x41;&#66;&apos;</A></DL>"
        );
        let parsed = import_bookmarks_html(&html).expect("HTML entity round-trip should succeed");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].title, raw);
        assert_eq!(parsed[1].title, "AB'");
    }

    #[test]
    fn csv_handles_embedded_commas_quotes_and_newlines() {
        let bookmarks = vec![
            PortableBookmark {
                title: "Line1\nLine2, \"Quoted\"".to_owned(),
                url: "https://example.com/a?x=1&y=2".to_owned(),
                folder: Some("Work, Personal".to_owned()),
            },
            PortableBookmark {
                title: "Simple".to_owned(),
                url: "https://www.rust-lang.org/".to_owned(),
                folder: None,
            },
        ];

        let csv = export_bookmarks_csv(&bookmarks).expect("CSV export");
        let parsed = import_bookmarks_csv(&csv).expect("CSV import");
        assert_eq!(parsed, bookmarks);
    }

    #[test]
    fn csv_rejects_malformed_quotes() {
        let unclosed = "title,url,folder\r\n\"unclosed,https://example.com/,";
        assert!(matches!(
            import_bookmarks_csv(unclosed),
            Err(MigrationError::Validation(_))
        ));

        let stray = "title,url,folder\r\nabc\"def,https://example.com/,";
        assert!(matches!(
            import_bookmarks_csv(stray),
            Err(MigrationError::Validation(_))
        ));
    }

    #[test]
    fn export_html_and_csv_redact_query_and_fragment_secrets() {
        let bookmarks = vec![
            PortableBookmark {
                title: "Root Callback".to_owned(),
                url: "https://example.org/cb?access_token=gho_root999&page=2#id_token=jwt_root888"
                    .to_owned(),
                folder: None,
            },
            PortableBookmark {
                title: "Folder API".to_owned(),
                url: "https://example.org/api?api_key=key_folder777&lang=en#section".to_owned(),
                folder: Some("Work".to_owned()),
            },
        ];

        let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
        assert!(!html.contains("gho_root999"));
        assert!(!html.contains("jwt_root888"));
        assert!(!html.contains("key_folder777"));
        assert!(html.contains("access_token=[REDACTED]"));
        assert!(html.contains("id_token=[REDACTED]"));
        assert!(html.contains("api_key=[REDACTED]"));
        assert!(html.contains("page=2"));
        assert!(html.contains("lang=en#section"));

        let csv_bm = export_bookmarks_csv(&bookmarks).expect("bookmarks CSV export should succeed");
        assert!(!csv_bm.contains("gho_root999"));
        assert!(!csv_bm.contains("jwt_root888"));
        assert!(!csv_bm.contains("key_folder777"));
        assert!(csv_bm.contains("access_token=[REDACTED]"));
        assert!(csv_bm.contains("id_token=[REDACTED]"));
        assert!(csv_bm.contains("api_key=[REDACTED]"));
        assert!(csv_bm.contains("page=2"));

        let history = vec![PortableHistoryEntry {
            url: "https://example.org/login?session_id=sess_hist555&tab=1#token=frag_hist444"
                .to_owned(),
            title: "Login".to_owned(),
            visit_count: 4,
        }];
        let csv_hist = export_history_csv(&history).expect("history CSV export should succeed");
        assert!(!csv_hist.contains("sess_hist555"));
        assert!(!csv_hist.contains("frag_hist444"));
        assert!(csv_hist.contains("session_id=[REDACTED]"));
        assert!(csv_hist.contains("token=[REDACTED]"));
        assert!(csv_hist.contains("tab=1"));
    }

    #[test]
    fn export_html_and_csv_reject_unsafe_and_userinfo_urls_without_leaking() {
        let disallowed = [
            ("javascript:alert('leak_js_91')", "leak_js_91"),
            (
                "data:text/html,<script>leak_data_92</script>",
                "leak_data_92",
            ),
            (
                "https://alice:pw_leak_93@example.org/private?token=tok_leak_94",
                "pw_leak_93",
            ),
            (
                "http://169.254.169.254/latest/meta-data/",
                "169.254.169.254",
            ),
        ];

        for (bad_url, forbidden_substr) in disallowed {
            let bookmarks = vec![
                PortableBookmark {
                    title: "Safe".to_owned(),
                    url: "https://www.rust-lang.org/".to_owned(),
                    folder: None,
                },
                PortableBookmark {
                    title: "Unsafe".to_owned(),
                    url: bad_url.to_owned(),
                    folder: Some("Bad".to_owned()),
                },
            ];

            let html_err = export_bookmarks_html(&bookmarks)
                .expect_err("HTML export must reject unsafe bookmark URL");
            assert!(matches!(html_err, MigrationError::Validation(_)));
            let html_msg = html_err.to_string();
            assert!(html_msg.contains("index 1"));
            assert!(!html_msg.contains(forbidden_substr));
            assert!(!html_msg.contains("tok_leak_94"));

            let csv_bm_err = export_bookmarks_csv(&bookmarks)
                .expect_err("CSV bookmark export must reject unsafe bookmark URL");
            assert!(matches!(csv_bm_err, MigrationError::Validation(_)));
            let csv_bm_msg = csv_bm_err.to_string();
            assert!(csv_bm_msg.contains("index 1"));
            assert!(!csv_bm_msg.contains(forbidden_substr));
            assert!(!csv_bm_msg.contains("tok_leak_94"));

            let history = vec![PortableHistoryEntry {
                url: bad_url.to_owned(),
                title: "Unsafe".to_owned(),
                visit_count: 1,
            }];
            let csv_hist_err = export_history_csv(&history)
                .expect_err("CSV history export must reject unsafe history URL");
            assert!(matches!(csv_hist_err, MigrationError::Validation(_)));
            let csv_hist_msg = csv_hist_err.to_string();
            assert!(csv_hist_msg.contains("index 0"));
            assert!(!csv_hist_msg.contains(forbidden_substr));
            assert!(!csv_hist_msg.contains("tok_leak_94"));
        }
    }

    #[test]
    fn import_html_handles_unclosed_h3_and_a_tags_in_linear_time() {
        let mut html = String::from("<DL><p>\n");
        for _ in 0..4_000 {
            html.push_str("<DT><H3>UnclosedFolder");
        }
        for _ in 0..1_000 {
            html.push_str("<DT><A HREF=\"https://example.org/\">UnclosedLink");
        }
        html.push_str("</DL><p>\n");

        let start = std::time::Instant::now();
        let parsed = import_bookmarks_html(&html).expect("unclosed tags should parse cleanly");
        let elapsed = start.elapsed();

        assert_eq!(parsed.len(), 1_000);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected linear-time parse for 4,000 unclosed <H3> tags, took {elapsed:?}"
        );
    }

    #[test]
    fn html_import_handles_unmatched_ampersands_and_multibyte_utf8_in_linear_time() {
        let body_amps = "&".repeat(40_000);
        let title_amps = "&".repeat(2_000);
        let html = format!(
            "<DL><p>{body_amps}<DT><A HREF=\"https://example.org/\">{title_amps}&éééééééé;&amp;&#x1F600;</A></DL>"
        );

        let start = std::time::Instant::now();
        let parsed = import_bookmarks_html(&html).expect("unmatched ampersands should parse");
        let elapsed = start.elapsed();

        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].title.starts_with(&title_amps));
        assert!(parsed[0].title.ends_with("&éééééééé;&😀"));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected linear-time entity decode for 40,000+ ampersands, took {elapsed:?}"
        );
    }

    #[test]
    fn import_html_rejects_folder_stack_and_cumulative_byte_amplification() {
        use crate::bookmark_budget::{MAX_EXTRACTED_BOOKMARK_BYTES, MAX_FOLDER_NAME_BYTES};

        // 1. Single folder name exceeding MAX_FOLDER_NAME_BYTES is rejected immediately.
        let oversized_folder = "F".repeat(MAX_FOLDER_NAME_BYTES + 64);
        let oversized_html = format!(
            "<DL><p><DT><H3>{oversized_folder}</H3><DL><p><DT><A HREF=\"https://example.org/\">A</A></DL></DL>"
        );
        let err = import_bookmarks_html(&oversized_html)
            .expect_err("oversized HTML folder name must be rejected");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains("FFFFFFFF"));

        // 2. Folder amplification within per-folder limit that exceeds MAX_EXTRACTED_BOOKMARK_BYTES
        // fails fast with PayloadTooLarge before allocating 64+ MiB.
        let folder = "A".repeat(MAX_FOLDER_NAME_BYTES);
        let bookmarks_needed = (MAX_EXTRACTED_BOOKMARK_BYTES / MAX_FOLDER_NAME_BYTES) + 50;
        let mut amp_html = format!("<DL><p><DT><H3>{folder}</H3><DL><p>\n");
        for _ in 0..bookmarks_needed {
            amp_html.push_str("<DT><A HREF=\"https://e.co/\">t</A>\n");
        }
        amp_html.push_str("</DL><p></DL><p>\n");

        let amp_err = import_bookmarks_html(&amp_html)
            .expect_err("amplified HTML folder copies must fail fast");
        assert!(matches!(amp_err, MigrationError::PayloadTooLarge { .. }));
    }

    #[test]
    fn export_html_handles_many_distinct_folders_in_linear_time_and_caps_size() {
        let bookmarks: Vec<PortableBookmark> = (0..5_000)
            .map(|i| PortableBookmark {
                title: format!("Item {i}"),
                url: format!("https://example.org/{i}"),
                folder: Some(format!("Folder-{i}")),
            })
            .collect();

        let start = std::time::Instant::now();
        let html = export_bookmarks_html(&bookmarks).expect("5,000 folders export should succeed");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected O(B) HTML export for 5,000 distinct folders, took {elapsed:?}"
        );
        let first_idx = html.find("Folder-0").expect("Folder-0 present");
        let last_idx = html.find("Folder-4999").expect("Folder-4999 present");
        assert!(first_idx < last_idx, "encounter order must be preserved");

        // Oversized export fails fast with PayloadTooLarge.
        let big_title = "T".repeat(16 * 1024);
        let oversized: Vec<PortableBookmark> = (0..800)
            .map(|i| PortableBookmark {
                title: big_title.clone(),
                url: format!("https://example.org/{i}"),
                folder: Some("Big".to_owned()),
            })
            .collect();
        assert!(matches!(
            export_bookmarks_html(&oversized),
            Err(MigrationError::PayloadTooLarge { .. })
        ));
    }
}
