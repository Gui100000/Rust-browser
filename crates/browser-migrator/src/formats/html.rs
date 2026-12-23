use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

use crate::bookmark_budget::ExtractedBookmarkBudget;
use crate::portable::{MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark};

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

fn check_html_export_len(out: &str) -> Result<(), MigrationError> {
    if out.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: out.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(())
}

pub(super) fn push_html_escaped(out: &mut String, input: &str) {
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
