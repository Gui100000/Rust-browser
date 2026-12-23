//! HTTP response types, metadata accessors, and character-set decoding.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg(feature = "net")]
use super::charset;

/// Structured HTTP response metadata captured from response headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseMetadata {
    /// Final canonical URL after following any validated redirects.
    pub final_url: String,
    /// HTTP status code (e.g., `200`, `404`).
    pub status_code: u16,
    /// Captured `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Captured `Content-Language` header value, if present.
    pub content_language: Option<String>,
    /// Captured `X-Robots-Tag` header value, if present.
    pub x_robots_tag: Option<String>,
    /// Captured `TDM-Reservation` header value, if present.
    pub tdm_reservation: Option<String>,
    /// Captured `TDM-Policy` header value, if present.
    pub tdm_policy: Option<String>,
    /// All captured response headers normalized to lowercase header names (single-value
    /// backwards-compatible map; duplicate `Set-Cookie` headers are preserved individually in
    /// [`Self::raw_headers`] and accessible via [`Self::header_values`]).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// All captured response headers in wire order with lowercase header names, preserving
    /// duplicate headers (such as multiple `Set-Cookie` headers) without comma-folding.
    #[serde(default)]
    pub raw_headers: Vec<(String, String)>,
}

impl HttpResponseMetadata {
    /// Constructs [`HttpResponseMetadata`] from normalized lowercase response headers.
    #[must_use]
    pub fn from_headers(
        final_url: String,
        status_code: u16,
        headers: BTreeMap<String, String>,
    ) -> Self {
        let raw_headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let content_type = headers.get("content-type").cloned();
        let content_language = headers.get("content-language").cloned();
        let x_robots_tag = headers.get("x-robots-tag").cloned();
        let tdm_reservation = headers.get("tdm-reservation").cloned();
        let tdm_policy = headers.get("tdm-policy").cloned();
        Self {
            final_url,
            status_code,
            content_type,
            content_language,
            x_robots_tag,
            tdm_reservation,
            tdm_policy,
            headers,
            raw_headers,
        }
    }

    /// Constructs [`HttpResponseMetadata`] from wire-ordered `(lowercase_name, value)` pairs,
    /// preserving duplicate headers (especially `set-cookie`) without comma-folding while
    /// maintaining backwards-compatible single-value lookups in [`Self::headers`].
    #[must_use]
    pub fn from_raw_headers(
        final_url: String,
        status_code: u16,
        raw_headers: Vec<(String, String)>,
    ) -> Self {
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in &raw_headers {
            if name == "set-cookie" {
                headers.entry(name.clone()).or_insert_with(|| value.clone());
            } else {
                headers
                    .entry(name.clone())
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(value);
                    })
                    .or_insert_with(|| value.clone());
            }
        }
        let content_type = headers.get("content-type").cloned();
        let content_language = headers.get("content-language").cloned();
        let x_robots_tag = headers.get("x-robots-tag").cloned();
        let tdm_reservation = headers.get("tdm-reservation").cloned();
        let tdm_policy = headers.get("tdm-policy").cloned();
        Self {
            final_url,
            status_code,
            content_type,
            content_language,
            x_robots_tag,
            tdm_reservation,
            tdm_policy,
            headers,
            raw_headers,
        }
    }

    /// Returns all individual response header values matching `name` (case-insensitive) in wire
    /// order without comma-folding (ideal for `set-cookie`).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let target = name.to_ascii_lowercase();
        if !self.raw_headers.is_empty() {
            return self
                .raw_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(&target))
                .map(|(_, v)| v.as_str())
                .collect();
        }
        self.headers
            .get(&target)
            .map(|v| vec![v.as_str()])
            .unwrap_or_default()
    }

    /// Returns the backwards-compatible single/folded response header value matching `name`
    /// (case-insensitive).
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers.get(&target).map(String::as_str)
    }
}

/// Complete HTTP response containing decoded body bytes and structured [`HttpResponseMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Structured response status, final URL, and captured compliance/content headers.
    pub metadata: HttpResponseMetadata,
    /// Decoded response body bytes (already decompressed if `gzip`, `deflate`, or `br`).
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Decodes the response body as UTF-8, replacing invalid byte sequences lossily.
    #[must_use]
    pub fn body_text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Decodes the response body into a UTF-8 `String`, respecting UTF-8/UTF-16 BOMs, unfolded
    /// HTTP `Content-Type` `charset=` parameters, and bounded HTML `<meta>` charset declarations
    /// via Pure-Rust `encoding_rs` when the `net` feature is enabled, and falling back cleanly to
    /// UTF-8 lossy decoding otherwise.
    #[must_use]
    pub fn decode_body_text(&self) -> String {
        #[cfg(feature = "net")]
        {
            if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(&self.body) {
                return decode_with_encoding_rs(encoding, &self.body[bom_len..]);
            }

            let encoding = resolve_content_type_encoding(&self.metadata)
                .or_else(|| {
                    if charset::should_prescan_html_meta(&self.metadata) {
                        charset::prescan_html_meta_charset(&self.body)
                    } else {
                        None
                    }
                })
                .unwrap_or(encoding_rs::UTF_8);

            decode_with_encoding_rs(encoding, &self.body)
        }

        #[cfg(not(feature = "net"))]
        {
            let bytes = self
                .body
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&self.body);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

#[cfg(feature = "net")]
fn resolve_content_type_encoding(
    metadata: &HttpResponseMetadata,
) -> Option<&'static encoding_rs::Encoding> {
    let values = metadata.header_values("content-type");
    if !values.is_empty() {
        for raw in values.into_iter().rev() {
            if let Some(enc) = parse_content_type_encoding(raw) {
                return Some(enc);
            }
        }
        return None;
    }

    metadata
        .content_type
        .as_deref()
        .and_then(parse_content_type_encoding)
}

#[cfg(feature = "net")]
fn parse_content_type_encoding(content_type: &str) -> Option<&'static encoding_rs::Encoding> {
    for part in content_type.rsplit(',') {
        if let Some(label) = parse_content_type_charset(part)
            && let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes())
        {
            return Some(enc);
        }
    }
    None
}

#[cfg(feature = "net")]
pub(super) fn parse_content_type_charset(content_type: &str) -> Option<&str> {
    for segment in content_type.rsplit(',') {
        for param in segment.split(';').skip(1) {
            let trimmed = param.trim();
            let Some((key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("charset") {
                let val = raw_val.trim();
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                    .unwrap_or(val)
                    .trim();
                if !unquoted.is_empty() {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

#[cfg(feature = "net")]
fn decode_with_encoding_rs(encoding: &'static encoding_rs::Encoding, bytes: &[u8]) -> String {
    if encoding == encoding_rs::UTF_8 {
        return String::from_utf8_lossy(bytes).into_owned();
    }

    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut output = String::with_capacity(bytes.len());
    let mut scratch = [0u8; 8192];
    let mut offset = 0usize;

    loop {
        let (result, read, written, _) =
            decoder.decode_to_utf8(&bytes[offset..], &mut scratch, true);
        offset = offset.saturating_add(read);
        if written > 0 {
            if let Ok(text) = std::str::from_utf8(&scratch[..written]) {
                output.push_str(text);
            } else {
                output.push_str(&String::from_utf8_lossy(&scratch[..written]));
            }
        }
        match result {
            encoding_rs::CoderResult::InputEmpty => break,
            encoding_rs::CoderResult::OutputFull => continue,
        }
    }

    output
}

/// Page-level fetch metadata surfaced by [`crate::PureRustWebEngine::fetch_and_load_url`],
/// combining HTTP response headers with optional origin `robots.txt` text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedPageMetadata {
    /// Structured HTTP response metadata (`final_url`, `status_code`, `Content-Type`,
    /// `Content-Language`, `X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`, and `headers`).
    pub response: HttpResponseMetadata,
    /// Origin `robots.txt` body fetched alongside the page when available (`200 OK`).
    pub robots_txt: Option<String>,
}
