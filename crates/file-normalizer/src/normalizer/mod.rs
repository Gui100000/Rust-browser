//! Core document normalization trait, input/error types, and Pure-Rust plain-text/Markdown
//! normalizer.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use browser_core::{DEFAULT_RIGHTS_USER_AGENT, NavigationPolicy, RightsMetadata};
use thiserror::Error;

use crate::bundle::{ChannelSelection, NormalizedBundle, ProjectedNormalizedBundle};

mod markdown;
mod plain_text;
#[cfg(test)]
mod tests;

pub(crate) use markdown::{
    FenceDelimiter, compute_backtick_fence, escape_markdown_destination, escape_markdown_label,
    format_inline_code_span, is_closing_fence, parse_opening_fence, sanitize_fence_lang,
};
pub use plain_text::PlainTextNormalizer;

/// Errors returned during document normalization.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NormalizerError {
    /// The input source URI uses a disallowed scheme or failed URL validation.
    #[error("invalid source URI: {0}")]
    InvalidSourceUri(String),

    /// The input MIME type is not supported by this normalizer.
    #[error("unsupported MIME type: {0}")]
    UnsupportedMimeType(String),

    /// Document parsing, I/O, size-limit validation, or format conversion failed.
    #[error("document conversion failed: {0}")]
    ConversionFailed(String),

    /// Local BM25 indexing or query execution failed.
    #[error("BM25 search index error: {0}")]
    SearchError(String),

    /// Input media or document is DRM-protected or encrypted and cannot be normalized.
    #[error("DRM-protected or encrypted {format} content cannot be normalized: {detail}")]
    DrmOrEncryptedContent {
        /// Short format identifier (e.g. `"pdf"`, `"mp4"`).
        format: String,
        /// Plain-language explanation of the DRM or encryption condition.
        detail: String,
    },

    /// Input uses a legacy binary format that is not supported by the Pure-Rust pipeline.
    #[error("legacy {format} format is not supported: {detail}")]
    LegacyFormatUnsupported {
        /// Short legacy format identifier (e.g. `"doc"`, `"xls"`, `"ppt"`, `"ole2"`).
        format: String,
        /// Plain-language explanation and remediation guidance.
        detail: String,
    },
}

/// Canonicalizes a MIME type by stripping parameters after `;`, trimming surrounding
/// whitespace, and lowercasing ASCII characters.
pub(crate) fn canonicalize_mime_type(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase()
}

/// Validates an external document source URI against an explicit `http`/`https` allowlist,
/// rejecting `file://`, `javascript:`, `data:`, `about:blank`, empty/whitespace URIs, and
/// private/loopback SSRF targets.
pub(crate) fn validate_source_uri(raw: &str) -> Result<String, NormalizerError> {
    let policy = NavigationPolicy {
        allow_about_blank: false,
        ..NavigationPolicy::default()
    };
    policy
        .validate_url(raw)
        .map(browser_core::ValidatedUrl::into_inner)
        .map_err(|err| NormalizerError::InvalidSourceUri(err.to_string()))
}

/// HTTP response headers associated with a [`NormalizationInput`] payload.
///
/// Header names are matched case-insensitively during rights directive extraction
/// (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`).
pub type NormalizationHeaders = BTreeMap<String, String>;

/// Input payload passed to a [`DocumentNormalizer`].
///
/// The [`fmt::Debug`] implementation intentionally summarizes `content` by byte length
/// instead of dumping raw unbounded document payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizationInput {
    /// Source URI or `file://` path identifying the document origin.
    pub source_uri: String,
    /// Declared or inferred MIME type (e.g. `"text/markdown"`, `"text/html"`).
    pub mime_type: String,
    /// Raw UTF-8 document text to normalize.
    pub content: String,
}

impl fmt::Debug for NormalizationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizationInput")
            .field("source_uri", &self.source_uri)
            .field("mime_type", &self.mime_type)
            .field("content_bytes", &self.content.len())
            .finish()
    }
}

/// Trait boundary for Pure-Rust document normalizers (`yolowdoc`, `yolowpdf`, `ocrs` in Phase 2+).
///
/// # Examples
///
/// ```
/// use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
///
/// fn normalize_any(
///     normalizer: &dyn DocumentNormalizer,
///     input: &NormalizationInput,
/// ) -> usize {
///     assert!(normalizer.supports_mime(&input.mime_type));
///     normalizer.normalize(input).expect("should normalize").code_blocks.len()
/// }
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/snippet.md".to_owned(),
///     mime_type: "text/markdown".to_owned(),
///     content: "```rust\nfn answer() -> u32 {\n    42\n}\n```\n".to_owned(),
/// };
///
/// assert_eq!(normalize_any(&PlainTextNormalizer, &input), 1);
/// ```
pub trait DocumentNormalizer: Send + Sync {
    /// Returns `true` if this normalizer handles the given MIME type.
    fn supports_mime(&self, mime_type: &str) -> bool;

    /// Normalizes the input into a 4-channel [`NormalizedBundle`].
    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError>;

    /// Normalizes the input along with captured HTTP response headers (such as `X-Robots-Tag`,
    /// `TDM-Reservation`, and `TDM-Policy`) into a 4-channel [`NormalizedBundle`].
    fn normalize_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<NormalizedBundle, NormalizerError> {
        let mut bundle = self.normalize(input)?;
        if !response_headers.is_empty() {
            let header_meta =
                RightsMetadata::from_http_headers(response_headers, DEFAULT_RIGHTS_USER_AGENT);
            if !header_meta.is_empty() {
                match &mut bundle.rights_metadata {
                    Some(existing) => existing.merge_from(&header_meta),
                    None => bundle.rights_metadata = Some(header_meta),
                }
            }
        }
        Ok(bundle)
    }

    /// Normalizes the input and returns only the channels requested by `selection`.
    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        Ok(self.normalize(input)?.project(selection))
    }

    /// Normalizes the input with HTTP response headers and returns only the channels requested by
    /// `selection`.
    fn normalize_projected_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        Ok(self
            .normalize_with_headers(input, response_headers)?
            .project(selection))
    }
}
