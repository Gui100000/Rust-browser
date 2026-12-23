#![forbid(unsafe_code)]
//! Pure-Rust zero-dependency Okapi BM25 Markdown slicer (`k1 = 1.2`, `b = 0.75`).
//!
//! Splits Markdown documents at heading and paragraph boundaries while keeping every
//! fenced code block atomic with 100% leading space and tab preservation, then ranks
//! chunks with Okapi BM25 and packs top results within a caller-supplied `max_bytes` budget.

mod bm25;
mod chunker;
mod heading;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::bundle::CodeBlock;

pub use self::heading::{MAX_CUMULATIVE_HEADING_BYTES, MAX_MARKDOWN_HEADING_BYTES};
pub(crate) use self::heading::{
    bound_markdown_heading, cumulative_heading_byte_budget, is_markdown_heading,
    take_bounded_heading,
};

/// A structural Markdown chunk produced and ranked by [`Bm25Slicer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlicedChunk {
    /// Zero-based sequential index of this chunk in the original Markdown document.
    pub index: usize,
    /// Nearest enclosing Markdown heading, if any.
    pub heading: Option<String>,
    /// Chunk text (for code chunks, the atomic fenced block with 100% indentation preserved).
    pub content: String,
    /// Byte offset where this chunk starts in the source Markdown.
    pub byte_start: usize,
    /// Byte length of `content`.
    pub byte_len: usize,
    /// Extracted [`CodeBlock`] when this chunk represents an atomic fenced code block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_block: Option<CodeBlock>,
    /// Okapi BM25 relevance score for the query.
    pub score: f64,
}

impl SlicedChunk {
    /// Returns a compact copy of this chunk with `code_block` cleared to `None`.
    ///
    /// Useful when serializing chunks to compact JSON without duplicating fenced code blocks
    /// already preserved verbatim in [`Self::content`].
    #[must_use]
    pub fn into_compact(mut self) -> Self {
        self.code_block = None;
        self
    }
}

/// Pure-Rust zero-dependency Okapi BM25 Markdown slicer using `std` collections only.
///
/// # Examples
///
/// ````
/// use file_normalizer::Bm25Slicer;
///
/// let md = "\
/// # Security
///
/// The taint firewall blocks untrusted prompt injection payloads.
///
/// ```python
/// def check():
///     return True
/// ```
///
/// # Rendering
///
/// GPU frame pacing runs at 120Hz.
/// ";
///
/// let slicer = Bm25Slicer::new();
/// let chunks = slicer.slice(md, "taint firewall", 256);
/// assert!(!chunks.is_empty());
/// assert!(chunks[0].content.contains("taint firewall"));
/// assert!(chunks.iter().map(|c| c.byte_len).sum::<usize>() <= 256);
/// ````
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25Slicer {
    /// Term frequency saturation parameter (default: `1.2`).
    pub k1: f64,
    /// Document length normalization parameter (default: `0.75`).
    pub b: f64,
}

impl Default for Bm25Slicer {
    fn default() -> Self {
        Self::new()
    }
}

impl Bm25Slicer {
    /// Creates a [`Bm25Slicer`] with standard Okapi BM25 parameters (`k1 = 1.2`, `b = 0.75`).
    #[must_use]
    pub const fn new() -> Self {
        Self { k1: 1.2, b: 0.75 }
    }

    /// Creates a [`Bm25Slicer`] with custom `k1` and `b` parameters.
    #[must_use]
    pub const fn with_params(k1: f64, b: f64) -> Self {
        Self { k1, b }
    }
}
