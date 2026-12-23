use serde::{Deserialize, Serialize};

#[cfg(doc)]
use super::Bm25ChunkIndex;

/// Token-bounded slice of a normalized Markdown document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentChunk {
    /// Deterministic identifier for this chunk (e.g. `"https://docs.test/arch#chunk_1"`).
    pub chunk_id: String,
    /// Source URI of the document from which this chunk was sliced.
    pub source_uri: String,
    /// Nearest enclosing Markdown heading at the time of slicing, if any.
    pub heading: Option<String>,
    /// Chunk text (prose or an intact fenced code block).
    pub content: String,
    /// `true` when this chunk represents an atomic fenced code block.
    pub is_code: bool,
    /// Approximate token count used to bound chunk size.
    pub estimated_tokens: usize,
}

/// Ranked BM25 search result returned by [`Bm25ChunkIndex`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// Identifier of the matching [`DocumentChunk`].
    pub chunk_id: String,
    /// Source URI of the document containing the matching chunk.
    pub source_uri: String,
    /// BM25 relevance score (higher is more relevant).
    pub score: f32,
    /// Matching chunk content.
    pub content: String,
}
