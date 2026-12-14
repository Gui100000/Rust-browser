//! Pure-Rust local BM25 full-text indexing & token-bounded chunk slicing.
//!
//! Uses `tantivy` (with `default-features = false`, `lz4-compression`, `stopwords`, `stemmer` —
//! zero C/C++ `zstd-sys`) when the `search` feature is enabled, and provides a deterministic
//! Pure-Rust BM25 fallback when built with `--no-default-features` for minimal/mobile targets.

use serde::{Deserialize, Serialize};

use crate::normalizer::{
    FenceDelimiter, NormalizerError, is_closing_fence, parse_opening_fence,
};

/// Token-bounded slice of a normalized Markdown document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentChunk {
    pub chunk_id: String,
    pub source_uri: String,
    pub heading: Option<String>,
    pub content: String,
    pub is_code: bool,
    pub estimated_tokens: usize,
}

/// Ranked BM25 search result returned by [`Bm25ChunkIndex`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub chunk_id: String,
    pub source_uri: String,
    pub score: f32,
    pub content: String,
}

/// Slices normalized Markdown into token-bounded [`DocumentChunk`]s while keeping fenced
/// code blocks intact (never corrupting code indentation).
#[must_use]
pub fn slice_markdown_into_chunks(
    source_uri: &str,
    markdown: &str,
    max_tokens_per_chunk: usize,
) -> Vec<DocumentChunk> {
    let max_tokens = max_tokens_per_chunk.max(16);
    let mut chunks = Vec::new();
    let mut current_heading: Option<String> = None;
    let mut prose_buf = String::new();
    let mut code_buf = String::new();
    let mut open_fence: Option<FenceDelimiter> = None;

    let flush_prose = |chunks: &mut Vec<DocumentChunk>,
                       prose_buf: &mut String,
                       heading: &Option<String>| {
        let trimmed = prose_buf.trim();
        if trimmed.is_empty() {
            prose_buf.clear();
            return;
        }
        let tokens = trimmed.len().div_ceil(4);
        let chunk_id = format!("{source_uri}#chunk_{}", chunks.len() + 1);
        chunks.push(DocumentChunk {
            chunk_id,
            source_uri: source_uri.to_owned(),
            heading: heading.clone(),
            content: trimmed.to_owned(),
            is_code: false,
            estimated_tokens: tokens,
        });
        prose_buf.clear();
    };

    for line in markdown.split('\n') {
        if let Some(fence) = open_fence {
            if is_closing_fence(line, fence) {
                code_buf.push_str(line);
                let tokens = code_buf.len().div_ceil(4);
                let chunk_id = format!("{source_uri}#chunk_{}", chunks.len() + 1);
                chunks.push(DocumentChunk {
                    chunk_id,
                    source_uri: source_uri.to_owned(),
                    heading: current_heading.clone(),
                    content: std::mem::take(&mut code_buf),
                    is_code: true,
                    estimated_tokens: tokens,
                });
                open_fence = None;
            } else {
                code_buf.push_str(line);
                code_buf.push('\n');
            }
            continue;
        }

        if let Some((fence, _)) = parse_opening_fence(line) {
            flush_prose(&mut chunks, &mut prose_buf, &current_heading);
            code_buf.push_str(line);
            code_buf.push('\n');
            open_fence = Some(fence);
            continue;
        }

        if line.starts_with('#') {
            flush_prose(&mut chunks, &mut prose_buf, &current_heading);
            current_heading = Some(line.trim_start_matches('#').trim().to_owned());
        }

        let projected_tokens = (prose_buf.len() + line.len() + 1).div_ceil(4);
        if projected_tokens > max_tokens && !prose_buf.trim().is_empty() {
            flush_prose(&mut chunks, &mut prose_buf, &current_heading);
        }
        prose_buf.push_str(line);
        prose_buf.push('\n');
    }

    if open_fence.is_some() && !code_buf.is_empty() {
        let tokens = code_buf.len().div_ceil(4);
        let chunk_id = format!("{source_uri}#chunk_{}", chunks.len() + 1);
        chunks.push(DocumentChunk {
            chunk_id,
            source_uri: source_uri.to_owned(),
            heading: current_heading.clone(),
            content: code_buf,
            is_code: true,
            estimated_tokens: tokens,
        });
    } else {
        flush_prose(&mut chunks, &mut prose_buf, &current_heading);
    }

    chunks
}

/// Local Pure-Rust BM25 full-text index over token-bounded [`DocumentChunk`]s.
pub struct Bm25ChunkIndex {
    #[cfg(feature = "search")]
    index: tantivy::Index,
    #[cfg(feature = "search")]
    chunk_id_field: tantivy::schema::Field,
    #[cfg(feature = "search")]
    source_uri_field: tantivy::schema::Field,
    #[cfg(feature = "search")]
    content_field: tantivy::schema::Field,
    #[cfg(not(feature = "search"))]
    chunks: Vec<DocumentChunk>,
}

impl Bm25ChunkIndex {
    /// Creates an empty in-memory BM25 chunk index.
    pub fn new() -> Result<Self, NormalizerError> {
        #[cfg(feature = "search")]
        {
            use tantivy::schema::{STORED, STRING, Schema, TEXT};

            let mut builder = Schema::builder();
            let chunk_id_field = builder.add_text_field("chunk_id", STRING | STORED);
            let source_uri_field = builder.add_text_field("source_uri", STRING | STORED);
            let content_field = builder.add_text_field("content", TEXT | STORED);
            let schema = builder.build();

            let index = tantivy::Index::create_in_ram(schema);
            Ok(Self {
                index,
                chunk_id_field,
                source_uri_field,
                content_field,
            })
        }
        #[cfg(not(feature = "search"))]
        {
            Ok(Self { chunks: Vec::new() })
        }
    }

    /// Indexes a batch of [`DocumentChunk`]s and commits them for immediate BM25 retrieval.
    pub fn index_chunks(&mut self, chunks: &[DocumentChunk]) -> Result<(), NormalizerError> {
        #[cfg(feature = "search")]
        {
            use tantivy::doc;

            let mut writer: tantivy::IndexWriter = self
                .index
                .writer(15_000_000)
                .map_err(|e| NormalizerError::SearchError(format!("tantivy writer failed: {e}")))?;
            for chunk in chunks {
                writer
                    .add_document(doc!(
                        self.chunk_id_field => chunk.chunk_id.as_str(),
                        self.source_uri_field => chunk.source_uri.as_str(),
                        self.content_field => chunk.content.as_str(),
                    ))
                    .map_err(|e| {
                        NormalizerError::SearchError(format!("tantivy add_document failed: {e}"))
                    })?;
            }
            writer
                .commit()
                .map_err(|e| NormalizerError::SearchError(format!("tantivy commit failed: {e}")))?;
            Ok(())
        }
        #[cfg(not(feature = "search"))]
        {
            self.chunks.extend_from_slice(chunks);
            Ok(())
        }
    }

    /// Queries the index using BM25 scoring and returns up to `limit` top-ranked [`SearchHit`]s.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>, NormalizerError> {
        if query.trim().is_empty() || limit == 0 {
            return Ok(Vec::new());
        }

        #[cfg(feature = "search")]
        {
            use tantivy::TantivyDocument;
            use tantivy::collector::TopDocs;
            use tantivy::query::QueryParser;
            use tantivy::schema::Value;

            let reader = self
                .index
                .reader()
                .map_err(|e| NormalizerError::SearchError(format!("tantivy reader failed: {e}")))?;
            let searcher = reader.searcher();
            let parser = QueryParser::for_index(&self.index, vec![self.content_field]);
            let parsed_query = parser
                .parse_query(query)
                .map_err(|e| NormalizerError::SearchError(format!("invalid query: {e}")))?;

            let top_docs = searcher
                .search(&parsed_query, &TopDocs::with_limit(limit).order_by_score())
                .map_err(|e| NormalizerError::SearchError(format!("tantivy search failed: {e}")))?;

            let mut hits = Vec::with_capacity(top_docs.len());
            for (score, doc_addr) in top_docs {
                let retrieved: TantivyDocument = searcher
                    .doc(doc_addr)
                    .map_err(|e| NormalizerError::SearchError(format!("tantivy doc fetch failed: {e}")))?;
                let chunk_id = retrieved
                    .get_first(self.chunk_id_field)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let source_uri = retrieved
                    .get_first(self.source_uri_field)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let content = retrieved
                    .get_first(self.content_field)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                hits.push(SearchHit {
                    chunk_id,
                    source_uri,
                    score,
                    content,
                });
            }
            Ok(hits)
        }

        #[cfg(not(feature = "search"))]
        {
            Ok(fallback_bm25_search(&self.chunks, query, limit))
        }
    }
}

#[cfg(not(feature = "search"))]
fn fallback_bm25_search(chunks: &[DocumentChunk], query: &str, limit: usize) -> Vec<SearchHit> {
    let terms: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if terms.is_empty() || chunks.is_empty() {
        return Vec::new();
    }

    let n = chunks.len() as f32;
    let avg_dl = chunks
        .iter()
        .map(|c| c.content.split_whitespace().count() as f32)
        .sum::<f32>()
        / n.max(1.0);
    let k1 = 1.2_f32;
    let b = 0.75_f32;

    let mut scored: Vec<SearchHit> = chunks
        .iter()
        .filter_map(|chunk| {
            let lower = chunk.content.to_ascii_lowercase();
            let words: Vec<&str> = lower
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect();
            let dl = words.len() as f32;
            let mut score = 0.0_f32;
            for term in &terms {
                let tf = words.iter().filter(|w| **w == term.as_str()).count() as f32;
                if tf > 0.0 {
                    let df = chunks
                        .iter()
                        .filter(|c| c.content.to_ascii_lowercase().contains(term.as_str()))
                        .count() as f32;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    score += idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / avg_dl.max(1.0)));
                }
            }
            if score > 0.0 {
                Some(SearchHit {
                    chunk_id: chunk.chunk_id.clone(),
                    source_uri: chunk.source_uri.clone(),
                    score,
                    content: chunk.content.clone(),
                })
            } else {
                None
            }
        })
        .collect();

    scored.sort_by(|a, b| b.score.total_cmp(&a.score));
    scored.truncate(limit);
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_markdown_into_token_bounded_chunks_and_ranks_with_bm25() {
        let md = "# Overview\n\nPure Rust hybrid browser architecture.\n\n# Security\n\nThe taint firewall blocks untrusted prompt injection payloads from invoking sensitive local tools.\n\n```python\ndef verify():\n    return True\n```\n";
        let chunks = slice_markdown_into_chunks("https://docs.test/arch", md, 40);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().any(|c| c.is_code && c.content.contains("    return True")));

        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
        index.index_chunks(&chunks).expect("chunks should index");

        let hits = index
            .search("taint firewall injection", 2)
            .expect("bm25 search should succeed");
        assert!(!hits.is_empty());
        assert!(hits[0].content.contains("taint firewall"));
    }

    #[test]
    fn embedded_triple_backticks_do_not_break_longer_fence_or_overwrite_heading() {
        let md = "# Real Heading\n\n````markdown\n    preserved_indent()\n```\n# Injected Heading\n````trailing-info-ignored\n````\n\nAfter code prose.\n";
        let chunks = slice_markdown_into_chunks("https://docs.test/fence", md, 64);

        let code_chunks: Vec<_> = chunks.iter().filter(|c| c.is_code).collect();
        assert_eq!(code_chunks.len(), 1);
        assert!(code_chunks[0].content.contains("    preserved_indent()"));
        assert!(code_chunks[0].content.contains("# Injected Heading"));

        let after_prose = chunks
            .iter()
            .find(|c| !c.is_code && c.content.contains("After code prose."))
            .expect("trailing prose chunk should exist");
        assert_eq!(after_prose.heading.as_deref(), Some("Real Heading"));
    }
}
