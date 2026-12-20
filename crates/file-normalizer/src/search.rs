//! Pure-Rust local BM25 full-text indexing & token-bounded chunk slicing.
//!
//! Uses `tantivy` (with `default-features = false`, `lz4-compression`, `stopwords`, `stemmer` —
//! zero C/C++ `zstd-sys`) when the `search` feature is enabled, and provides a deterministic
//! Pure-Rust BM25 fallback when built with `--no-default-features` for minimal/mobile targets.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::normalizer::{FenceDelimiter, NormalizerError, is_closing_fence, parse_opening_fence};
use crate::slicer::{
    MAX_MARKDOWN_HEADING_BYTES, bound_markdown_heading, cumulative_heading_byte_budget,
    is_markdown_heading, take_bounded_heading,
};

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
    let mut remaining_heading_budget = cumulative_heading_byte_budget(markdown.len());
    let mut prose_buf = String::new();
    let mut code_buf = String::new();
    let mut open_fence: Option<FenceDelimiter> = None;

    let flush_prose = |chunks: &mut Vec<DocumentChunk>,
                       prose_buf: &mut String,
                       heading: &Option<String>,
                       remaining_budget: &mut usize| {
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
            heading: take_bounded_heading(heading, remaining_budget),
            content: trimmed.to_owned(),
            is_code: false,
            estimated_tokens: tokens,
        });
        prose_buf.clear();
    };

    for raw_line in markdown.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(fence) = open_fence {
            if is_closing_fence(line, fence) {
                code_buf.push_str(line);
                let tokens = code_buf.len().div_ceil(4);
                let chunk_id = format!("{source_uri}#chunk_{}", chunks.len() + 1);
                chunks.push(DocumentChunk {
                    chunk_id,
                    source_uri: source_uri.to_owned(),
                    heading: take_bounded_heading(&current_heading, &mut remaining_heading_budget),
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
            flush_prose(
                &mut chunks,
                &mut prose_buf,
                &current_heading,
                &mut remaining_heading_budget,
            );
            code_buf.push_str(line);
            code_buf.push('\n');
            open_fence = Some(fence);
            continue;
        }

        let trimmed_start = line.trim_start();
        if is_markdown_heading(trimmed_start) {
            flush_prose(
                &mut chunks,
                &mut prose_buf,
                &current_heading,
                &mut remaining_heading_budget,
            );
            let heading_text = trimmed_start.trim_start_matches('#');
            current_heading = bound_markdown_heading(heading_text, MAX_MARKDOWN_HEADING_BYTES);
        }

        let projected_tokens = (prose_buf.len() + line.len() + 1).div_ceil(4);
        if projected_tokens > max_tokens && !prose_buf.trim().is_empty() {
            flush_prose(
                &mut chunks,
                &mut prose_buf,
                &current_heading,
                &mut remaining_heading_budget,
            );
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
            heading: take_bounded_heading(&current_heading, &mut remaining_heading_budget),
            content: code_buf,
            is_code: true,
            estimated_tokens: tokens,
        });
    } else {
        flush_prose(
            &mut chunks,
            &mut prose_buf,
            &current_heading,
            &mut remaining_heading_budget,
        );
    }

    chunks
}

/// Local Pure-Rust BM25 full-text index over token-bounded [`DocumentChunk`]s.
///
/// # Examples
///
/// ```
/// use file_normalizer::{Bm25ChunkIndex, slice_markdown_into_chunks};
///
/// let md = "# Security\n\nTaint firewall blocks prompt injection.\n\n# Layout\n\nTaffy flexbox layout.\n";
/// let chunks = slice_markdown_into_chunks("https://docs.example.org/arch", md, 64);
///
/// let mut index = Bm25ChunkIndex::new().expect("index should initialize");
/// index.index_chunks(&chunks).expect("chunks should index");
///
/// let hits = index.search("taint firewall", 1).expect("search should succeed");
/// assert_eq!(hits.len(), 1);
/// assert!(hits[0].content.contains("Taint firewall"));
/// ```
pub struct Bm25ChunkIndex {
    #[cfg(feature = "search")]
    writer: tantivy::IndexWriter,
    #[cfg(feature = "search")]
    reader: tantivy::IndexReader,
    #[cfg(feature = "search")]
    query_parser: tantivy::query::QueryParser,
    #[cfg(feature = "search")]
    chunk_id_field: tantivy::schema::Field,
    #[cfg(feature = "search")]
    source_uri_field: tantivy::schema::Field,
    #[cfg(feature = "search")]
    heading_field: tantivy::schema::Field,
    #[cfg(feature = "search")]
    content_field: tantivy::schema::Field,
    #[cfg(not(feature = "search"))]
    chunks: Vec<DocumentChunk>,
}

impl fmt::Debug for Bm25ChunkIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "search")]
        {
            f.debug_struct("Bm25ChunkIndex")
                .field("backend", &"tantivy")
                .finish_non_exhaustive()
        }
        #[cfg(not(feature = "search"))]
        {
            f.debug_struct("Bm25ChunkIndex")
                .field("backend", &"fallback")
                .field("chunk_count", &self.chunks.len())
                .finish()
        }
    }
}

impl Bm25ChunkIndex {
    /// Creates an empty in-memory BM25 chunk index.
    pub fn new() -> Result<Self, NormalizerError> {
        #[cfg(feature = "search")]
        {
            use tantivy::query::QueryParser;
            use tantivy::schema::{STORED, STRING, Schema, TEXT};

            let mut builder = Schema::builder();
            let chunk_id_field = builder.add_text_field("chunk_id", STRING | STORED);
            let source_uri_field = builder.add_text_field("source_uri", STRING | STORED);
            let heading_field = builder.add_text_field("heading", TEXT);
            let content_field = builder.add_text_field("content", TEXT | STORED);
            let schema = builder.build();

            let index = tantivy::Index::create_in_ram(schema);
            let writer = index
                .writer(15_000_000)
                .map_err(|e| NormalizerError::SearchError(format!("tantivy writer failed: {e}")))?;
            let reader = index
                .reader_builder()
                .reload_policy(tantivy::ReloadPolicy::Manual)
                .try_into()
                .map_err(|e| NormalizerError::SearchError(format!("tantivy reader failed: {e}")))?;
            let query_parser = QueryParser::for_index(&index, vec![content_field, heading_field]);

            Ok(Self {
                writer,
                reader,
                query_parser,
                chunk_id_field,
                source_uri_field,
                heading_field,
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
        if chunks.is_empty() {
            return Ok(());
        }

        #[cfg(feature = "search")]
        {
            use tantivy::TantivyDocument;

            for chunk in chunks {
                let mut document = TantivyDocument::new();
                document.add_text(self.chunk_id_field, chunk.chunk_id.as_str());
                document.add_text(self.source_uri_field, chunk.source_uri.as_str());
                if let Some(heading) = chunk.heading.as_deref() {
                    document.add_text(self.heading_field, heading);
                }
                document.add_text(self.content_field, chunk.content.as_str());
                self.writer.add_document(document).map_err(|e| {
                    NormalizerError::SearchError(format!("tantivy add_document failed: {e}"))
                })?;
            }
            self.writer
                .commit()
                .map_err(|e| NormalizerError::SearchError(format!("tantivy commit failed: {e}")))?;
            self.reader.reload().map_err(|e| {
                NormalizerError::SearchError(format!("tantivy reader reload failed: {e}"))
            })?;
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
            use tantivy::schema::Value;

            let searcher = self.reader.searcher();
            let (parsed_query, parse_errors) = self.query_parser.parse_query_lenient(query);
            let is_empty_query = parsed_query.as_any().is::<tantivy::query::EmptyQuery>();
            let parsed_query = if parse_errors.is_empty() && !is_empty_query {
                parsed_query
            } else {
                let fallback = alphanumeric_fallback_query(query);
                if fallback.is_empty() {
                    return Ok(Vec::new());
                }
                self.query_parser.parse_query_lenient(&fallback).0
            };

            let top_docs = searcher
                .search(&parsed_query, &TopDocs::with_limit(limit).order_by_score())
                .map_err(|e| NormalizerError::SearchError(format!("tantivy search failed: {e}")))?;

            let mut hits = Vec::with_capacity(top_docs.len());
            for (score, doc_addr) in top_docs {
                let retrieved: TantivyDocument = searcher.doc(doc_addr).map_err(|e| {
                    NormalizerError::SearchError(format!("tantivy doc fetch failed: {e}"))
                })?;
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

#[cfg(feature = "search")]
fn alphanumeric_fallback_query(query: &str) -> String {
    let mut out = String::new();
    for token in query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(token);
    }
    out
}

#[cfg(not(feature = "search"))]
fn fallback_bm25_search(chunks: &[DocumentChunk], query: &str, limit: usize) -> Vec<SearchHit> {
    use std::collections::HashMap;

    if chunks.is_empty() {
        return Vec::new();
    }

    let mut term_to_idx: HashMap<String, usize> = HashMap::new();
    let mut query_term_weights: Vec<f32> = Vec::new();
    for raw_term in query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        let term = raw_term.to_ascii_lowercase();
        if let Some(&idx) = term_to_idx.get(&term) {
            query_term_weights[idx] += 1.0;
        } else {
            let idx = query_term_weights.len();
            term_to_idx.insert(term, idx);
            query_term_weights.push(1.0);
        }
    }
    if query_term_weights.is_empty() {
        return Vec::new();
    }

    struct CandidateChunk {
        chunk_idx: usize,
        dl: usize,
        matched: Vec<(usize, u32)>,
    }

    struct CachedHeadingScan<'a> {
        heading: &'a str,
        dl: usize,
        matched: Vec<(usize, u32)>,
    }

    let num_terms = query_term_weights.len();
    let mut df = vec![0usize; num_terms];
    let mut tf_scratch = vec![0u32; num_terms];
    let mut touched: Vec<usize> = Vec::with_capacity(num_terms);
    let mut heading_tf_scratch = vec![0u32; num_terms];
    let mut heading_touched: Vec<usize> = Vec::with_capacity(num_terms);
    let mut cached_heading: Option<CachedHeadingScan<'_>> = None;
    let mut candidates: Vec<CandidateChunk> = Vec::new();
    let mut total_dl = 0usize;

    let scan_text =
        |text: &str, dl: &mut usize, tf_scratch: &mut [u32], touched: &mut Vec<usize>| {
            let lower = text.to_ascii_lowercase();
            for token in lower
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
            {
                *dl += 1;
                if let Some(&term_idx) = term_to_idx.get(token) {
                    if tf_scratch[term_idx] == 0 {
                        touched.push(term_idx);
                    }
                    tf_scratch[term_idx] += 1;
                }
            }
        };

    // Single linear pass O(C * L): lowercase and tokenize each chunk once while caching
    // consecutive identical headings so shared headings are never re-scanned per chunk.
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let mut dl = 0usize;

        scan_text(&chunk.content, &mut dl, &mut tf_scratch, &mut touched);
        if let Some(heading) = chunk.heading.as_deref() {
            if cached_heading.as_ref().is_none_or(|c| c.heading != heading) {
                let mut heading_dl = 0usize;
                scan_text(
                    heading,
                    &mut heading_dl,
                    &mut heading_tf_scratch,
                    &mut heading_touched,
                );
                let mut heading_matched = Vec::with_capacity(heading_touched.len());
                for &term_idx in &heading_touched {
                    let tf = heading_tf_scratch[term_idx];
                    heading_tf_scratch[term_idx] = 0;
                    heading_matched.push((term_idx, tf));
                }
                heading_touched.clear();
                cached_heading = Some(CachedHeadingScan {
                    heading,
                    dl: heading_dl,
                    matched: heading_matched,
                });
            }
            if let Some(cached) = cached_heading.as_ref() {
                dl += cached.dl;
                for &(term_idx, tf) in &cached.matched {
                    if tf_scratch[term_idx] == 0 {
                        touched.push(term_idx);
                    }
                    tf_scratch[term_idx] += tf;
                }
            }
        }
        total_dl += dl;

        if !touched.is_empty() {
            touched.sort_unstable();
            let mut matched = Vec::with_capacity(touched.len());
            for &term_idx in &touched {
                let tf = tf_scratch[term_idx];
                tf_scratch[term_idx] = 0;
                df[term_idx] += 1;
                matched.push((term_idx, tf));
            }
            touched.clear();
            candidates.push(CandidateChunk {
                chunk_idx,
                dl,
                matched,
            });
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let n = chunks.len() as f32;
    let avg_dl = (total_dl as f32 / n.max(1.0)).max(1.0);
    let k1 = 1.2_f32;
    let b = 0.75_f32;
    let idfs: Vec<f32> = df
        .iter()
        .map(|&d| ((n - d as f32 + 0.5) / (d as f32 + 0.5) + 1.0).ln())
        .collect();

    let mut scored: Vec<SearchHit> = candidates
        .into_iter()
        .filter_map(|candidate| {
            let dl_f = candidate.dl as f32;
            let mut score = 0.0_f32;
            for (term_idx, tf) in candidate.matched {
                let tf_f = tf as f32;
                score += query_term_weights[term_idx] * idfs[term_idx] * (tf_f * (k1 + 1.0))
                    / (tf_f + k1 * (1.0 - b + b * dl_f / avg_dl));
            }
            if score > 0.0 {
                let chunk = &chunks[candidate.chunk_idx];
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
        assert!(
            chunks
                .iter()
                .any(|c| c.is_code && c.content.contains("    return True"))
        );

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

    #[test]
    fn multi_batch_indexing_and_repeated_searches_reuse_handles_accurately() {
        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");

        // Empty batch is a safe no-op.
        index.index_chunks(&[]).expect("empty batch should succeed");
        assert!(
            index
                .search("rust", 5)
                .expect("empty index search should succeed")
                .is_empty()
        );

        let batch1 = vec![
            DocumentChunk {
                chunk_id: "doc1#1".to_owned(),
                source_uri: "https://docs.test/1".to_owned(),
                heading: Some("Layout".to_owned()),
                content: "Pure Rust layout engine using Taffy flexbox and grid.".to_owned(),
                is_code: false,
                estimated_tokens: 14,
            },
            DocumentChunk {
                chunk_id: "doc1#2".to_owned(),
                source_uri: "https://docs.test/1".to_owned(),
                heading: Some("Networking".to_owned()),
                content: "Pure Rust TLS networking via rustls and HTTP/2.".to_owned(),
                is_code: false,
                estimated_tokens: 12,
            },
        ];
        index
            .index_chunks(&batch1)
            .expect("first batch should index");

        let hits1 = index
            .search("taffy flexbox", 3)
            .expect("first search should succeed");
        assert_eq!(hits1.len(), 1);
        assert_eq!(hits1[0].chunk_id, "doc1#1");

        // Second batch must immediately become visible via reloaded reader.
        let batch2 = vec![
            DocumentChunk {
                chunk_id: "doc2#1".to_owned(),
                source_uri: "https://docs.test/2".to_owned(),
                heading: Some("Search".to_owned()),
                content: "Tantivy BM25 search with persistent reader and writer handles."
                    .to_owned(),
                is_code: false,
                estimated_tokens: 15,
            },
            DocumentChunk {
                chunk_id: "doc2#2".to_owned(),
                source_uri: "https://docs.test/2".to_owned(),
                heading: Some("General".to_owned()),
                content: "Pure Rust browser overview mentioning rust multiple times rust."
                    .to_owned(),
                is_code: false,
                estimated_tokens: 15,
            },
        ];
        index
            .index_chunks(&batch2)
            .expect("second batch should index");

        let hits2 = index
            .search("tantivy persistent", 3)
            .expect("second search should find newly indexed batch");
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0].chunk_id, "doc2#1");

        // Repeated search against batch1 still works and respects limit.
        let hits3 = index
            .search("Pure Rust", 2)
            .expect("repeated search across batches should succeed");
        assert_eq!(hits3.len(), 2);

        // Rare term ("rustls") should rank the specific chunk above generic "rust" chunks.
        let hits4 = index
            .search("rust rustls", 3)
            .expect("multi-term IDF ranking search should succeed");
        assert!(!hits4.is_empty());
        assert_eq!(hits4[0].chunk_id, "doc1#2");
    }

    #[test]
    fn search_handles_code_syntax_and_punctuation_only_queries_without_error() {
        let md = "\
# File Loading

```rust
fn main() {
    let bytes: Vec<u8> = std::fs::read(\"config.toml\").unwrap_or_default();
    fn identity<T>(items: Vec<T>) -> Vec<T> { items }
    println!(\"{}\", identity(bytes).len());
}
```

# Unrelated Notes

General prose about layout engines.
";
        let chunks = slice_markdown_into_chunks("https://docs.test/code", md, 64);
        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
        index.index_chunks(&chunks).expect("chunks should index");

        for code_query in ["std::fs::read", "fn main()", "Vec<u8>", "Vec<T>"] {
            let hits = index
                .search(code_query, 3)
                .unwrap_or_else(|e| panic!("code query '{code_query}' should not error: {e}"));
            assert!(
                !hits.is_empty(),
                "expected code query '{code_query}' to return matching hits"
            );
            assert!(
                hits[0].content.contains("std::fs::read"),
                "expected code chunk top hit for '{code_query}', got: {}",
                hits[0].content
            );
        }

        for punct_query in ["::: () [] <>", "() {}", ":::"] {
            let hits = index.search(punct_query, 3).unwrap_or_else(|e| {
                panic!("punctuation query '{punct_query}' should not error: {e}")
            });
            assert!(
                hits.is_empty(),
                "expected empty hits for punctuation-only query '{punct_query}'"
            );
        }
    }

    #[test]
    fn search_matches_code_chunks_by_enclosing_heading_terms() {
        let chunks = vec![
            DocumentChunk {
                chunk_id: "doc#code".to_owned(),
                source_uri: "https://docs.test/headings".to_owned(),
                heading: Some("Zero-Copy Deserialization Pipeline".to_owned()),
                content: "```rust\nlet x = 42;\n```".to_owned(),
                is_code: true,
                estimated_tokens: 6,
            },
            DocumentChunk {
                chunk_id: "doc#other".to_owned(),
                source_uri: "https://docs.test/headings".to_owned(),
                heading: Some("Unrelated Rendering".to_owned()),
                content: "Frame pacing overview.".to_owned(),
                is_code: false,
                estimated_tokens: 6,
            },
        ];

        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
        index.index_chunks(&chunks).expect("chunks should index");

        let hits = index
            .search("Deserialization Pipeline", 2)
            .expect("heading search should succeed");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].chunk_id, "doc#code");
        assert!(hits[0].content.contains("let x = 42;"));
    }

    #[test]
    fn adversarial_oversized_heading_in_slice_markdown_bounds_memory_and_search() {
        let mut md = String::with_capacity(50_000);
        md.push_str("# ");
        for _ in 0..4_095 {
            md.push_str("heading ");
        }
        md.push_str("tail\n");
        for i in 0..2_000 {
            md.push_str(&format!("line_{i} payload_token\n"));
        }

        let chunks = slice_markdown_into_chunks("https://docs.test/adversarial", &md, 16);
        assert!(chunks.len() > 200);

        let mut total_heading_bytes = 0usize;
        let mut saw_none_heading = false;
        for chunk in &chunks {
            if let Some(h) = &chunk.heading {
                assert!(
                    h.len() <= MAX_MARKDOWN_HEADING_BYTES,
                    "heading length {} exceeded cap {}",
                    h.len(),
                    MAX_MARKDOWN_HEADING_BYTES
                );
                total_heading_bytes += h.len();
            } else {
                saw_none_heading = true;
            }
            assert!(!chunk.content.is_empty());
        }

        assert!(
            total_heading_bytes <= cumulative_heading_byte_budget(md.len()),
            "cumulative heading bytes {total_heading_bytes} exceeded budget {}",
            cumulative_heading_byte_budget(md.len())
        );
        assert!(total_heading_bytes < md.len().saturating_mul(2));
        assert!(saw_none_heading);
        assert!(
            chunks
                .last()
                .expect("last chunk")
                .content
                .contains("line_1999")
        );

        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
        index.index_chunks(&chunks).expect("chunks should index");
        let hits = index
            .search("line_1999 payload_token", 5)
            .expect("search should succeed");
        assert!(!hits.is_empty());
        assert!(hits[0].content.contains("line_1999"));
    }

    #[test]
    fn slice_markdown_truncates_multibyte_utf8_headings_and_preserves_code_indentation() {
        let raw_heading = format!("x{}", "🚀".repeat(80));
        let md = format!(
            "# {raw_heading}\n\nIntro paragraph.\n\n```rust\nfn keep() {{\n    \tlet v = 1;\n}}\n```\n"
        );
        let chunks = slice_markdown_into_chunks("https://docs.test/utf8", &md, 32);
        assert!(chunks.len() >= 2);
        for chunk in &chunks {
            if let Some(heading) = chunk.heading.as_deref() {
                assert!(heading.len() <= MAX_MARKDOWN_HEADING_BYTES);
                assert!(raw_heading.starts_with(heading));
            }
        }
        let code_chunk = chunks
            .iter()
            .find(|c| c.is_code)
            .expect("expected code chunk");
        assert!(code_chunk.content.contains("    \tlet v = 1;"));
    }

    #[cfg(not(feature = "search"))]
    #[test]
    fn fallback_bm25_cached_heading_matches_uncached_reference_exactly() {
        use std::collections::HashMap;

        fn uncached_reference_fallback(
            chunks: &[DocumentChunk],
            query: &str,
            limit: usize,
        ) -> Vec<SearchHit> {
            let mut term_to_idx: HashMap<String, usize> = HashMap::new();
            let mut weights: Vec<f32> = Vec::new();
            for raw in query
                .split(|c: char| !c.is_alphanumeric())
                .filter(|s| !s.is_empty())
            {
                let term = raw.to_ascii_lowercase();
                if let Some(&idx) = term_to_idx.get(&term) {
                    weights[idx] += 1.0;
                } else {
                    let idx = weights.len();
                    term_to_idx.insert(term, idx);
                    weights.push(1.0);
                }
            }
            let num_terms = weights.len();
            let mut df = vec![0usize; num_terms];
            let mut per_chunk: Vec<(usize, Vec<(usize, u32)>)> = Vec::with_capacity(chunks.len());
            let mut total_dl = 0usize;
            for chunk in chunks {
                let mut dl = 0usize;
                let mut tf = vec![0u32; num_terms];
                for text in std::iter::once(chunk.content.as_str()).chain(chunk.heading.as_deref())
                {
                    let lower = text.to_ascii_lowercase();
                    for tok in lower
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|s| !s.is_empty())
                    {
                        dl += 1;
                        if let Some(&idx) = term_to_idx.get(tok) {
                            tf[idx] += 1;
                        }
                    }
                }
                total_dl += dl;
                let mut matched = Vec::new();
                for (idx, &count) in tf.iter().enumerate() {
                    if count > 0 {
                        df[idx] += 1;
                        matched.push((idx, count));
                    }
                }
                per_chunk.push((dl, matched));
            }

            let n = chunks.len() as f32;
            let avg_dl = (total_dl as f32 / n.max(1.0)).max(1.0);
            let k1 = 1.2_f32;
            let b = 0.75_f32;
            let idfs: Vec<f32> = df
                .iter()
                .map(|&d| ((n - d as f32 + 0.5) / (d as f32 + 0.5) + 1.0).ln())
                .collect();

            let mut scored: Vec<SearchHit> = per_chunk
                .into_iter()
                .enumerate()
                .filter_map(|(i, (dl, matched))| {
                    let dl_f = dl as f32;
                    let mut score = 0.0_f32;
                    for (idx, count) in matched {
                        let tf_f = count as f32;
                        score += weights[idx] * idfs[idx] * (tf_f * (k1 + 1.0))
                            / (tf_f + k1 * (1.0 - b + b * dl_f / avg_dl));
                    }
                    (score > 0.0).then(|| SearchHit {
                        chunk_id: chunks[i].chunk_id.clone(),
                        source_uri: chunks[i].source_uri.clone(),
                        score,
                        content: chunks[i].content.clone(),
                    })
                })
                .collect();
            scored.sort_by(|a, b| b.score.total_cmp(&a.score));
            scored.truncate(limit);
            scored
        }

        let mut chunks = Vec::new();
        for i in 0..30 {
            chunks.push(DocumentChunk {
                chunk_id: format!("doc#a_{i}"),
                source_uri: "https://docs.test/cache".to_owned(),
                heading: Some("Shared Security Firewall Heading".to_owned()),
                content: format!("Chunk {i} discusses firewall taint rules and alpha_{i}."),
                is_code: false,
                estimated_tokens: 16,
            });
        }
        for i in 0..30 {
            chunks.push(DocumentChunk {
                chunk_id: format!("doc#b_{i}"),
                source_uri: "https://docs.test/cache".to_owned(),
                heading: Some("Shared Layout Engine Heading".to_owned()),
                content: format!("Chunk {i} discusses layout taffy rules and beta_{i}."),
                is_code: false,
                estimated_tokens: 16,
            });
        }
        chunks.push(DocumentChunk {
            chunk_id: "doc#none".to_owned(),
            source_uri: "https://docs.test/cache".to_owned(),
            heading: None,
            content: "Standalone firewall note without heading.".to_owned(),
            is_code: false,
            estimated_tokens: 8,
        });

        for query in [
            "shared firewall rules",
            "layout engine beta_12",
            "heading alpha_5",
            "firewall firewall shared",
        ] {
            let actual = fallback_bm25_search(&chunks, query, 20);
            let expected = uncached_reference_fallback(&chunks, query, 20);
            assert_eq!(
                actual.len(),
                expected.len(),
                "length mismatch for '{query}'"
            );
            for (a, e) in actual.iter().zip(expected.iter()) {
                assert_eq!(a.chunk_id, e.chunk_id);
                assert_eq!(
                    a.score.to_bits(),
                    e.score.to_bits(),
                    "cached vs uncached fallback BM25 score mismatch for '{query}' on {}",
                    a.chunk_id
                );
            }
        }
    }

    #[test]
    fn non_atx_hash_lines_and_crlf_fenced_blocks_chunk_cleanly() {
        let atx = "# Top\n\n#include <a.h>\n#123\n#rust\n####### x\n\n  ## Sub \n\nTail.\n";
        let c = slice_markdown_into_chunks("https://docs.test/atx", atx, 64);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].heading.as_deref(), Some("Top"));
        for tok in ["#include", "#123", "#rust", "#######"] {
            assert!(c[0].content.contains(tok));
        }
        assert_eq!(c[1].heading.as_deref(), Some("Sub"));

        let crlf = "# CRLF\r\n\r\nProse\r\n\r\n```rs\r\n    let x = 1;\r\n```\r\n\r\nEnd\r\n";
        let chunks = slice_markdown_into_chunks("https://docs.test/crlf", crlf, 64);
        assert!(chunks.iter().all(|ch| !ch.content.contains('\r')));
        assert_eq!(chunks.len(), 3);
        assert!(chunks[1].is_code && chunks[1].content.contains("    let x = 1;\n```"));
        assert!(!chunks[2].is_code && chunks[2].heading.as_deref() == Some("CRLF"));
        let mut idx = Bm25ChunkIndex::new().expect("bm25 index");
        idx.index_chunks(&chunks).expect("index crlf");
        assert!(!idx.search("CRLF Prose", 3).expect("search crlf").is_empty());
    }
}
