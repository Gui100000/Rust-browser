use std::fmt;

use crate::normalizer::NormalizerError;

#[cfg(not(feature = "search"))]
use super::fallback::fallback_bm25_search;
use super::types::{DocumentChunk, SearchHit};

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
