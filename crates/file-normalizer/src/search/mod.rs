//! Pure-Rust local BM25 full-text indexing & token-bounded chunk slicing.
//!
//! Uses `tantivy` (with `default-features = false`, `lz4-compression`, `stopwords`, `stemmer` —
//! zero C/C++ `zstd-sys`) when the `search` feature is enabled, and provides a deterministic
//! Pure-Rust BM25 fallback when built with `--no-default-features` for minimal/mobile targets.

#![forbid(unsafe_code)]

mod chunking;
#[cfg(not(feature = "search"))]
mod fallback;
mod index;
#[cfg(test)]
mod tests;
mod types;

pub use chunking::slice_markdown_into_chunks;
pub use index::Bm25ChunkIndex;
pub use types::{DocumentChunk, SearchHit};
