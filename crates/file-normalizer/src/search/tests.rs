use crate::slicer::{MAX_MARKDOWN_HEADING_BYTES, cumulative_heading_byte_budget};

#[cfg(not(feature = "search"))]
use super::fallback::fallback_bm25_search;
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
            content: "Tantivy BM25 search with persistent reader and writer handles.".to_owned(),
            is_code: false,
            estimated_tokens: 15,
        },
        DocumentChunk {
            chunk_id: "doc2#2".to_owned(),
            source_uri: "https://docs.test/2".to_owned(),
            heading: Some("General".to_owned()),
            content: "Pure Rust browser overview mentioning rust multiple times rust.".to_owned(),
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
        let hits = index
            .search(punct_query, 3)
            .unwrap_or_else(|e| panic!("punctuation query '{punct_query}' should not error: {e}"));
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
            for text in std::iter::once(chunk.content.as_str()).chain(chunk.heading.as_deref()) {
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
