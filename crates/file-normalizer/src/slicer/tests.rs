use std::collections::HashMap;

use crate::bundle::CodeSourceStyle;

use super::bm25::{tokenize, unique_terms};
use super::*;

#[test]
fn ranks_relevant_sections_first_and_respects_max_bytes() {
    let md = "\
# Introduction

Welcome to the Pure-Rust hybrid browser architecture overview and design notes.

# Security Firewall

The taint firewall blocks untrusted prompt injection payloads before mutating local tools.

```python
def enforce_taint_firewall(payload):
    if payload.untrusted:
        return False
\treturn True
```

# Rendering Pipeline

GPU rendering pipelines schedule layout and paint passes at 120Hz frame pacing.
";
    let slicer = Bm25Slicer::new();
    let max_bytes = 260;
    let sliced = slicer.slice(md, "taint firewall untrusted", max_bytes);

    assert!(!sliced.is_empty(), "expected relevant chunks");
    let total_bytes: usize = sliced.iter().map(|c| c.byte_len).sum();
    assert!(
        total_bytes <= max_bytes,
        "total bytes {total_bytes} exceeded max_bytes {max_bytes}"
    );
    assert!(
        sliced[0].content.contains("taint firewall"),
        "expected taint firewall chunk ranked first, got: {}",
        sliced[0].content
    );
    assert!(sliced.windows(2).all(|w| w[0].score >= w[1].score));
}

#[test]
fn keeps_fenced_code_blocks_atomic_and_preserves_exact_indentation() {
    let md = "\
# Python Helper

Helper documentation for indentation preservation.

```python
def compute(items):
    for item in items:
        if item > 0:
            yield item * 2
\treturn None
```
";
    let slicer = Bm25Slicer::new();
    let sliced = slicer.slice(md, "compute yield indentation", 512);

    let code_chunk = sliced
        .iter()
        .find(|c| c.code_block.is_some())
        .expect("expected atomic code block chunk");
    let code_block = code_chunk.code_block.as_ref().unwrap();
    assert_eq!(code_block.language.as_deref(), Some("python"));
    assert!(code_block.indentation_preserved);
    assert_eq!(code_block.source_style, CodeSourceStyle::FencedMarkdown);
    assert_eq!(
        code_block.content,
        "def compute(items):\n    for item in items:\n        if item > 0:\n            yield item * 2\n\treturn None"
    );
    assert!(code_chunk.content.contains("            yield item * 2"));
    assert!(code_chunk.content.contains("\treturn None"));
}

#[test]
fn handles_zero_budget_and_empty_query_cleanly() {
    let md = "# Title\n\nFirst paragraph.\n\nSecond paragraph.\n";
    let slicer = Bm25Slicer::new();

    assert!(slicer.slice(md, "Title", 0).is_empty());

    let fallback = slicer.slice(md, "   ", 32);
    assert!(!fallback.is_empty());
    let total: usize = fallback.iter().map(|c| c.byte_len).sum();
    assert!(total <= 32);
}

fn reference_bm25_slice(
    slicer: &Bm25Slicer,
    markdown: &str,
    query: &str,
    max_bytes: usize,
) -> Vec<SlicedChunk> {
    if max_bytes == 0 || markdown.trim().is_empty() {
        return Vec::new();
    }
    let mut chunks = slicer.split_chunks(markdown);
    if chunks.is_empty() {
        return Vec::new();
    }
    let query_terms = unique_terms(query);
    if query_terms.is_empty() {
        let mut packed = Vec::new();
        let mut used_bytes = 0usize;
        for chunk in chunks {
            if used_bytes + chunk.byte_len <= max_bytes {
                used_bytes += chunk.byte_len;
                packed.push(chunk);
            }
        }
        return packed;
    }

    let mut doc_term_freqs: Vec<HashMap<String, usize>> = Vec::with_capacity(chunks.len());
    let mut doc_lengths: Vec<usize> = Vec::with_capacity(chunks.len());
    let mut df: HashMap<String, usize> = HashMap::new();
    for chunk in &chunks {
        let mut freqs: HashMap<String, usize> = HashMap::new();
        let mut dl = 0usize;
        for term in tokenize(&chunk.content) {
            *freqs.entry(term).or_insert(0) += 1;
            dl += 1;
        }
        if let Some(heading) = &chunk.heading {
            for term in tokenize(heading) {
                *freqs.entry(term).or_insert(0) += 1;
                dl += 1;
            }
        }
        for term in freqs.keys() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
        doc_term_freqs.push(freqs);
        doc_lengths.push(dl);
    }

    let total_len: usize = doc_lengths.iter().sum();
    if total_len == 0 {
        return Vec::new();
    }
    let n = chunks.len() as f64;
    let avg_dl = total_len as f64 / n;

    for (idx, chunk) in chunks.iter_mut().enumerate() {
        let freqs = &doc_term_freqs[idx];
        let dl = doc_lengths[idx] as f64;
        let mut score = 0.0_f64;
        for term in &query_terms {
            let tf = freqs.get(term).copied().unwrap_or(0) as f64;
            if tf > 0.0 {
                let doc_freq = df.get(term).copied().unwrap_or(0) as f64;
                let idf = ((n - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                let denom = tf + slicer.k1 * (1.0 - slicer.b + slicer.b * (dl / avg_dl));
                score += idf * (tf * (slicer.k1 + 1.0)) / denom;
            }
        }
        chunk.score = score;
    }

    let mut ranked: Vec<SlicedChunk> = chunks.into_iter().filter(|c| c.score > 0.0).collect();
    ranked.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.index.cmp(&b.index))
    });

    let mut packed = Vec::new();
    let mut used_bytes = 0usize;
    for chunk in ranked {
        if used_bytes + chunk.byte_len <= max_bytes {
            used_bytes += chunk.byte_len;
            packed.push(chunk);
        }
    }
    packed
}

#[test]
fn optimized_bm25_matches_reference_scores_and_ranking_exactly() {
    let md = "\
# Café Architecture & TAINT Firewall

The Taint Firewall blocks UntrustedWebContent payloads before mutating local tools.
Café résumé naïve tokens test non-ASCII alphanumeric boundaries.

```rust
fn enforce_Taint_Firewall(input: &str) -> bool {
    // Mixed-CASE identifier with exact indentation
    if input.contains(\"TAINT\") {
        return false;
    }
    true
}
```

# Tie Break Alpha

Identical tie term alpha bravo.

# Tie Break Beta

Identical tie term alpha bravo.

# Rendering Pipeline

GPU rendering schedules layout at 120Hz with zero FFI overhead.
";
    let slicer = Bm25Slicer::new();
    for query in [
        "TAINT firewall café",
        "alpha bravo",
        "enforce_Taint_Firewall 120Hz",
        "nonexistent_term_xyz",
        "   ",
        "Café résumé",
    ] {
        let actual = slicer.slice(md, query, 4096);
        let expected = reference_bm25_slice(&slicer, md, query, 4096);
        assert_eq!(
            actual.len(),
            expected.len(),
            "length mismatch for '{query}'"
        );
        for (a, e) in actual.iter().zip(expected.iter()) {
            assert_eq!(a.index, e.index, "index mismatch for '{query}'");
            assert_eq!(
                a.score.to_bits(),
                e.score.to_bits(),
                "exact f64 score mismatch for '{query}' on chunk {}: {} vs {}",
                a.index,
                a.score,
                e.score
            );
            assert_eq!(a.content, e.content);
            assert_eq!(a.heading, e.heading);
            assert_eq!(a.code_block, e.code_block);
        }
    }
}

#[test]
fn sliced_chunk_into_compact_clears_code_block_and_omits_from_json() {
    let md = "# Example\n\n```python\ndef run():\n    return 42\n```\n";
    let slicer = Bm25Slicer::new();
    let chunks = slicer.slice(md, "run 42", 512);
    let code_chunk = chunks
        .into_iter()
        .find(|c| c.code_block.is_some())
        .expect("expected code chunk");
    assert!(code_chunk.content.contains("    return 42"));

    let compact = code_chunk.into_compact();
    assert!(compact.code_block.is_none());
    assert!(compact.content.contains("    return 42"));

    let json = serde_json::to_string(&compact).expect("compact chunk should serialize");
    assert!(
        !json.contains("code_block"),
        "compact SlicedChunk JSON must omit code_block key"
    );
}

#[test]
fn split_chunks_keeps_four_backtick_nested_fence_atomic_with_clean_metadata() {
    let md = "\
# Real Section

````markdown
    let keep_indent = true;
```
# Not A Heading
    indented_after_inner_fence();
````not-a-closing-fence
````

Trailing prose under real section.
";
    let slicer = Bm25Slicer::new();
    let chunks = slicer.split_chunks(md);

    let code_chunks: Vec<_> = chunks.iter().filter(|c| c.code_block.is_some()).collect();
    assert_eq!(
        code_chunks.len(),
        1,
        "4-backtick block with nested triple backticks must stay one atomic chunk"
    );
    let code_chunk = code_chunks[0];
    assert_eq!(code_chunk.heading.as_deref(), Some("Real Section"));
    assert_eq!(
        &md[code_chunk.byte_start..code_chunk.byte_start + code_chunk.byte_len],
        code_chunk.content
    );

    let code_block = code_chunk.code_block.as_ref().expect("expected CodeBlock");
    assert_eq!(code_block.language.as_deref(), Some("markdown"));
    assert!(code_block.indentation_preserved);
    assert_eq!(
        code_block.content,
        "    let keep_indent = true;\n```\n# Not A Heading\n    indented_after_inner_fence();\n````not-a-closing-fence"
    );

    let trailing = chunks
        .iter()
        .find(|c| c.code_block.is_none() && c.content.contains("Trailing prose"))
        .expect("expected trailing prose chunk");
    assert_eq!(trailing.heading.as_deref(), Some("Real Section"));
}

#[test]
fn split_chunks_handles_tilde_fences_and_rejects_closing_lines_with_trailing_text() {
    let md = "\
# Tilde Samples

~~~rust
fn alpha() {
    println!(\"tilde3\");
}
~~~trailing-ignored
~~~

~~~~python
def beta():
\treturn \"tilde4\"
~~~
~~~~still-inside
~~~~
";
    let slicer = Bm25Slicer::new();
    let chunks = slicer.split_chunks(md);

    let code_chunks: Vec<_> = chunks.iter().filter(|c| c.code_block.is_some()).collect();
    assert_eq!(
        code_chunks.len(),
        2,
        "expected two atomic tilde code chunks"
    );

    let first = code_chunks[0];
    assert_eq!(
        &md[first.byte_start..first.byte_start + first.byte_len],
        first.content
    );
    let first_block = first.code_block.as_ref().expect("first code block");
    assert_eq!(first_block.language.as_deref(), Some("rust"));
    assert!(first_block.content.contains("    println!(\"tilde3\");"));
    assert!(first_block.content.contains("~~~trailing-ignored"));

    let second = code_chunks[1];
    assert_eq!(
        &md[second.byte_start..second.byte_start + second.byte_len],
        second.content
    );
    let second_block = second.code_block.as_ref().expect("second code block");
    assert_eq!(second_block.language.as_deref(), Some("python"));
    assert!(second_block.content.contains("\treturn \"tilde4\""));
    assert!(second_block.content.contains("~~~"));
    assert!(second_block.content.contains("~~~~still-inside"));
}

#[test]
fn adversarial_oversized_heading_bounds_memory_and_latency() {
    let mut md = String::with_capacity(40_000);
    md.push_str("# ");
    for _ in 0..4_095 {
        md.push_str("heading ");
    }
    md.push_str("tail");
    for i in 0..2_000 {
        md.push_str("\n\np");
        md.push_str(&i.to_string());
    }

    let slicer = Bm25Slicer::new();
    let chunks = slicer.split_chunks(&md);
    assert_eq!(chunks.len(), 2_001);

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
    assert!(
        total_heading_bytes < md.len().saturating_mul(2),
        "heading allocation amplification must remain strictly below 2x input size"
    );
    assert!(
        saw_none_heading,
        "expected cumulative budget exhaustion to emit heading: None on trailing chunks"
    );
    // Verify trailing chunk content remains completely intact after budget exhaustion.
    assert_eq!(chunks.last().expect("last chunk").content, "p1999");

    let started = std::time::Instant::now();
    let sliced = slicer.slice(&md, "heading p1999", 4096);
    let elapsed = started.elapsed();
    assert!(!sliced.is_empty());
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "Bm25Slicer::slice took unexpectedly long: {elapsed:?}"
    );
}

#[test]
fn truncates_multibyte_utf8_headings_on_valid_char_boundaries_without_panic() {
    // 1 ASCII byte + 70 4-byte emoji (281 bytes total): byte 256 falls inside a 4-byte char.
    let emoji_heading = format!("a{}", "🦀".repeat(70));
    let cjk_heading = format!("bb{}", "漢".repeat(100));
    let accent_heading = format!("c{}", "é".repeat(150));

    for (raw, expected_len) in [
        (&emoji_heading, 253usize),
        (&cjk_heading, 254usize),
        (&accent_heading, 255usize),
    ] {
        let md = format!("# {raw}\n\n{}\n", "Body paragraph text. ".repeat(20));
        let slicer = Bm25Slicer::new();
        let chunks = slicer.split_chunks(&md);
        assert_eq!(chunks.len(), 2);
        for chunk in &chunks {
            let heading = chunk
                .heading
                .as_deref()
                .expect("expected truncated heading");
            assert_eq!(heading.len(), expected_len);
            assert!(heading.len() <= MAX_MARKDOWN_HEADING_BYTES);
            assert!(raw.starts_with(heading));
        }
    }

    // Edge case: max_bytes smaller than a single 4-byte char returns None cleanly.
    assert_eq!(bound_markdown_heading("🦀🦀", 2), None);
    assert_eq!(
        bound_markdown_heading("   ", MAX_MARKDOWN_HEADING_BYTES),
        None
    );
}

#[test]
fn cumulative_heading_budget_exhaustion_preserves_content_and_code_indentation() {
    let heading = "S".repeat(200);
    let mut md = format!("# {heading}\n");
    for i in 0..40 {
        md.push_str(&format!("\nitem_{i}\n"));
    }
    md.push_str("\n```python\ndef indented():\n    return\t1\n```\n");

    let slicer = Bm25Slicer::new();
    let chunks = slicer.split_chunks(&md);
    let total_heading_bytes: usize = chunks
        .iter()
        .filter_map(|c| c.heading.as_deref())
        .map(str::len)
        .sum();
    assert!(total_heading_bytes <= cumulative_heading_byte_budget(md.len()));

    // Once heading becomes None due to budget exhaustion, all subsequent chunks stay None.
    let first_none = chunks
        .iter()
        .position(|c| c.heading.is_none())
        .expect("expected budget exhaustion");
    assert!(
        chunks[first_none..].iter().all(|c| c.heading.is_none()),
        "headings must remain None once cumulative budget is exhausted"
    );

    // Atomic fenced code block at the end must retain exact indentation even with heading: None.
    let code_chunk = chunks
        .iter()
        .find(|c| c.code_block.is_some())
        .expect("expected fenced code chunk");
    assert!(code_chunk.heading.is_none());
    let code_block = code_chunk.code_block.as_ref().expect("code block");
    assert_eq!(code_block.content, "def indented():\n    return\t1");
    assert!(code_block.indentation_preserved);
}

#[test]
fn cached_consecutive_heading_bm25_matches_uncached_reference_exactly() {
    let mut md = String::from("# Shared Alpha Firewall\n\n");
    for i in 0..25 {
        md.push_str(&format!(
            "Paragraph {i} discussing firewall rules and alpha tokens.\n\n"
        ));
    }
    md.push_str("# Shared Beta Renderer\n\n");
    for i in 0..25 {
        md.push_str(&format!(
            "Paragraph {i} discussing beta pipeline and alpha checks.\n\n"
        ));
    }

    let slicer = Bm25Slicer::new();
    for query in [
        "shared alpha firewall",
        "beta pipeline",
        "shared beta",
        "paragraph 12 alpha",
    ] {
        let actual = slicer.slice(&md, query, 8192);
        let expected = reference_bm25_slice(&slicer, &md, query, 8192);
        assert_eq!(
            actual.len(),
            expected.len(),
            "length mismatch for '{query}'"
        );
        for (a, e) in actual.iter().zip(expected.iter()) {
            assert_eq!(a.index, e.index);
            assert_eq!(
                a.score.to_bits(),
                e.score.to_bits(),
                "cached vs uncached BM25 score mismatch for '{query}' chunk {}",
                a.index
            );
            assert_eq!(a.heading, e.heading);
            assert_eq!(a.content, e.content);
        }
    }
}
