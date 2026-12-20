//! Pure-Rust zero-dependency Okapi BM25 Markdown slicer (`k1 = 1.2`, `b = 0.75`).
//!
//! Splits Markdown documents at heading and paragraph boundaries while keeping every
//! fenced code block atomic with 100% leading space and tab preservation, then ranks
//! chunks with Okapi BM25 and packs top results within a caller-supplied `max_bytes` budget.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::bundle::{CodeBlock, CodeSourceStyle};
use crate::normalizer::{
    FenceDelimiter, is_closing_fence, parse_opening_fence, sanitize_fence_lang,
};

/// Maximum byte length retained for any single Markdown heading attached to emitted chunks.
pub const MAX_MARKDOWN_HEADING_BYTES: usize = 256;

/// Hard ceiling on cumulative heading bytes cloned across all chunks of a single document.
pub const MAX_CUMULATIVE_HEADING_BYTES: usize = 256 * 1024;

/// Truncates a Markdown heading to at most `max_bytes` on a valid UTF-8 character boundary
/// using [`str::floor_char_boundary`], returning `None` if the resulting heading is empty.
#[must_use]
pub(crate) fn bound_markdown_heading(raw_heading: &str, max_bytes: usize) -> Option<String> {
    let trimmed = raw_heading.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return None;
    }
    let bounded = if trimmed.len() <= max_bytes {
        trimmed
    } else {
        let end = trimmed.floor_char_boundary(max_bytes);
        trimmed[..end].trim_end()
    };
    if bounded.is_empty() {
        None
    } else {
        Some(bounded.to_owned())
    }
}

/// Computes the cumulative heading byte budget for a Markdown document of `markdown_bytes`.
///
/// Bounded by both the input length (keeping heading allocation amplification `<= 1x`) and
/// [`MAX_CUMULATIVE_HEADING_BYTES`].
#[must_use]
pub(crate) fn cumulative_heading_byte_budget(markdown_bytes: usize) -> usize {
    markdown_bytes.min(MAX_CUMULATIVE_HEADING_BYTES)
}

/// Clones `current_heading` if its byte length fits in `remaining_budget`, decrementing the
/// budget. Once exhausted, latches `remaining_budget` to `0` and returns `None` for all
/// remaining chunks while leaving chunk `content` intact.
#[must_use]
pub(crate) fn take_bounded_heading(
    current_heading: &Option<String>,
    remaining_budget: &mut usize,
) -> Option<String> {
    let heading = current_heading.as_deref()?;
    if heading.len() <= *remaining_budget {
        *remaining_budget -= heading.len();
        Some(heading.to_owned())
    } else {
        *remaining_budget = 0;
        None
    }
}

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

    /// Splits `markdown` at heading and paragraph boundaries while keeping every fenced
    /// code block atomic and preserving 100% of leading spaces and tabs.
    #[must_use]
    pub fn split_chunks(&self, markdown: &str) -> Vec<SlicedChunk> {
        let mut chunks = Vec::new();
        let mut current_heading: Option<String> = None;
        let mut remaining_heading_budget = cumulative_heading_byte_budget(markdown.len());

        let mut para_buf = String::new();
        let mut para_start = 0usize;

        let mut open_fence: Option<FenceDelimiter> = None;
        let mut fence_lang: Option<String> = None;
        let mut fence_raw = String::new();
        let mut fence_code_lines: Vec<String> = Vec::new();
        let mut fence_start = 0usize;

        let flush_prose = |chunks: &mut Vec<SlicedChunk>,
                           para_buf: &mut String,
                           para_start: usize,
                           heading: &Option<String>,
                           remaining_budget: &mut usize| {
            if para_buf.trim().is_empty() {
                para_buf.clear();
                return;
            }
            let content = std::mem::take(para_buf);
            let byte_len = content.len();
            let index = chunks.len();
            chunks.push(SlicedChunk {
                index,
                heading: take_bounded_heading(heading, remaining_budget),
                content,
                byte_start: para_start,
                byte_len,
                code_block: None,
                score: 0.0,
            });
        };

        let mut offset = 0usize;
        for raw_segment in markdown.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_segment.len();

            let line = raw_segment
                .strip_suffix('\n')
                .unwrap_or(raw_segment)
                .strip_suffix('\r')
                .unwrap_or_else(|| raw_segment.strip_suffix('\n').unwrap_or(raw_segment));

            if let Some(fence) = open_fence {
                if is_closing_fence(line, fence) {
                    if !fence_raw.is_empty() {
                        fence_raw.push('\n');
                    }
                    fence_raw.push_str(line);

                    let content = std::mem::take(&mut fence_raw);
                    let byte_len = content.len();
                    let code_content = fence_code_lines.join("\n");
                    fence_code_lines.clear();
                    let index = chunks.len();
                    chunks.push(SlicedChunk {
                        index,
                        heading: take_bounded_heading(
                            &current_heading,
                            &mut remaining_heading_budget,
                        ),
                        content,
                        byte_start: fence_start,
                        byte_len,
                        code_block: Some(CodeBlock {
                            language: fence_lang.take(),
                            content: code_content,
                            indentation_preserved: true,
                            source_style: CodeSourceStyle::FencedMarkdown,
                        }),
                        score: 0.0,
                    });
                    open_fence = None;
                } else {
                    // Preserve exact leading spaces and tabs without trimming.
                    fence_raw.push('\n');
                    fence_raw.push_str(line);
                    fence_code_lines.push(line.to_owned());
                }
                continue;
            }

            if let Some((fence, info)) = parse_opening_fence(line) {
                flush_prose(
                    &mut chunks,
                    &mut para_buf,
                    para_start,
                    &current_heading,
                    &mut remaining_heading_budget,
                );
                let lang = sanitize_fence_lang(info);
                fence_lang = if lang.is_empty() { None } else { Some(lang) };
                fence_start = line_start;
                fence_raw.clear();
                fence_raw.push_str(line);
                fence_code_lines.clear();
                open_fence = Some(fence);
                continue;
            }

            let trimmed_start = line.trim_start();

            if is_markdown_heading(trimmed_start) {
                flush_prose(
                    &mut chunks,
                    &mut para_buf,
                    para_start,
                    &current_heading,
                    &mut remaining_heading_budget,
                );
                let heading_text = trimmed_start.trim_start_matches('#');
                current_heading = bound_markdown_heading(heading_text, MAX_MARKDOWN_HEADING_BYTES);
                para_start = line_start;
                para_buf.push_str(line);
                continue;
            }

            if line.trim().is_empty() {
                flush_prose(
                    &mut chunks,
                    &mut para_buf,
                    para_start,
                    &current_heading,
                    &mut remaining_heading_budget,
                );
                continue;
            }

            if para_buf.is_empty() {
                para_start = line_start;
            } else {
                para_buf.push('\n');
            }
            para_buf.push_str(line);
        }

        if open_fence.is_some() && !fence_raw.is_empty() {
            let content = std::mem::take(&mut fence_raw);
            let byte_len = content.len();
            let code_content = fence_code_lines.join("\n");
            let index = chunks.len();
            chunks.push(SlicedChunk {
                index,
                heading: take_bounded_heading(&current_heading, &mut remaining_heading_budget),
                content,
                byte_start: fence_start,
                byte_len,
                code_block: Some(CodeBlock {
                    language: fence_lang.take(),
                    content: code_content,
                    indentation_preserved: true,
                    source_style: CodeSourceStyle::FencedMarkdown,
                }),
                score: 0.0,
            });
        } else {
            flush_prose(
                &mut chunks,
                &mut para_buf,
                para_start,
                &current_heading,
                &mut remaining_heading_budget,
            );
        }

        chunks
    }

    /// Splits `markdown` into structural chunks, ranks them with Okapi BM25 against `query`,
    /// and packs the highest-scoring chunks whose combined byte length fits within `max_bytes`.
    #[must_use]
    pub fn slice(&self, markdown: &str, query: &str, max_bytes: usize) -> Vec<SlicedChunk> {
        if max_bytes == 0 || markdown.trim().is_empty() {
            return Vec::new();
        }

        let mut chunks = self.split_chunks(markdown);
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

        struct CandidateChunk {
            chunk_idx: usize,
            dl: usize,
            matched: Vec<(usize, usize)>,
        }

        let num_terms = query_terms.len();
        let mut term_to_idx: HashMap<String, usize> = HashMap::with_capacity(num_terms);
        let mut min_query_len = usize::MAX;
        let mut max_query_len = 0usize;
        for (idx, term) in query_terms.into_iter().enumerate() {
            let len = term.len();
            if len < min_query_len {
                min_query_len = len;
            }
            if len > max_query_len {
                max_query_len = len;
            }
            term_to_idx.insert(term, idx);
        }

        struct CachedHeadingScan<'a> {
            heading: &'a str,
            dl: usize,
            matched: Vec<(usize, usize)>,
        }

        let mut df = vec![0usize; num_terms];
        let mut tf_scratch = vec![0usize; num_terms];
        let mut touched: Vec<usize> = Vec::with_capacity(num_terms);
        let mut heading_tf_scratch = vec![0usize; num_terms];
        let mut heading_touched: Vec<usize> = Vec::with_capacity(num_terms);
        let mut cached_heading: Option<CachedHeadingScan<'_>> = None;
        let mut candidates: Vec<CandidateChunk> = Vec::new();
        let mut total_len = 0usize;
        let mut token_buf = String::with_capacity(max_query_len);

        for (chunk_idx, chunk) in chunks.iter().enumerate() {
            let mut dl = 0usize;
            scan_chunk_tokens(
                &chunk.content,
                &term_to_idx,
                min_query_len,
                max_query_len,
                &mut token_buf,
                &mut tf_scratch,
                &mut touched,
                &mut dl,
            );
            if let Some(heading) = chunk.heading.as_deref() {
                if cached_heading.as_ref().is_none_or(|c| c.heading != heading) {
                    let mut heading_dl = 0usize;
                    scan_chunk_tokens(
                        heading,
                        &term_to_idx,
                        min_query_len,
                        max_query_len,
                        &mut token_buf,
                        &mut heading_tf_scratch,
                        &mut heading_touched,
                        &mut heading_dl,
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
            total_len += dl;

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

        if total_len == 0 || candidates.is_empty() {
            return Vec::new();
        }

        let n = chunks.len() as f64;
        let avg_dl = total_len as f64 / n;
        let idfs: Vec<f64> = df
            .iter()
            .map(|&doc_freq| {
                let doc_freq = doc_freq as f64;
                ((n - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln()
            })
            .collect();

        for candidate in &candidates {
            let dl = candidate.dl as f64;
            let mut score = 0.0_f64;
            for &(term_idx, tf_count) in &candidate.matched {
                let tf = tf_count as f64;
                let idf = idfs[term_idx];
                let denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avg_dl));
                score += idf * (tf * (self.k1 + 1.0)) / denom;
            }
            chunks[candidate.chunk_idx].score = score;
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
}

pub(crate) fn is_markdown_heading(trimmed_start: &str) -> bool {
    let hashes = trimmed_start.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && trimmed_start
            .as_bytes()
            .get(hashes)
            .is_some_and(|&b| b == b' ' || b == b'\t')
}

#[allow(clippy::too_many_arguments)]
fn scan_chunk_tokens(
    text: &str,
    term_to_idx: &HashMap<String, usize>,
    min_query_len: usize,
    max_query_len: usize,
    token_buf: &mut String,
    tf_scratch: &mut [usize],
    touched: &mut Vec<usize>,
    dl: &mut usize,
) {
    for raw_token in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        *dl += 1;
        let token_len = raw_token.len();
        if token_len < min_query_len || token_len > max_query_len {
            continue;
        }
        let matched_idx = if raw_token.bytes().any(|b| b.is_ascii_uppercase()) {
            token_buf.clear();
            token_buf.push_str(raw_token);
            token_buf.make_ascii_lowercase();
            term_to_idx.get(token_buf.as_str()).copied()
        } else {
            term_to_idx.get(raw_token).copied()
        };
        if let Some(term_idx) = matched_idx {
            if tf_scratch[term_idx] == 0 {
                touched.push(term_idx);
            }
            tf_scratch[term_idx] += 1;
        }
    }
}

fn tokenize(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn unique_terms(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut terms = Vec::new();
    for term in tokenize(query) {
        if seen.insert(term.clone()) {
            terms.push(term);
        }
    }
    terms
}

#[cfg(test)]
mod tests {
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
}
