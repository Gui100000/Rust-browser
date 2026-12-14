//! Pure-Rust zero-dependency Okapi BM25 Markdown slicer (`k1 = 1.2`, `b = 0.75`).
//!
//! Splits Markdown documents at heading and paragraph boundaries while keeping every
//! fenced code block atomic with 100% leading space and tab preservation, then ranks
//! chunks with Okapi BM25 and packs top results within a caller-supplied `max_bytes` budget.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::bundle::{CodeBlock, CodeSourceStyle};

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

        let mut para_buf = String::new();
        let mut para_start = 0usize;

        let mut in_fence = false;
        let mut fence_lang: Option<String> = None;
        let mut fence_raw = String::new();
        let mut fence_code_lines: Vec<String> = Vec::new();
        let mut fence_start = 0usize;

        let flush_prose = |chunks: &mut Vec<SlicedChunk>,
                           para_buf: &mut String,
                           para_start: usize,
                           heading: &Option<String>| {
            if para_buf.trim().is_empty() {
                para_buf.clear();
                return;
            }
            let content = std::mem::take(para_buf);
            let byte_len = content.len();
            let index = chunks.len();
            chunks.push(SlicedChunk {
                index,
                heading: heading.clone(),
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

            let trimmed_start = line.trim_start();
            if let Some(rest) = trimmed_start.strip_prefix("```") {
                if in_fence {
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
                        heading: current_heading.clone(),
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
                    in_fence = false;
                } else {
                    flush_prose(&mut chunks, &mut para_buf, para_start, &current_heading);
                    let lang = rest.trim();
                    fence_lang = if lang.is_empty() {
                        None
                    } else {
                        Some(lang.to_owned())
                    };
                    fence_start = line_start;
                    fence_raw.clear();
                    fence_raw.push_str(line);
                    fence_code_lines.clear();
                    in_fence = true;
                }
                continue;
            }

            if in_fence {
                // Preserve exact leading spaces and tabs without trimming.
                fence_raw.push('\n');
                fence_raw.push_str(line);
                fence_code_lines.push(line.to_owned());
                continue;
            }

            if is_markdown_heading(trimmed_start) {
                flush_prose(&mut chunks, &mut para_buf, para_start, &current_heading);
                let heading_text = trimmed_start.trim_start_matches('#').trim();
                current_heading = if heading_text.is_empty() {
                    None
                } else {
                    Some(heading_text.to_owned())
                };
                para_start = line_start;
                para_buf.push_str(line);
                continue;
            }

            if line.trim().is_empty() {
                flush_prose(&mut chunks, &mut para_buf, para_start, &current_heading);
                continue;
            }

            if para_buf.is_empty() {
                para_start = line_start;
            } else {
                para_buf.push('\n');
            }
            para_buf.push_str(line);
        }

        if in_fence && !fence_raw.is_empty() {
            let content = std::mem::take(&mut fence_raw);
            let byte_len = content.len();
            let code_content = fence_code_lines.join("\n");
            let index = chunks.len();
            chunks.push(SlicedChunk {
                index,
                heading: current_heading.clone(),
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
            flush_prose(&mut chunks, &mut para_buf, para_start, &current_heading);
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

        // Precompute term frequencies and document lengths across all chunks.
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
                    let denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avg_dl));
                    score += idf * (tf * (self.k1 + 1.0)) / denom;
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
}

fn is_markdown_heading(trimmed_start: &str) -> bool {
    let hashes = trimmed_start.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && trimmed_start
            .as_bytes()
            .get(hashes)
            .is_some_and(|&b| b == b' ' || b == b'\t')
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
}
