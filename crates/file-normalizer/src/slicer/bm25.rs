//! Okapi BM25 ranking, token scanning, and byte-budget packing for [`Bm25Slicer`].

use std::collections::{HashMap, HashSet};

use super::{Bm25Slicer, SlicedChunk};

impl Bm25Slicer {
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

pub(super) fn tokenize(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

pub(super) fn unique_terms(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut terms = Vec::new();
    for term in tokenize(query) {
        if seen.insert(term.clone()) {
            terms.push(term);
        }
    }
    terms
}
