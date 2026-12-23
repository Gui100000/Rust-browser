use std::collections::HashMap;

use super::types::{DocumentChunk, SearchHit};

pub(super) fn fallback_bm25_search(
    chunks: &[DocumentChunk],
    query: &str,
    limit: usize,
) -> Vec<SearchHit> {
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
