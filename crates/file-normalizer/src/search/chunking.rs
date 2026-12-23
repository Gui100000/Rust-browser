use crate::normalizer::{FenceDelimiter, is_closing_fence, parse_opening_fence};
use crate::slicer::{
    MAX_MARKDOWN_HEADING_BYTES, bound_markdown_heading, cumulative_heading_byte_budget,
    is_markdown_heading, take_bounded_heading,
};

use super::types::DocumentChunk;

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
