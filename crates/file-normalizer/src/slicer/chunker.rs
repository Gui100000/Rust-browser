//! Structural Markdown chunking with atomic fenced code blocks and 100% indentation preservation.

use crate::bundle::{CodeBlock, CodeSourceStyle};
use crate::normalizer::{
    FenceDelimiter, is_closing_fence, parse_opening_fence, sanitize_fence_lang,
};

use super::heading::{
    MAX_MARKDOWN_HEADING_BYTES, bound_markdown_heading, cumulative_heading_byte_budget,
    is_markdown_heading, take_bounded_heading,
};
use super::{Bm25Slicer, SlicedChunk};

impl Bm25Slicer {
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
}
