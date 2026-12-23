//! CommonMark code-fence parsing, Markdown escaping, and fenced code-block extraction helpers.

use crate::bundle::{CodeBlock, CodeSourceStyle};

/// Opening CommonMark code-fence delimiter (`>= 3` backticks or tildes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FenceDelimiter {
    pub ch: char,
    pub len: usize,
}

/// Computes a backtick fence strictly longer than any contiguous backtick run in `content`
/// (minimum 3 backticks).
pub(crate) fn compute_backtick_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut current_run = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current_run += 1;
            if current_run > max_run {
                max_run = current_run;
            }
        } else {
            current_run = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

/// Sanitizes a fenced code block language/info tag by stripping control characters
/// (including newlines and carriage returns) and backticks.
pub(crate) fn sanitize_fence_lang(lang: &str) -> String {
    lang.chars()
        .filter(|&c| !c.is_control() && c != '`')
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Escapes untrusted text for use inside Markdown link/image labels (`[label]`),
/// replacing control characters and newlines with spaces and escaping backslashes
/// and square brackets.
pub(crate) fn escape_markdown_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            c if c.is_control() => out.push(' '),
            '\\' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Sanitizes a Markdown link/image destination (`(destination)`) by trimming surrounding
/// whitespace, stripping control characters and newlines, and percent-encoding spaces,
/// parentheses, angle brackets, and backslashes while preserving bare syntax for benign URLs.
pub(crate) fn escape_markdown_destination(dest: &str) -> String {
    let trimmed = dest.trim();
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            c if c.is_control() => {}
            ' ' => out.push_str("%20"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '\\' => out.push_str("%5C"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats an inline Markdown code span using a backtick delimiter strictly longer than any
/// backtick run inside `code`.
pub(crate) fn format_inline_code_span(code: &str) -> String {
    let mut max_run = 0usize;
    let mut current_run = 0usize;
    for ch in code.chars() {
        if ch == '`' {
            current_run += 1;
            if current_run > max_run {
                max_run = current_run;
            }
        } else {
            current_run = 0;
        }
    }
    let delim = "`".repeat(max_run + 1);
    let needs_pad = code.starts_with('`')
        || code.ends_with('`')
        || (!code.is_empty()
            && code.starts_with(' ')
            && code.ends_with(' ')
            && code.chars().any(|c| c != ' '));
    if needs_pad {
        format!("{delim} {code} {delim}")
    } else {
        format!("{delim}{code}{delim}")
    }
}

/// Parses a CommonMark opening code fence (`>= 3` backticks or tildes), returning the
/// delimiter and trimmed info string.
pub(crate) fn parse_opening_fence(line: &str) -> Option<(FenceDelimiter, &str)> {
    let trimmed = line.trim_start();
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let run = trimmed.chars().take_while(|&c| c == first).count();
    if run < 3 {
        return None;
    }
    let rest = &trimmed[run..];
    // CommonMark: backtick fence info strings cannot contain backticks.
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((
        FenceDelimiter {
            ch: first,
            len: run,
        },
        rest.trim(),
    ))
}

/// Returns `true` when `line` is a valid CommonMark closing fence for `open`:
/// same fence character, length `>= open.len`, and no trailing info text.
pub(crate) fn is_closing_fence(line: &str, open: FenceDelimiter) -> bool {
    let trimmed = line.trim_start();
    let run = trimmed.chars().take_while(|&c| c == open.ch).count();
    run >= open.len && trimmed[run..].trim().is_empty()
}

pub(super) fn extract_fenced_code_blocks(content: &str) -> Vec<CodeBlock> {
    let mut blocks = Vec::new();
    let mut open_fence: Option<FenceDelimiter> = None;
    let mut language: Option<String> = None;
    let mut lines: Vec<&str> = Vec::new();

    for line in content.lines() {
        if let Some(fence) = open_fence {
            if is_closing_fence(line, fence) {
                blocks.push(CodeBlock {
                    language: language.take(),
                    content: lines.join("\n"),
                    indentation_preserved: true,
                    source_style: CodeSourceStyle::FencedMarkdown,
                });
                lines.clear();
                open_fence = None;
            } else {
                // Preserve exact leading spaces and tabs without trimming.
                lines.push(line);
            }
        } else if let Some((fence, info)) = parse_opening_fence(line) {
            let lang = sanitize_fence_lang(info);
            language = if lang.is_empty() { None } else { Some(lang) };
            open_fence = Some(fence);
        }
    }

    // Unclosed fences at EOF stay in code state until EOF per CommonMark.
    if open_fence.is_some() {
        blocks.push(CodeBlock {
            language: language.take(),
            content: lines.join("\n"),
            indentation_preserved: true,
            source_style: CodeSourceStyle::FencedMarkdown,
        });
    }

    blocks
}
