//! Bounded Markdown heading parsing and cumulative allocation-budget helpers.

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

pub(crate) fn is_markdown_heading(trimmed_start: &str) -> bool {
    let hashes = trimmed_start.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && trimmed_start
            .as_bytes()
            .get(hashes)
            .is_some_and(|&b| b == b' ' || b == b'\t')
}
