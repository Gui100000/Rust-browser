use muskitty_css_parser::{Rule, Token, parse_stylesheet, tokenize};

use super::super::css::{
    clamp_css_delimiter_nesting, declarations_to_pairs, serialize_selector_prelude,
};
use super::super::style::CssRule;
use super::context::MediaQueryContext;
use super::eval::evaluate_media_prelude_cvs;
use super::{MAX_MEDIA_CSS_BYTES, MAX_MEDIA_NESTING_DEPTH};

/// Maximum number of CSS rules emitted from a single stylesheet to bound memory usage.
const MAX_EXTRACTED_CSS_RULES: usize = 16_384;

/// Iteratively parses CSS stylesheet rules using `muskitty-css-parser` while evaluating
/// `@media` blocks against `media`.
///
/// Preserves exact CSS source order, supports bounded nested `@media` blocks up to
/// [`MAX_MEDIA_NESTING_DEPTH`], caps processed stylesheet bytes at [`MAX_MEDIA_CSS_BYTES`],
/// and skips non-matching `@media` blocks as well as other `@`-rules cleanly without panicking.
#[must_use]
pub(in crate::dom) fn parse_stylesheet_rules_with_media(
    css: &str,
    media: &MediaQueryContext,
) -> Vec<CssRule> {
    let bounded = clamp_css_delimiter_nesting(truncate_utf8(css, MAX_MEDIA_CSS_BYTES));

    // Pre-check whether `@media` blocks in truncated/malformed input are properly closed by
    // tracking brace balance on the token stream; unclosed `@media` blocks at EOF are dropped
    // fail-closed.
    let stylesheet = parse_stylesheet(&bounded);
    let unclosed_tail = has_unclosed_brace(&bounded);

    let mut rules = Vec::new();
    let mut work_stack: Vec<(&[Rule], usize, usize)> = vec![(&stylesheet.rules, 0, 0)];

    while let Some((rule_slice, next_idx, depth)) = work_stack.pop() {
        if next_idx >= rule_slice.len() || rules.len() >= MAX_EXTRACTED_CSS_RULES {
            continue;
        }
        let rule = &rule_slice[next_idx];
        // Schedule remaining sibling rules after processing the current rule (in source order).
        if next_idx + 1 < rule_slice.len() {
            work_stack.push((rule_slice, next_idx + 1, depth));
        }

        match rule {
            Rule::QualifiedRule(qr) => {
                let selector = serialize_selector_prelude(&qr.prelude);
                if selector.is_empty() {
                    continue;
                }
                let declarations = declarations_to_pairs(&qr.declarations);
                if !declarations.is_empty() && rules.len() < MAX_EXTRACTED_CSS_RULES {
                    rules.push(CssRule {
                        selector,
                        declarations,
                    });
                }
            }
            Rule::AtRule(at_rule) => {
                if !at_rule.name.eq_ignore_ascii_case("media") {
                    continue;
                }
                let Some(ref child_rules) = at_rule.child_rules else {
                    continue;
                };
                // If this is the final top-level rule and the input had an unclosed `{`,
                // fail closed instead of accepting partial rules from a truncated `@media` block.
                let is_last_top_level = depth == 0 && next_idx + 1 == rule_slice.len();
                if unclosed_tail && is_last_top_level {
                    continue;
                }
                if depth < MAX_MEDIA_NESTING_DEPTH
                    && evaluate_media_prelude_cvs(&at_rule.prelude, media)
                {
                    work_stack.push((child_rules.as_slice(), 0, depth + 1));
                }
            }
            Rule::Declarations(_) => {}
        }
    }

    rules
}

/// Returns `true` if the tokenized CSS input has more `{` tokens than matching `}` tokens
/// (ignoring `{`/`}` inside strings and comments).
#[must_use]
fn has_unclosed_brace(css: &str) -> bool {
    let mut depth = 0usize;
    for token in tokenize(css) {
        match token {
            Token::OpenBrace => depth = depth.saturating_add(1),
            Token::CloseBrace => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth > 0
}

/// Truncates `input` to at most `max_bytes` along a valid UTF-8 character boundary.
#[must_use]
pub(in crate::dom) fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}
