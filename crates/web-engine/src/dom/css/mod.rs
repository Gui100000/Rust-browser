mod declarations;
mod selector_index;
mod serialize;

use muskitty_css_parser::{Rule, Token, parse_a_blocks_contents, parse_stylesheet, tokenize};

use super::CssRule;
use super::media::{
    MAX_MEDIA_CSS_BYTES, MediaQueryContext, parse_stylesheet_rules_with_media, truncate_utf8,
};

pub(super) use self::declarations::{
    CurrentColorFlags, apply_css_declaration, apply_ua_defaults, split_important_value,
};
pub(super) use self::selector_index::{
    ParsedSelector, SelectorIndex, find_matching_bracket, find_matching_paren,
    split_combinator_parts, split_selector_list, unquote_attr_value,
};
use self::serialize::serialize_token;
pub(super) use self::serialize::{
    clamp_css_delimiter_nesting, declarations_to_pairs, serialize_component_values,
    serialize_selector_prelude,
};

/// Maximum nesting depth permitted when serializing nested CSS
/// [`muskitty_css_parser::ComponentValue`] trees.
pub const MAX_CSS_VALUE_NESTING_DEPTH: usize = 128;

/// Maximum serialized byte length emitted for a single CSS value or prelude (64 KiB).
pub const MAX_CSS_SERIALIZED_VALUE_BYTES: usize = 64 * 1024;

/// Maximum inline `style="..."` attribute byte length processed by CSS declaration parsing
/// (512 KiB).
pub const MAX_INLINE_STYLE_BYTES: usize = 512 * 1024;

/// Maximum delimiter (`(...)`, `[...]`, `{...}`) nesting depth passed into `muskitty-css-parser`.
///
/// `muskitty-css-parser` recurses natively on nested blocks and functions up to its internal
/// limit (200 levels), which can overflow the smaller default thread stack on Windows MSVC debug
/// builds during recursive parsing or `Drop`. Clamping nesting to 64 levels before parsing keeps
/// stack usage bounded across all platforms while preserving normal CSS stylesheets.
pub(super) const MAX_CSS_PARSER_NESTING_DEPTH: usize = 64;

/// Parses CSS stylesheet text into [`CssRule`] entries using `muskitty-css-parser`
/// (ignoring `/* ... */` comments and `@` rules).
#[must_use]
pub fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let css = clamp_css_delimiter_nesting(truncate_utf8(css, MAX_MEDIA_CSS_BYTES));
    let stylesheet = parse_stylesheet(&css);
    let mut rules = Vec::new();
    for rule in &stylesheet.rules {
        if let Rule::QualifiedRule(qr) = rule {
            let selector = serialize_selector_prelude(&qr.prelude);
            if selector.is_empty() {
                continue;
            }
            let declarations = declarations_to_pairs(&qr.declarations);
            if !declarations.is_empty() {
                rules.push(CssRule {
                    selector,
                    declarations,
                });
            }
        }
    }
    rules
}

/// Parses CSS stylesheet text into [`CssRule`] entries while evaluating `@media` blocks
/// against `media`.
///
/// Matching `@media` blocks participate in the returned rule list in exact CSS source order,
/// while non-matching `@media` blocks and unsupported `@`-rules are skipped.
#[must_use]
pub fn parse_stylesheet_for_media(css: &str, media: &MediaQueryContext) -> Vec<CssRule> {
    parse_stylesheet_rules_with_media(css, media)
}

/// Parses `prop: value; prop2: value2` declarations into lowercase property pairs using
/// `muskitty-css-parser`, preserving quoted strings, `data:` URLs, escapes, and `!important`.
#[must_use]
pub fn parse_css_declarations(decls: &str) -> Vec<(String, String)> {
    let decls = clamp_css_delimiter_nesting(truncate_utf8(decls, MAX_INLINE_STYLE_BYTES));
    let block = parse_a_blocks_contents(&decls);
    let mut out = Vec::new();
    for item in &block.rules {
        if let Rule::Declarations(list) = item {
            out.extend(declarations_to_pairs(list));
        }
    }
    out
}

/// Strips CSS `/* ... */` comments using `muskitty-css-parser`'s CSS Syntax Level 3 tokenizer
/// so comment-like sequences inside quoted strings and `url(...)` tokens are preserved verbatim.
#[allow(dead_code)]
pub(super) fn strip_css_comments(css: &str) -> String {
    let tokens = tokenize(css);
    let mut out = String::with_capacity(css.len());
    for token in &tokens {
        if !matches!(token, Token::Comment(_)) {
            serialize_token(token, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::split_important_value;

    #[test]
    fn split_important_value_handles_mixed_case_spaces_non_ascii_and_normal_values() {
        assert_eq!(split_important_value("red !important"), ("red", true));
        assert_eq!(split_important_value("red!important"), ("red", true));
        assert_eq!(
            split_important_value("  blue  !IMPORTANT  "),
            ("blue", true)
        );
        assert_eq!(
            split_important_value("1px solid #fff !   ImPoRtAnT"),
            ("1px solid #fff", true)
        );
        assert_eq!(
            split_important_value("\"café\" !IMPORTANT"),
            ("\"café\"", true)
        );
        assert_eq!(
            split_important_value("\"日本語 !important\" !  important "),
            ("\"日本語 !important\"", true)
        );
        assert_eq!(split_important_value("!important"), ("", true));
        assert_eq!(split_important_value("  !  IMPORTANT  "), ("", true));

        assert_eq!(split_important_value("red"), ("red", false));
        assert_eq!(split_important_value("  café  "), ("café", false));
        assert_eq!(split_important_value("important"), ("important", false));
        assert_eq!(split_important_value("unimportant"), ("unimportant", false));
        assert_eq!(
            split_important_value("red !important!"),
            ("red !important!", false)
        );
        assert_eq!(split_important_value(""), ("", false));
    }
}
