use muskitty_css_parser::{
    BlockKind, ComponentValue, Token, parse_comma_separated_list_of_component_values, tokenize,
};

use super::super::css::{clamp_css_delimiter_nesting, serialize_component_values};
use super::super::media_interaction::{
    evaluate_interaction_or_resolution_boolean, evaluate_interaction_or_resolution_feature,
};
use super::context::{
    MediaOrientation, MediaQueryContext, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion,
};
use super::range::{component_value_to_length_px, evaluate_media_range_feature};
use super::{MAX_MEDIA_QUERY_CLAUSES, MAX_MEDIA_QUERY_LENGTH};

/// Maximum parenthesis nesting depth permitted inside a media query prelude.
const MAX_MEDIA_PAREN_DEPTH: usize = 4;

/// Evaluates a CSS `@media` query list (comma-separated OR semantics) against `ctx`.
///
/// Unknown media types, unsupported media features, malformed syntax, invalid units, and
/// oversized query strings fail closed (`false`).
#[must_use]
pub fn evaluate_media_query_list(query_list: &str, ctx: &MediaQueryContext) -> bool {
    if query_list.len() > MAX_MEDIA_QUERY_LENGTH {
        return false;
    }

    // Validate balanced parentheses and nesting depth on the token stream so malformed
    // queries such as `(min-width: 100px` or `min-width: 100px)` fail closed instead of
    // auto-closing at EOF.
    let raw_tokens = tokenize(query_list);
    if !validate_query_parens(&raw_tokens) {
        return false;
    }

    let has_non_trivia = raw_tokens
        .iter()
        .any(|t| !matches!(t, Token::Whitespace | Token::Comment(_)));
    if !has_non_trivia {
        // Per CSS Media Queries Level 4, an empty `@media { ... }` prelude matches `all`.
        return true;
    }

    let bounded_query = clamp_css_delimiter_nesting(query_list);
    let clauses = parse_comma_separated_list_of_component_values(&bounded_query);
    for clause in clauses.iter().take(MAX_MEDIA_QUERY_CLAUSES) {
        if evaluate_single_media_query_cvs(clause, ctx) {
            return true;
        }
    }
    false
}

/// Validates that parentheses in a tokenized media query are strictly balanced and do not
/// exceed [`MAX_MEDIA_PAREN_DEPTH`].
#[must_use]
fn validate_query_parens(tokens: &[Token]) -> bool {
    let mut depth = 0usize;
    for token in tokens {
        match token {
            Token::OpenParen | Token::Function(_) => {
                depth = depth.saturating_add(1);
                if depth > MAX_MEDIA_PAREN_DEPTH {
                    return false;
                }
            }
            Token::CloseParen => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    depth == 0
}

/// Evaluates a parsed `@media` prelude component-value list directly without re-serializing.
#[must_use]
pub(super) fn evaluate_media_prelude_cvs(
    prelude: &[ComponentValue],
    ctx: &MediaQueryContext,
) -> bool {
    let serialized = serialize_component_values(prelude);
    if serialized.len() > MAX_MEDIA_QUERY_LENGTH {
        return false;
    }
    if serialized.is_empty() {
        return true;
    }
    evaluate_media_query_list(&serialized, ctx)
}

/// Evaluates a single comma-delimited media query clause parsed as CSS component values.
///
/// Uses three-valued inner evaluation (`Option<bool>`) so unknown features or malformed
/// syntax fail closed (`false`) even when preceded by `not`.
#[must_use]
fn evaluate_single_media_query_cvs(clause: &[ComponentValue], ctx: &MediaQueryContext) -> bool {
    let items: Vec<&ComponentValue> = clause
        .iter()
        .filter(|cv| {
            !matches!(
                cv,
                ComponentValue::PreservedToken(Token::Whitespace | Token::Comment(_))
            )
        })
        .collect();

    if items.is_empty() {
        return false;
    }
    if items.len() > MAX_MEDIA_QUERY_CLAUSES.saturating_mul(2).saturating_add(4) {
        return false;
    }

    let mut idx = 0usize;
    let mut negated = false;

    if let Some(ComponentValue::PreservedToken(Token::Ident(first))) = items.get(idx) {
        if first.eq_ignore_ascii_case("not") {
            negated = true;
            idx += 1;
        } else if first.eq_ignore_ascii_case("only") {
            idx += 1;
        }
    }

    if idx >= items.len() {
        return false;
    }

    let mut matched = true;

    if let Some(ComponentValue::PreservedToken(Token::Ident(media_type))) = items.get(idx) {
        let Some(type_match) = evaluate_media_type(media_type, ctx) else {
            return false;
        };
        matched &= type_match;
        idx += 1;

        if idx < items.len() {
            match items.get(idx) {
                Some(ComponentValue::PreservedToken(Token::Ident(kw)))
                    if kw.eq_ignore_ascii_case("and") =>
                {
                    idx += 1;
                    if idx >= items.len() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    let mut feature_count = 0usize;
    while idx < items.len() {
        if feature_count >= MAX_MEDIA_QUERY_CLAUSES {
            return false;
        }
        let Some(ComponentValue::SimpleBlock(block)) = items.get(idx) else {
            return false;
        };
        if block.kind != BlockKind::Paren {
            return false;
        }
        let Some(feature_match) = evaluate_media_feature_block(&block.value, ctx) else {
            return false;
        };
        matched &= feature_match;
        feature_count += 1;
        idx += 1;

        if idx < items.len() {
            match items.get(idx) {
                Some(ComponentValue::PreservedToken(Token::Ident(kw)))
                    if kw.eq_ignore_ascii_case("and") =>
                {
                    idx += 1;
                    if idx >= items.len() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    if negated { !matched } else { matched }
}

#[must_use]
fn evaluate_media_type(media_type: &str, ctx: &MediaQueryContext) -> Option<bool> {
    if media_type.eq_ignore_ascii_case("all") {
        Some(true)
    } else if media_type.eq_ignore_ascii_case("screen") {
        Some(!ctx.is_print)
    } else if media_type.eq_ignore_ascii_case("print") {
        Some(ctx.is_print)
    } else {
        None
    }
}

/// Evaluates a parenthesized media feature expression (`(min-width: 600px)`, `(prefers-reduced-motion)`,
/// or Media Queries Level 4 ranges like `(width >= 600px)` and `(400px <= width <= 800px)`).
#[must_use]
fn evaluate_media_feature_block(
    values: &[ComponentValue],
    ctx: &MediaQueryContext,
) -> Option<bool> {
    let has_colon = values
        .iter()
        .any(|cv| matches!(cv, ComponentValue::PreservedToken(Token::Colon)));
    let has_range_delim = values.iter().any(|cv| {
        matches!(
            cv,
            ComponentValue::PreservedToken(Token::Delim('<' | '>' | '='))
        )
    });

    if has_colon && has_range_delim {
        return None;
    }

    if has_range_delim {
        return evaluate_media_range_feature(values, ctx);
    }

    let items: Vec<&ComponentValue> = values
        .iter()
        .filter(|cv| {
            !matches!(
                cv,
                ComponentValue::PreservedToken(Token::Whitespace | Token::Comment(_))
            )
        })
        .collect();

    if items.is_empty() {
        return None;
    }

    if has_colon {
        // Legacy `(feature: value)` form.
        if items.len() != 3 {
            return None;
        }
        let ComponentValue::PreservedToken(Token::Ident(raw_name)) = items[0] else {
            return None;
        };
        if !matches!(items[1], ComponentValue::PreservedToken(Token::Colon)) {
            return None;
        }
        let name = raw_name.to_ascii_lowercase();
        let root_font = ctx.safe_root_font_size_px();
        match name.as_str() {
            "min-width" => {
                let threshold = component_value_to_length_px(items[2], root_font)?;
                Some(ctx.safe_width_px() >= threshold)
            }
            "max-width" => {
                let threshold = component_value_to_length_px(items[2], root_font)?;
                Some(ctx.safe_width_px() <= threshold)
            }
            "width" => {
                let target = component_value_to_length_px(items[2], root_font)?;
                Some((ctx.safe_width_px() - target).abs() < 0.01)
            }
            "min-height" => {
                let threshold = component_value_to_length_px(items[2], root_font)?;
                Some(ctx.safe_height_px() >= threshold)
            }
            "max-height" => {
                let threshold = component_value_to_length_px(items[2], root_font)?;
                Some(ctx.safe_height_px() <= threshold)
            }
            "height" => {
                let target = component_value_to_length_px(items[2], root_font)?;
                Some((ctx.safe_height_px() - target).abs() < 0.01)
            }
            "orientation" => {
                let ComponentValue::PreservedToken(Token::Ident(val)) = items[2] else {
                    return None;
                };
                match val.to_ascii_lowercase().as_str() {
                    "landscape" => Some(ctx.effective_orientation() == MediaOrientation::Landscape),
                    "portrait" => Some(ctx.effective_orientation() == MediaOrientation::Portrait),
                    _ => None,
                }
            }
            "prefers-reduced-motion" => {
                let ComponentValue::PreservedToken(Token::Ident(val)) = items[2] else {
                    return None;
                };
                match val.to_ascii_lowercase().as_str() {
                    "reduce" => Some(ctx.prefers_reduced_motion == PreferredReducedMotion::Reduce),
                    "no-preference" => {
                        Some(ctx.prefers_reduced_motion == PreferredReducedMotion::NoPreference)
                    }
                    _ => None,
                }
            }
            "prefers-color-scheme" => {
                let ComponentValue::PreservedToken(Token::Ident(val)) = items[2] else {
                    return None;
                };
                match val.to_ascii_lowercase().as_str() {
                    "light" => Some(ctx.prefers_color_scheme == PreferredColorScheme::Light),
                    "dark" => Some(ctx.prefers_color_scheme == PreferredColorScheme::Dark),
                    _ => None,
                }
            }
            "prefers-contrast" => {
                let ComponentValue::PreservedToken(Token::Ident(val)) = items[2] else {
                    return None;
                };
                match val.to_ascii_lowercase().as_str() {
                    "more" => Some(ctx.prefers_contrast == PreferredContrast::More),
                    "less" => Some(ctx.prefers_contrast == PreferredContrast::Less),
                    "no-preference" => {
                        Some(ctx.prefers_contrast == PreferredContrast::NoPreference)
                    }
                    _ => None,
                }
            }
            other => evaluate_interaction_or_resolution_feature(other, items[2], ctx),
        }
    } else if items.len() == 1 {
        // Boolean media feature evaluation (e.g., `(prefers-reduced-motion)`).
        let ComponentValue::PreservedToken(Token::Ident(name)) = items[0] else {
            return None;
        };
        match name.to_ascii_lowercase().as_str() {
            "prefers-reduced-motion" => {
                Some(ctx.prefers_reduced_motion == PreferredReducedMotion::Reduce)
            }
            "prefers-contrast" => Some(ctx.prefers_contrast != PreferredContrast::NoPreference),
            "prefers-color-scheme" | "orientation" => Some(true),
            "width" => Some(ctx.safe_width_px() > 0.0),
            "height" => Some(ctx.safe_height_px() > 0.0),
            other => evaluate_interaction_or_resolution_boolean(other, ctx),
        }
    } else {
        None
    }
}
