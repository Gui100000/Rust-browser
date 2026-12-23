//! Pure-Rust CSS font-weight, opacity, border/background shorthands, and value tokenization.

use super::super::media_interaction::CssSafeAreaInsets;
use super::color::{CssColorValue, parse_css_color_or_current};
use super::length::parse_css_length_px_with_env;

/// Minimum allowed computed CSS `font-size` in logical pixels.
pub(in crate::dom) const MIN_FONT_SIZE_PX: f32 = 1.0;

/// Maximum allowed computed CSS `font-size` in logical pixels.
pub(in crate::dom) const MAX_FONT_SIZE_PX: f32 = 256.0;

/// Maximum allowed computed CSS `border-width` in logical pixels.
const MAX_BORDER_WIDTH_PX: f32 = 128.0;

/// Maximum allowed computed CSS `border-radius` in logical pixels.
pub(in crate::dom) const MAX_BORDER_RADIUS_PX: f32 = 512.0;

/// Parses a CSS `font-weight` value (`normal`, `bold`, `bolder`, `lighter`, or `100..=900`).
#[must_use]
pub fn parse_font_weight(value: &str, parent_weight: u16) -> Option<u16> {
    let trimmed = value.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "normal" => Some(400),
        "bold" => Some(700),
        "bolder" => Some(if parent_weight < 400 {
            400
        } else if parent_weight < 600 {
            700
        } else {
            900
        }),
        "lighter" => Some(if parent_weight > 700 {
            700
        } else if parent_weight > 500 {
            400
        } else {
            100
        }),
        _ => {
            let n = trimmed.parse::<f32>().ok()?;
            if !n.is_finite() || !(100.0..=900.0).contains(&n) {
                return None;
            }
            Some(n.round() as u16)
        }
    }
}

/// Parses a CSS `opacity` value (finite float or percentage) clamped to `0.0..=1.0`.
#[must_use]
pub fn parse_opacity(value: &str) -> Option<f32> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(pct) = trimmed.strip_suffix('%') {
        let v = pct.trim().parse::<f32>().ok()?;
        if !v.is_finite() {
            return None;
        }
        return Some((v / 100.0).clamp(0.0, 1.0));
    }
    let v = trimmed.parse::<f32>().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v.clamp(0.0, 1.0))
}

/// Parses a CSS `border-width` keyword (`thin`, `medium`, `thick`, `none`) or length.
pub(in crate::dom) fn parse_border_width_px(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: CssSafeAreaInsets,
) -> Option<f32> {
    let first = split_css_value_tokens(value).into_iter().next()?;
    let lower = first.to_ascii_lowercase();
    let raw = match lower.as_str() {
        "thin" => 1.0,
        "medium" => 3.0,
        "thick" => 5.0,
        "none" | "hidden" => 0.0,
        _ => parse_css_length_px_with_env(
            first,
            parent_font_size_px,
            root_font_size_px,
            Some(safe_area_insets),
        )?,
    };
    Some(raw.clamp(0.0, MAX_BORDER_WIDTH_PX))
}

/// Parses a CSS `border` shorthand (e.g. `2px solid #ff0000`, `1px solid currentColor`, `none`)
/// returning `(border_width, border_color, is_none)`.
pub(in crate::dom) fn parse_border_shorthand(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: CssSafeAreaInsets,
) -> (Option<f32>, Option<CssColorValue>, bool) {
    let mut width = None;
    let mut color = None;
    let mut saw_none = false;

    for token in split_css_value_tokens(value) {
        let lower = token.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "hidden") {
            saw_none = true;
            width = Some(0.0);
            continue;
        }
        if matches!(
            lower.as_str(),
            "solid" | "dashed" | "dotted" | "double" | "groove" | "ridge" | "inset" | "outset"
        ) {
            continue;
        }
        if width.is_none()
            && let Some(w) = parse_border_width_px(
                token,
                parent_font_size_px,
                root_font_size_px,
                safe_area_insets,
            )
        {
            width = Some(w);
            continue;
        }
        if color.is_none()
            && let Some(c) = parse_css_color_or_current(token)
        {
            color = Some(c);
        }
    }

    (width, color, saw_none)
}

/// Extracts a solid CSS color or `currentColor` from a `background` shorthand declaration
/// (ignoring gradients/urls).
pub(in crate::dom) fn parse_background_shorthand_color(value: &str) -> Option<CssColorValue> {
    for token in split_css_value_tokens(value) {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("linear-gradient(")
            || lower.starts_with("radial-gradient(")
            || lower.starts_with("conic-gradient(")
            || lower.starts_with("url(")
        {
            continue;
        }
        if let Some(color) = parse_css_color_or_current(token) {
            return Some(color);
        }
    }
    None
}

/// Splits a CSS property value into top-level whitespace-delimited tokens without breaking inside
/// parentheses (e.g., `rgb(255, 0, 128)` remains a single token).
pub(in crate::dom) fn split_css_value_tokens(value: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = value.as_bytes();
    let mut start: Option<usize> = None;
    let mut paren_depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth += 1;
            }
            b')' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            b if b.is_ascii_whitespace() && paren_depth == 0 => {
                if let Some(s) = start.take() {
                    tokens.push(&value[s..i]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(s) = start {
        tokens.push(&value[s..]);
    }
    tokens
}
