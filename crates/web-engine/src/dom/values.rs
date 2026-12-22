//! Pure-Rust panic-free CSS visual value parsers (colors, lengths, font weights, opacity, and
//! border/background shorthands).

use super::media_interaction::CssSafeAreaInsets;

/// Minimum allowed computed CSS `font-size` in logical pixels.
pub(super) const MIN_FONT_SIZE_PX: f32 = 1.0;

/// Maximum allowed computed CSS `font-size` in logical pixels.
pub(super) const MAX_FONT_SIZE_PX: f32 = 256.0;

/// Maximum allowed computed CSS `border-width` in logical pixels.
pub(super) const MAX_BORDER_WIDTH_PX: f32 = 128.0;

/// Maximum allowed computed CSS `border-radius` in logical pixels.
pub(super) const MAX_BORDER_RADIUS_PX: f32 = 512.0;

/// Parsed CSS color value distinguishing concrete sRGB RGBA8 colors from `currentColor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CssColorValue {
    Rgba([u8; 4]),
    CurrentColor,
}

/// Returns `true` if `value` is the CSS `currentColor` keyword (ASCII case-insensitive).
#[must_use]
pub(super) fn is_current_color(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("currentcolor")
}

/// Parses a CSS Color 4/5 value (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()`,
/// `hsl()`, `hsla()`, `hwb()`, `lab()`, `lch()`, `oklab()`, `oklch()`, `color()`, `transparent`,
/// or any of the 148 CSS named colors) into an `[r, g, b, a]` sRGB RGBA8 tuple without panicking.
#[must_use]
pub fn parse_css_color(value: &str) -> Option<[u8; 4]> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = match color::parse_color(trimmed) {
        Ok(c) => c,
        Err(_) => {
            let canonical = canonicalize_grey_alias(trimmed)?;
            color::parse_color(canonical).ok()?
        }
    };
    let srgb = parsed.to_alpha_color::<color::Srgb>();
    if !srgb.components.iter().all(|c| c.is_finite()) {
        return None;
    }
    let rgba8 = srgb.to_rgba8();
    Some([rgba8.r, rgba8.g, rgba8.b, rgba8.a])
}

/// Maps the 7 CSS Color 4 `*grey` spelling aliases omitted from `color 0.3.3`'s X11 table to
/// their canonical `*gray` names.
fn canonicalize_grey_alias(trimmed: &str) -> Option<&'static str> {
    if trimmed.eq_ignore_ascii_case("grey") {
        Some("gray")
    } else if trimmed.eq_ignore_ascii_case("darkgrey") {
        Some("darkgray")
    } else if trimmed.eq_ignore_ascii_case("darkslategrey") {
        Some("darkslategray")
    } else if trimmed.eq_ignore_ascii_case("dimgrey") {
        Some("dimgray")
    } else if trimmed.eq_ignore_ascii_case("lightgrey") {
        Some("lightgray")
    } else if trimmed.eq_ignore_ascii_case("lightslategrey") {
        Some("lightslategray")
    } else if trimmed.eq_ignore_ascii_case("slategrey") {
        Some("slategray")
    } else {
        None
    }
}

/// Parses a CSS color value or the `currentColor` keyword without panicking.
#[must_use]
pub(super) fn parse_css_color_or_current(value: &str) -> Option<CssColorValue> {
    if is_current_color(value) {
        return Some(CssColorValue::CurrentColor);
    }
    parse_css_color(value).map(CssColorValue::Rgba)
}

/// Parses a non-negative CSS length (`0`, `px`, `em`, `rem`, or `env(...)` with a valid
/// fallback length) into logical CSS pixels.
#[must_use]
pub fn parse_css_length_px(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<f32> {
    parse_css_length_px_with_env(value, parent_font_size_px, root_font_size_px, None)
}

/// Parses a non-negative CSS length (`0`, `px`, `em`, `rem`, or
/// `env(safe-area-inset-{top,right,bottom,left}[, <fallback>])`) into logical CSS pixels.
///
/// Rejects negative, non-finite, malformed, or unsupported `calc(...)` expressions cleanly.
#[must_use]
pub fn parse_css_length_px_with_env(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: Option<CssSafeAreaInsets>,
) -> Option<f32> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() >= 5 && trimmed[..4].eq_ignore_ascii_case("env(") && trimmed.ends_with(')') {
        return parse_env_length_px(
            &trimmed[4..trimmed.len() - 1],
            parent_font_size_px,
            root_font_size_px,
            safe_area_insets,
        );
    }
    parse_plain_css_length_px(trimmed, parent_font_size_px, root_font_size_px)
}

#[must_use]
fn parse_env_length_px(
    inner: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: Option<CssSafeAreaInsets>,
) -> Option<f32> {
    // Reject nested functions/parentheses (e.g. `calc()` or nested `env()`) fail-closed.
    if inner.contains('(') || inner.contains(')') {
        return None;
    }
    let (raw_name, fallback_px) = if let Some((name_part, rest)) = inner.split_once(',') {
        if rest.contains(',') {
            return None;
        }
        let fallback_trimmed = rest.trim();
        if fallback_trimmed.is_empty() {
            return None;
        }
        let px =
            parse_plain_css_length_px(fallback_trimmed, parent_font_size_px, root_font_size_px)?;
        (name_part.trim(), Some(px))
    } else {
        (inner.trim(), None)
    };

    if !is_valid_css_env_ident(raw_name) {
        return None;
    }

    let known_inset = safe_area_insets.and_then(|raw| {
        let insets = raw.sanitized();
        match raw_name {
            "safe-area-inset-top" => Some(insets.top_px),
            "safe-area-inset-right" => Some(insets.right_px),
            "safe-area-inset-bottom" => Some(insets.bottom_px),
            "safe-area-inset-left" => Some(insets.left_px),
            _ => None,
        }
    });

    known_inset.or(fallback_px)
}

#[must_use]
fn is_valid_css_env_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'-' || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[must_use]
fn parse_plain_css_length_px(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<f32> {
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "0" {
        return Some(0.0);
    }
    let px = if let Some(num) = trimmed.strip_suffix("rem") {
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n * root_font_size_px
    } else if let Some(num) = trimmed.strip_suffix("em") {
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n * parent_font_size_px
    } else {
        let num = trimmed.strip_suffix("px")?;
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n
    };

    px.is_finite().then_some(px)
}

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
pub(super) fn parse_border_width_px(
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
pub(super) fn parse_border_shorthand(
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
pub(super) fn parse_background_shorthand_color(value: &str) -> Option<CssColorValue> {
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
pub(super) fn split_css_value_tokens(value: &str) -> Vec<&str> {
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
