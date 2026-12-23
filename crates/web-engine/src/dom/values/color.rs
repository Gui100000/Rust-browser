//! Pure-Rust CSS Color 4/5 and `currentColor` parsers.

/// Parsed CSS color value distinguishing concrete sRGB RGBA8 colors from `currentColor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::dom) enum CssColorValue {
    Rgba([u8; 4]),
    CurrentColor,
}

/// Returns `true` if `value` is the CSS `currentColor` keyword (ASCII case-insensitive).
#[must_use]
pub(in crate::dom) fn is_current_color(value: &str) -> bool {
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
pub(in crate::dom) fn parse_css_color_or_current(value: &str) -> Option<CssColorValue> {
    if is_current_color(value) {
        return Some(CssColorValue::CurrentColor);
    }
    parse_css_color(value).map(CssColorValue::Rgba)
}
