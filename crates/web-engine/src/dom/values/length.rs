//! Pure-Rust CSS length, percentage, and `env(safe-area-inset-*)` parsers.

use serde::{Deserialize, Serialize};

use super::super::media_interaction::CssSafeAreaInsets;
use super::calc::{CssCalcExpr, MAX_CALC_RESULT_PX, parse_css_calc_expr};

/// Pure-Rust CSS length representation preserving pixels, percentages, and bounded `calc()`
/// expressions for layout engines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CssLength {
    /// Fixed length in logical CSS pixels (`px`, `em`, `rem`, `0`, or resolved `env(...)`).
    Px(f32),
    /// Percentage length stored as CSS percent units (e.g. `50.0` for `50%`).
    Percent(f32),
    /// Validated, bounded CSS `calc(...)` expression evaluated against a percentage basis.
    Calc(CssCalcExpr),
}

impl CssLength {
    /// Returns the concrete pixel value if this length is [`CssLength::Px`].
    #[must_use]
    pub const fn as_px(&self) -> Option<f32> {
        match self {
            Self::Px(px) => Some(*px),
            Self::Percent(_) | Self::Calc(_) => None,
        }
    }

    /// Evaluates this length against `basis` (in logical CSS pixels).
    ///
    /// When `clamp_non_negative` is `true`, negative results are clamped to `0.0`.
    #[must_use]
    pub fn resolve(&self, basis: f32, clamp_non_negative: bool) -> f32 {
        let safe_basis = if basis.is_finite() { basis } else { 0.0 };
        let raw = match self {
            Self::Px(px) => *px,
            Self::Percent(pct) => (f64::from(*pct) * 0.01 * f64::from(safe_basis)) as f32,
            Self::Calc(expr) => expr.eval(safe_basis, clamp_non_negative),
        };
        if !raw.is_finite() {
            return 0.0;
        }
        if clamp_non_negative {
            raw.clamp(0.0, MAX_CALC_RESULT_PX)
        } else {
            raw.clamp(-MAX_CALC_RESULT_PX, MAX_CALC_RESULT_PX)
        }
    }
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
    if trimmed
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"env("))
        && trimmed.ends_with(')')
    {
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

/// Parses a CSS length value (`px`, `em`, `rem`, `0`, `%`, `env(...)`, or bounded `calc(...)`)
/// into a [`CssLength`], rejecting negative literal lengths/percentages unless `allow_negative`
/// is `true`.
#[must_use]
pub fn parse_css_length_with_env(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: Option<CssSafeAreaInsets>,
) -> Option<CssLength> {
    parse_css_length_inner(
        value,
        parent_font_size_px,
        root_font_size_px,
        safe_area_insets,
        false,
    )
}

/// Parses a signed CSS length value (allowing negative literals for `margin` and `top`/`right`/
/// `bottom`/`left` insets) into a [`CssLength`].
#[must_use]
pub fn parse_css_signed_length_with_env(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: Option<CssSafeAreaInsets>,
) -> Option<CssLength> {
    parse_css_length_inner(
        value,
        parent_font_size_px,
        root_font_size_px,
        safe_area_insets,
        true,
    )
}

#[must_use]
fn parse_css_length_inner(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    safe_area_insets: Option<CssSafeAreaInsets>,
    allow_negative: bool,
) -> Option<CssLength> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"calc("))
        && trimmed.ends_with(')')
    {
        return parse_css_calc_expr(
            trimmed,
            parent_font_size_px,
            root_font_size_px,
            safe_area_insets,
        )
        .map(CssLength::Calc);
    }
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        let pct = pct_str.trim().parse::<f32>().ok()?;
        if !pct.is_finite() || (!allow_negative && pct < 0.0) {
            return None;
        }
        return Some(CssLength::Percent(pct));
    }
    if allow_negative && let Some(rest) = trimmed.strip_prefix('-') {
        let px = parse_plain_css_length_px(rest, parent_font_size_px, root_font_size_px)?;
        return Some(CssLength::Px(-px));
    }
    parse_css_length_px_with_env(
        trimmed,
        parent_font_size_px,
        root_font_size_px,
        safe_area_insets,
    )
    .map(CssLength::Px)
}
