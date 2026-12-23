use muskitty_css_parser::{ComponentValue, Token};

use super::super::media_interaction::component_value_to_resolution_dppx;
use super::context::{MediaQueryContext, sanitize_root_font_size_px};

/// Comparison operator for CSS Media Queries Level 4 range syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

impl RangeOp {
    /// Evaluates `lhs <op> rhs` for finite CSS pixel lengths.
    #[must_use]
    fn compare(self, lhs: f32, rhs: f32) -> bool {
        self.compare_with_epsilon(lhs, rhs, 0.01)
    }

    /// Evaluates `lhs <op> rhs` for finite CSS resolution values (`dppx`).
    #[must_use]
    fn compare_resolution(self, lhs: f32, rhs: f32) -> bool {
        self.compare_with_epsilon(lhs, rhs, 0.005)
    }

    #[must_use]
    fn compare_with_epsilon(self, lhs: f32, rhs: f32, eq_epsilon: f32) -> bool {
        match self {
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Eq => (lhs - rhs).abs() < eq_epsilon,
        }
    }

    /// Returns `true` for `<` or `<=`.
    #[must_use]
    const fn is_less(self) -> bool {
        matches!(self, Self::Lt | Self::Le)
    }

    /// Returns `true` for `>` or `>=`.
    #[must_use]
    const fn is_greater(self) -> bool {
        matches!(self, Self::Gt | Self::Ge)
    }
}

#[derive(Debug, Clone)]
enum RangeAtom<'a> {
    Ident(&'a str),
    LengthPx(f32),
    ResolutionDppx(f32),
    Op(RangeOp),
}

/// Evaluates Media Queries Level 4 range expressions:
/// - `<feature> <op> <length>` (e.g., `(width >= 600px)`)
/// - `<length> <op> <feature>` (e.g., `(600px <= width)`)
/// - `<length1> <op1> <feature> <op2> <length2>` (e.g., `(400px <= width <= 800px)`)
#[must_use]
pub(super) fn evaluate_media_range_feature(
    values: &[ComponentValue],
    ctx: &MediaQueryContext,
) -> Option<bool> {
    let root_font = ctx.safe_root_font_size_px();
    let mut atoms: Vec<RangeAtom<'_>> = Vec::with_capacity(5);
    let mut i = 0usize;

    while i < values.len() {
        match &values[i] {
            ComponentValue::PreservedToken(Token::Whitespace | Token::Comment(_)) => {
                i += 1;
            }
            ComponentValue::PreservedToken(Token::Delim('<')) => {
                // `<=` must have `=` immediately following `<` with no whitespace.
                if matches!(
                    values.get(i + 1),
                    Some(ComponentValue::PreservedToken(Token::Delim('=')))
                ) {
                    atoms.push(RangeAtom::Op(RangeOp::Le));
                    i += 2;
                } else {
                    atoms.push(RangeAtom::Op(RangeOp::Lt));
                    i += 1;
                }
            }
            ComponentValue::PreservedToken(Token::Delim('>')) => {
                if matches!(
                    values.get(i + 1),
                    Some(ComponentValue::PreservedToken(Token::Delim('=')))
                ) {
                    atoms.push(RangeAtom::Op(RangeOp::Ge));
                    i += 2;
                } else {
                    atoms.push(RangeAtom::Op(RangeOp::Gt));
                    i += 1;
                }
            }
            ComponentValue::PreservedToken(Token::Delim('=')) => {
                atoms.push(RangeAtom::Op(RangeOp::Eq));
                i += 1;
            }
            ComponentValue::PreservedToken(Token::Ident(name)) => {
                atoms.push(RangeAtom::Ident(name.as_str()));
                i += 1;
            }
            other => {
                if let Some(px) = component_value_to_length_px(other, root_font) {
                    atoms.push(RangeAtom::LengthPx(px));
                } else {
                    let dppx = component_value_to_resolution_dppx(other)?;
                    atoms.push(RangeAtom::ResolutionDppx(dppx));
                }
                i += 1;
            }
        }
        if atoms.len() > 5 {
            return None;
        }
    }

    match atoms.as_slice() {
        [
            RangeAtom::Ident(name),
            RangeAtom::Op(op),
            RangeAtom::LengthPx(rhs),
        ] => {
            let lhs = range_feature_value_px(name, ctx)?;
            Some(op.compare(lhs, *rhs))
        }
        [
            RangeAtom::LengthPx(lhs),
            RangeAtom::Op(op),
            RangeAtom::Ident(name),
        ] => {
            let rhs = range_feature_value_px(name, ctx)?;
            Some(op.compare(*lhs, rhs))
        }
        [
            RangeAtom::LengthPx(lhs),
            RangeAtom::Op(op1),
            RangeAtom::Ident(name),
            RangeAtom::Op(op2),
            RangeAtom::LengthPx(rhs),
        ] => {
            // Media Queries Level 4 §3.2: both operators in a double-bounded range must point
            // in the same direction (both `<`/`<=` or both `>`/`>=`).
            let valid_direction =
                (op1.is_less() && op2.is_less()) || (op1.is_greater() && op2.is_greater());
            if !valid_direction {
                return None;
            }
            let mid = range_feature_value_px(name, ctx)?;
            Some(op1.compare(*lhs, mid) && op2.compare(mid, *rhs))
        }
        [
            RangeAtom::Ident(name),
            RangeAtom::Op(op),
            RangeAtom::ResolutionDppx(rhs),
        ] if name.eq_ignore_ascii_case("resolution") => {
            Some(op.compare_resolution(ctx.safe_scale_factor(), *rhs))
        }
        [
            RangeAtom::ResolutionDppx(lhs),
            RangeAtom::Op(op),
            RangeAtom::Ident(name),
        ] if name.eq_ignore_ascii_case("resolution") => {
            Some(op.compare_resolution(*lhs, ctx.safe_scale_factor()))
        }
        [
            RangeAtom::ResolutionDppx(lhs),
            RangeAtom::Op(op1),
            RangeAtom::Ident(name),
            RangeAtom::Op(op2),
            RangeAtom::ResolutionDppx(rhs),
        ] if name.eq_ignore_ascii_case("resolution") => {
            let valid_direction =
                (op1.is_less() && op2.is_less()) || (op1.is_greater() && op2.is_greater());
            if !valid_direction {
                return None;
            }
            let mid = ctx.safe_scale_factor();
            Some(op1.compare_resolution(*lhs, mid) && op2.compare_resolution(mid, *rhs))
        }
        _ => None,
    }
}

#[must_use]
fn range_feature_value_px(feature_name: &str, ctx: &MediaQueryContext) -> Option<f32> {
    if feature_name.eq_ignore_ascii_case("width") {
        Some(ctx.safe_width_px())
    } else if feature_name.eq_ignore_ascii_case("height") {
        Some(ctx.safe_height_px())
    } else {
        None
    }
}

/// Converts a CSS length component value (`px`, `em`, `rem`, or unitless `0`) to CSS pixels.
#[must_use]
pub(super) fn component_value_to_length_px(
    cv: &ComponentValue,
    root_font_size_px: f32,
) -> Option<f32> {
    match cv {
        ComponentValue::PreservedToken(Token::Dimension(num, unit)) => {
            let raw = num.value as f32;
            if !raw.is_finite() || raw < 0.0 {
                return None;
            }
            let multiplier = if unit.eq_ignore_ascii_case("px") {
                1.0_f32
            } else if unit.eq_ignore_ascii_case("rem") || unit.eq_ignore_ascii_case("em") {
                sanitize_root_font_size_px(root_font_size_px)
            } else {
                return None;
            };
            let px = raw * multiplier;
            px.is_finite().then_some(px)
        }
        ComponentValue::PreservedToken(Token::Number(num)) => {
            let raw = num.value as f32;
            (raw.is_finite() && raw == 0.0).then_some(0.0)
        }
        _ => None,
    }
}
