//! Pure-Rust panic-free CSS visual value parsers (colors, lengths, `calc()`, font weights,
//! opacity, and border/background shorthands).

use serde::{Deserialize, Serialize};

use super::media_interaction::CssSafeAreaInsets;

/// Maximum nesting depth allowed inside CSS `calc(...)` expressions to prevent stack exhaustion.
pub const MAX_CALC_NESTING_DEPTH: usize = 16;

/// Maximum number of tokens allowed inside a single CSS `calc(...)` expression.
pub const MAX_CALC_TOKENS: usize = 64;

/// Maximum finite magnitude (in logical CSS pixels) produced by `calc()` evaluation.
const MAX_CALC_RESULT_PX: f32 = 1_000_000.0;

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

/// Compact, stack-evaluated RPN instruction inside a [`CssCalcExpr`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
enum CalcOp {
    Px(f32),
    Percent(f32),
    Number(f32),
    Add,
    Sub,
    Mul,
    Div,
}

/// Validated, bounded Pure-Rust representation of a CSS `calc(...)` expression.
///
/// Evaluated iteratively in RPN order so arbitrary valid expressions never recurse during layout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CssCalcExpr {
    ops: Vec<CalcOp>,
}

impl CssCalcExpr {
    /// Evaluates this `calc(...)` expression against `basis` (the percentage reference size in
    /// logical CSS pixels), returning a finite clamped result without panicking.
    #[must_use]
    pub fn eval(&self, basis: f32, clamp_non_negative: bool) -> f32 {
        let safe_basis = if basis.is_finite() {
            f64::from(basis)
        } else {
            0.0
        };
        let mut stack: Vec<f64> = Vec::with_capacity(self.ops.len().min(MAX_CALC_TOKENS));
        for &op in &self.ops {
            match op {
                CalcOp::Px(px) => stack.push(f64::from(px)),
                CalcOp::Percent(pct) => stack.push(f64::from(pct) * 0.01 * safe_basis),
                CalcOp::Number(n) => stack.push(f64::from(n)),
                CalcOp::Add => {
                    let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                        return 0.0;
                    };
                    stack.push(lhs + rhs);
                }
                CalcOp::Sub => {
                    let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                        return 0.0;
                    };
                    stack.push(lhs - rhs);
                }
                CalcOp::Mul => {
                    let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                        return 0.0;
                    };
                    stack.push(lhs * rhs);
                }
                CalcOp::Div => {
                    let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                        return 0.0;
                    };
                    if !rhs.is_finite() || rhs.abs() < 1e-6 {
                        return 0.0;
                    }
                    stack.push(lhs / rhs);
                }
            }
        }
        let Some(result) = stack.pop() else {
            return 0.0;
        };
        if !result.is_finite() {
            return 0.0;
        }
        let clamped = if clamp_non_negative {
            result.clamp(0.0, f64::from(MAX_CALC_RESULT_PX))
        } else {
            result.clamp(
                f64::from(-MAX_CALC_RESULT_PX),
                f64::from(MAX_CALC_RESULT_PX),
            )
        };
        clamped as f32
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq)]
enum CalcToken {
    Px(f32),
    Percent(f32),
    Number(f32),
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CalcUnit {
    Length,
    Number,
    Zero,
}

/// Parses a bounded CSS `calc(...)` expression into a [`CssCalcExpr`] without panicking.
///
/// Enforces [`MAX_CALC_NESTING_DEPTH`] and [`MAX_CALC_TOKENS`] to guard against DoS inputs,
/// validates CSS dimension rules, and rejects division by literal zero.
#[must_use]
pub fn parse_css_calc_expr(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
    _safe_area_insets: Option<CssSafeAreaInsets>,
) -> Option<CssCalcExpr> {
    let trimmed = value.trim();
    if !trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"calc("))
        || !trimmed.ends_with(')')
    {
        return None;
    }
    let inner = &trimmed[5..trimmed.len() - 1];
    let tokens = tokenize_calc_expr(inner, parent_font_size_px, root_font_size_px)?;
    if tokens.is_empty() {
        return None;
    }
    let mut parser = CalcParser {
        tokens: &tokens,
        pos: 0,
        ops: Vec::with_capacity(tokens.len()),
    };
    let unit = parser.parse_expr(0)?;
    if parser.pos != parser.tokens.len() || parser.ops.is_empty() {
        return None;
    }
    if matches!(unit, CalcUnit::Length | CalcUnit::Zero) {
        Some(CssCalcExpr { ops: parser.ops })
    } else {
        None
    }
}

fn tokenize_calc_expr(
    input: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<Vec<CalcToken>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_CALC_TOKENS {
            return None;
        }

        let prev_is_value = matches!(
            tokens.last(),
            Some(
                CalcToken::Px(_) | CalcToken::Percent(_) | CalcToken::Number(_) | CalcToken::RParen
            )
        );

        match bytes[i] {
            b'(' => {
                paren_depth += 1;
                if paren_depth > MAX_CALC_NESTING_DEPTH {
                    return None;
                }
                tokens.push(CalcToken::LParen);
                i += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    return None;
                }
                paren_depth -= 1;
                tokens.push(CalcToken::RParen);
                i += 1;
            }
            b'*' => {
                tokens.push(CalcToken::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(CalcToken::Slash);
                i += 1;
            }
            b'+' if prev_is_value => {
                tokens.push(CalcToken::Plus);
                i += 1;
            }
            b'-' if prev_is_value => {
                tokens.push(CalcToken::Minus);
                i += 1;
            }
            b'+' | b'-' => {
                // Unary sign: either before a parenthesized subexpression or a numeric literal.
                let next_non_ws = bytes
                    .get(i + 1)
                    .copied()
                    .filter(|b| b.is_ascii_digit() || *b == b'.');
                if next_non_ws.is_some() {
                    let (tok, next_i) =
                        scan_calc_number_or_dim(input, i, parent_font_size_px, root_font_size_px)?;
                    tokens.push(tok);
                    i = next_i;
                } else {
                    tokens.push(if bytes[i] == b'+' {
                        CalcToken::Plus
                    } else {
                        CalcToken::Minus
                    });
                    i += 1;
                }
            }
            b if b.is_ascii_digit() || b == b'.' => {
                let (tok, next_i) =
                    scan_calc_number_or_dim(input, i, parent_font_size_px, root_font_size_px)?;
                tokens.push(tok);
                i = next_i;
            }
            _ => {
                let rest = &input[i..];
                if rest
                    .as_bytes()
                    .get(..5)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"calc("))
                {
                    paren_depth += 1;
                    if paren_depth > MAX_CALC_NESTING_DEPTH {
                        return None;
                    }
                    tokens.push(CalcToken::LParen);
                    i += 5;
                } else {
                    return None;
                }
            }
        }
    }

    if paren_depth != 0 {
        return None;
    }
    Some(tokens)
}

fn scan_calc_number_or_dim(
    input: &str,
    start: usize,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<(CalcToken, usize)> {
    let bytes = input.as_bytes();
    let mut i = start;
    if matches!(bytes.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let num_start = i;
    let mut saw_digit = false;
    let mut saw_dot = false;
    while i < bytes.len() {
        match bytes[i] {
            b if b.is_ascii_digit() => {
                saw_digit = true;
                i += 1;
            }
            b'.' if !saw_dot => {
                saw_dot = true;
                i += 1;
            }
            _ => break,
        }
    }
    if !saw_digit || i == num_start {
        return None;
    }
    let num = input[start..i].parse::<f32>().ok()?;
    if !num.is_finite() {
        return None;
    }

    let unit_start = i;
    if bytes.get(i) == Some(&b'%') {
        return Some((CalcToken::Percent(num), i + 1));
    }
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    let unit = &input[unit_start..i];
    if unit.is_empty() {
        return Some((CalcToken::Number(num), i));
    }
    let px = if unit.eq_ignore_ascii_case("px") {
        num
    } else if unit.eq_ignore_ascii_case("em") {
        num * parent_font_size_px
    } else if unit.eq_ignore_ascii_case("rem") {
        num * root_font_size_px
    } else {
        return None;
    };
    if !px.is_finite() {
        return None;
    }
    Some((CalcToken::Px(px), i))
}

struct CalcParser<'a> {
    tokens: &'a [CalcToken],
    pos: usize,
    ops: Vec<CalcOp>,
}

impl CalcParser<'_> {
    fn peek(&self) -> Option<CalcToken> {
        self.tokens.get(self.pos).copied()
    }

    fn parse_expr(&mut self, depth: usize) -> Option<CalcUnit> {
        if depth > MAX_CALC_NESTING_DEPTH {
            return None;
        }
        let mut lhs = self.parse_term(depth)?;
        while let Some(tok) = self.peek() {
            let op = match tok {
                CalcToken::Plus => CalcOp::Add,
                CalcToken::Minus => CalcOp::Sub,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_term(depth)?;
            lhs = match (lhs, rhs) {
                (CalcUnit::Length, CalcUnit::Length | CalcUnit::Zero)
                | (CalcUnit::Zero, CalcUnit::Length) => CalcUnit::Length,
                (CalcUnit::Number, CalcUnit::Number | CalcUnit::Zero)
                | (CalcUnit::Zero, CalcUnit::Number) => CalcUnit::Number,
                (CalcUnit::Zero, CalcUnit::Zero) => CalcUnit::Zero,
                _ => return None,
            };
            self.ops.push(op);
        }
        Some(lhs)
    }

    fn parse_term(&mut self, depth: usize) -> Option<CalcUnit> {
        let mut lhs = self.parse_factor(depth)?;
        while let Some(tok) = self.peek() {
            match tok {
                CalcToken::Star => {
                    self.pos += 1;
                    let rhs = self.parse_factor(depth)?;
                    lhs = match (lhs, rhs) {
                        (CalcUnit::Length, CalcUnit::Number | CalcUnit::Zero)
                        | (CalcUnit::Number | CalcUnit::Zero, CalcUnit::Length) => CalcUnit::Length,
                        (CalcUnit::Number | CalcUnit::Zero, CalcUnit::Number | CalcUnit::Zero) => {
                            CalcUnit::Number
                        }
                        (CalcUnit::Length, CalcUnit::Length) => return None,
                    };
                    self.ops.push(CalcOp::Mul);
                }
                CalcToken::Slash => {
                    self.pos += 1;
                    let rhs = self.parse_factor(depth)?;
                    if matches!(rhs, CalcUnit::Length | CalcUnit::Zero) {
                        return None;
                    }
                    self.ops.push(CalcOp::Div);
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_factor(&mut self, depth: usize) -> Option<CalcUnit> {
        if depth > MAX_CALC_NESTING_DEPTH {
            return None;
        }
        let tok = self.peek()?;
        self.pos += 1;
        match tok {
            CalcToken::Px(px) => {
                self.ops.push(CalcOp::Px(px));
                Some(CalcUnit::Length)
            }
            CalcToken::Percent(pct) => {
                self.ops.push(CalcOp::Percent(pct));
                Some(CalcUnit::Length)
            }
            CalcToken::Number(n) => {
                self.ops.push(CalcOp::Number(n));
                if n == 0.0 {
                    Some(CalcUnit::Zero)
                } else {
                    Some(CalcUnit::Number)
                }
            }
            CalcToken::Plus => self.parse_factor(depth + 1),
            CalcToken::Minus => {
                self.ops.push(CalcOp::Number(0.0));
                let unit = self.parse_factor(depth + 1)?;
                self.ops.push(CalcOp::Sub);
                Some(unit)
            }
            CalcToken::LParen => {
                let unit = self.parse_expr(depth + 1)?;
                if self.peek() != Some(CalcToken::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(unit)
            }
            CalcToken::Star | CalcToken::Slash | CalcToken::RParen => None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom::{DomDocument, DomNodeData};

    #[test]
    fn parse_css_length_px_with_env_handles_multibyte_utf8_and_env_edge_cases_without_panicking() {
        for invalid in [
            "a😀",
            "😀",
            "ab😀",
            "abc😀",
            "env(😀)",
            "env()",
            "env(safe-area-inset-top, a😀)",
            "env(a😀, 12px)",
            "calc(a😀)",
        ] {
            assert_eq!(
                parse_css_length_px_with_env(invalid, 16.0, 16.0, None),
                None,
                "expected None for invalid CSS length {invalid:?}"
            );
            assert_eq!(
                parse_css_length_with_env(invalid, 16.0, 16.0, None),
                None,
                "expected None for invalid CssLength {invalid:?}"
            );
        }

        // Mixed-case ENV(...) resolves fallback cleanly when safe-area insets are absent.
        assert_eq!(
            parse_css_length_px_with_env("ENV(safe-area-inset-top, 12px)", 16.0, 16.0, None),
            Some(12.0)
        );
        // Mixed-case ENV(...) resolves concrete safe-area inset when provided.
        let insets = CssSafeAreaInsets {
            top_px: 24.0,
            right_px: 0.0,
            bottom_px: 0.0,
            left_px: 0.0,
        };
        assert_eq!(
            parse_css_length_px_with_env(
                "ENV(safe-area-inset-top, 12px)",
                16.0,
                16.0,
                Some(insets)
            ),
            Some(24.0)
        );
    }

    #[test]
    fn dom_parse_html_handles_multibyte_utf8_css_lengths_without_panicking() {
        let html = concat!(
            r#"<div id="mb" style="width: a😀; padding-top: env(😀); margin-left: env()">hello</div>"#,
            r#"<div id="env-inset" style="width: ENV(safe-area-inset-top, 12px)">inset</div>"#,
            r#"<div id="env-fallback" style="width: ENV(custom-unset-inset, 12px)">fallback</div>"#,
        );
        let doc = DomDocument::parse_html(html);

        let mb_div = doc
            .nodes
            .iter()
            .find(|node| {
                matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("mb"))
            })
            .expect("multibyte style div should be present");
        assert_eq!(mb_div.computed_style.width, None);
        assert_eq!(mb_div.computed_style.padding_top, None);

        let env_inset_div = doc
            .nodes
            .iter()
            .find(|node| {
                matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("env-inset"))
            })
            .expect("ENV inset style div should be present");
        assert_eq!(env_inset_div.computed_style.width, Some(CssLength::Px(0.0)));

        let env_fallback_div = doc
            .nodes
            .iter()
            .find(|node| {
                matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("env-fallback"))
            })
            .expect("ENV fallback style div should be present");
        assert_eq!(
            env_fallback_div.computed_style.width,
            Some(CssLength::Px(12.0))
        );
    }
}
