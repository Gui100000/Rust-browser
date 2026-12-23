//! Bounded Pure-Rust CSS `calc(...)` tokenizer, recursive-descent validator, and RPN evaluator.

use serde::{Deserialize, Serialize};

use super::super::media_interaction::CssSafeAreaInsets;

/// Maximum nesting depth allowed inside CSS `calc(...)` expressions to prevent stack exhaustion.
pub const MAX_CALC_NESTING_DEPTH: usize = 16;

/// Maximum number of tokens allowed inside a single CSS `calc(...)` expression.
pub const MAX_CALC_TOKENS: usize = 64;

/// Maximum finite magnitude (in logical CSS pixels) produced by `calc()` evaluation.
pub(super) const MAX_CALC_RESULT_PX: f32 = 1_000_000.0;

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
