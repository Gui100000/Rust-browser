#![forbid(unsafe_code)]

//! Pure-Rust CSS `@media` query parsing, bounded block extraction, and
//! responsive / WCAG 2.2 accessibility media-feature evaluation backed by
//! `muskitty-css-parser`.
//!
//! Supports CSS Media Queries Level 3 (`min-width`, `max-width`, `orientation`,
//! `prefers-*`) and Level 4 range operators (`<`, `<=`, `>`, `>=`, `=`, including
//! double-bounded intervals such as `(400px <= width <= 800px)`).
//!
//! All evaluation is 100% Pure Rust, iterative (zero unbounded recursion), and
//! fail-closed on unknown or malformed queries.

use muskitty_css_parser::{
    BlockKind, ComponentValue, Rule, Token, parse_comma_separated_list_of_component_values,
    parse_stylesheet, tokenize,
};
use serde::{Deserialize, Serialize};

use super::css::{
    clamp_css_delimiter_nesting, declarations_to_pairs, serialize_component_values,
    serialize_selector_prelude,
};
use super::media_interaction::{
    AvailablePointers, CssSafeAreaInsets, DEFAULT_SCALE_FACTOR, HoverCapability, PointerCapability,
    component_value_to_resolution_dppx, evaluate_interaction_or_resolution_boolean,
    evaluate_interaction_or_resolution_feature,
};
use super::style::CssRule;

/// Maximum CSS stylesheet byte length processed by the `@media` extractor (1 MiB).
pub const MAX_MEDIA_CSS_BYTES: usize = 1024 * 1024;

/// Maximum nested `@media` block depth before deeper blocks are skipped.
pub const MAX_MEDIA_NESTING_DEPTH: usize = 16;

/// Maximum byte length of a single `@media` prelude query list.
pub const MAX_MEDIA_QUERY_LENGTH: usize = 4096;

/// Maximum comma-separated queries or `and`-joined feature terms evaluated per `@media` rule.
pub const MAX_MEDIA_QUERY_CLAUSES: usize = 64;

/// Default root font size in CSS pixels used to resolve `em` and `rem` media lengths.
pub const DEFAULT_ROOT_FONT_SIZE_PX: f32 = 16.0;

/// Maximum number of CSS rules emitted from a single stylesheet to bound memory usage.
const MAX_EXTRACTED_CSS_RULES: usize = 16_384;

/// Maximum parenthesis nesting depth permitted inside a media query prelude.
const MAX_MEDIA_PAREN_DEPTH: usize = 4;

/// Default desktop viewport width in CSS pixels.
const DEFAULT_DESKTOP_WIDTH_PX: f32 = 1280.0;

/// Default desktop viewport height in CSS pixels.
const DEFAULT_DESKTOP_HEIGHT_PX: f32 = 720.0;

/// User-preferred color scheme for the CSS `prefers-color-scheme` media feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreferredColorScheme {
    /// Light color scheme (`prefers-color-scheme: light`).
    #[default]
    Light,
    /// Dark color scheme (`prefers-color-scheme: dark`).
    Dark,
}

/// User-preferred contrast level for the CSS `prefers-contrast` media feature (WCAG 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreferredContrast {
    /// No contrast preference (`prefers-contrast: no-preference`).
    #[default]
    NoPreference,
    /// Increased contrast preference (`prefers-contrast: more`).
    More,
    /// Reduced contrast preference (`prefers-contrast: less`).
    Less,
}

/// User-preferred motion reduction for the CSS `prefers-reduced-motion` media feature (WCAG 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreferredReducedMotion {
    /// No reduced-motion preference (`prefers-reduced-motion: no-preference`).
    #[default]
    NoPreference,
    /// Reduced motion requested (`prefers-reduced-motion: reduce`).
    Reduce,
}

/// Viewport orientation for the CSS `orientation` media feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaOrientation {
    /// Viewport width is greater than or equal to height (`orientation: landscape`).
    #[default]
    Landscape,
    /// Viewport height is strictly greater than width (`orientation: portrait`).
    Portrait,
}

/// Viewport geometry and WCAG 2.2 user-preference context for evaluating CSS `@media` queries.
///
/// [`Default`] matches a standard desktop `1280x720` landscape screen viewport with
/// `prefers-color-scheme: light`, `prefers-reduced-motion: no-preference`, and
/// `prefers-contrast: no-preference`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaQueryContext {
    /// Viewport width in CSS pixels.
    pub viewport_width_px: f32,
    /// Viewport height in CSS pixels.
    pub viewport_height_px: f32,
    /// Optional explicit orientation override; when `None`, derived from viewport dimensions.
    pub orientation: Option<MediaOrientation>,
    /// Active user color-scheme preference (`prefers-color-scheme`).
    pub prefers_color_scheme: PreferredColorScheme,
    /// Active user reduced-motion preference (`prefers-reduced-motion`).
    pub prefers_reduced_motion: PreferredReducedMotion,
    /// Active user contrast preference (`prefers-contrast`).
    pub prefers_contrast: PreferredContrast,
    /// Root font size in CSS pixels used to resolve `em` and `rem` media lengths.
    pub root_font_size_px: f32,
    /// Whether the target rendering medium is `print` instead of `screen`.
    pub is_print: bool,
    /// Primary pointing device accuracy (`pointer`).
    #[serde(default)]
    pub primary_pointer: PointerCapability,
    /// All available pointing mechanisms (`any-pointer`).
    #[serde(default)]
    pub available_pointers: AvailablePointers,
    /// Primary input hover capability (`hover`).
    #[serde(default)]
    pub hover: HoverCapability,
    /// Whether any available input mechanism can hover (`any-hover`).
    #[serde(default)]
    pub any_hover: HoverCapability,
    /// Device pixel ratio (`scale_factor`, default `1.0`) for `resolution` media features.
    #[serde(default = "default_scale_factor")]
    pub scale_factor: f32,
    /// Logical safe-area insets for CSS `env(safe-area-inset-{top,right,bottom,left})`.
    #[serde(default)]
    pub safe_area_insets: CssSafeAreaInsets,
}

const fn default_scale_factor() -> f32 {
    DEFAULT_SCALE_FACTOR
}

impl Default for MediaQueryContext {
    fn default() -> Self {
        Self {
            viewport_width_px: DEFAULT_DESKTOP_WIDTH_PX,
            viewport_height_px: DEFAULT_DESKTOP_HEIGHT_PX,
            orientation: None,
            prefers_color_scheme: PreferredColorScheme::Light,
            prefers_reduced_motion: PreferredReducedMotion::NoPreference,
            prefers_contrast: PreferredContrast::NoPreference,
            root_font_size_px: DEFAULT_ROOT_FONT_SIZE_PX,
            is_print: false,
            primary_pointer: PointerCapability::Fine,
            available_pointers: AvailablePointers::desktop(),
            hover: HoverCapability::Hover,
            any_hover: HoverCapability::Hover,
            scale_factor: DEFAULT_SCALE_FACTOR,
            safe_area_insets: CssSafeAreaInsets {
                top_px: 0.0,
                right_px: 0.0,
                bottom_px: 0.0,
                left_px: 0.0,
            },
        }
    }
}

impl MediaQueryContext {
    /// Creates a new [`MediaQueryContext`] with the given viewport dimensions in CSS pixels.
    ///
    /// Non-finite or negative dimensions are safely clamped to `0.0`.
    #[must_use]
    pub fn new(viewport_width_px: f32, viewport_height_px: f32) -> Self {
        Self {
            viewport_width_px: sanitize_non_negative_px(viewport_width_px),
            viewport_height_px: sanitize_non_negative_px(viewport_height_px),
            ..Self::default()
        }
    }

    /// Creates a standard desktop (`1280x720` landscape) [`MediaQueryContext`].
    #[must_use]
    pub fn desktop() -> Self {
        Self::default()
    }

    /// Creates a standard tablet (`768x1024` portrait) [`MediaQueryContext`].
    #[must_use]
    pub fn tablet() -> Self {
        Self::new(768.0, 1024.0)
    }

    /// Creates a standard phone (`390x844` portrait) [`MediaQueryContext`].
    #[must_use]
    pub fn phone() -> Self {
        Self::new(390.0, 844.0)
    }

    /// Sets an explicit [`MediaOrientation`] override.
    #[must_use]
    pub const fn with_orientation(mut self, orientation: MediaOrientation) -> Self {
        self.orientation = Some(orientation);
        self
    }

    /// Sets the active [`PreferredColorScheme`].
    #[must_use]
    pub const fn with_color_scheme(mut self, scheme: PreferredColorScheme) -> Self {
        self.prefers_color_scheme = scheme;
        self
    }

    /// Sets the active [`PreferredReducedMotion`].
    #[must_use]
    pub const fn with_reduced_motion(mut self, motion: PreferredReducedMotion) -> Self {
        self.prefers_reduced_motion = motion;
        self
    }

    /// Sets the active [`PreferredContrast`].
    #[must_use]
    pub const fn with_contrast(mut self, contrast: PreferredContrast) -> Self {
        self.prefers_contrast = contrast;
        self
    }

    /// Sets the root font size in CSS pixels used for `em` and `rem` media length conversion.
    #[must_use]
    pub fn with_root_font_size_px(mut self, root_font_size_px: f32) -> Self {
        self.root_font_size_px = sanitize_root_font_size_px(root_font_size_px);
        self
    }

    /// Configures whether the target medium is `print` (`true`) or `screen` (`false`).
    #[must_use]
    pub const fn with_print(mut self, is_print: bool) -> Self {
        self.is_print = is_print;
        self
    }

    /// Returns the effective [`MediaOrientation`] (explicit override if set, otherwise derived
    /// from viewport dimensions per CSS Media Queries Level 4: `height > width` is `Portrait`,
    /// `width >= height` is `Landscape`).
    #[must_use]
    pub fn effective_orientation(&self) -> MediaOrientation {
        if let Some(explicit) = self.orientation {
            return explicit;
        }
        let width = sanitize_non_negative_px(self.viewport_width_px);
        let height = sanitize_non_negative_px(self.viewport_height_px);
        if height > width {
            MediaOrientation::Portrait
        } else {
            MediaOrientation::Landscape
        }
    }

    #[must_use]
    fn safe_width_px(&self) -> f32 {
        sanitize_non_negative_px(self.viewport_width_px)
    }

    #[must_use]
    fn safe_height_px(&self) -> f32 {
        sanitize_non_negative_px(self.viewport_height_px)
    }

    #[must_use]
    fn safe_root_font_size_px(&self) -> f32 {
        sanitize_root_font_size_px(self.root_font_size_px)
    }
}

#[must_use]
fn sanitize_non_negative_px(value: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

#[must_use]
fn sanitize_root_font_size_px(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        DEFAULT_ROOT_FONT_SIZE_PX
    }
}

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
fn evaluate_media_prelude_cvs(prelude: &[ComponentValue], ctx: &MediaQueryContext) -> bool {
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

/// Evaluates Media Queries Level 4 range expressions:
/// - `<feature> <op> <length>` (e.g., `(width >= 600px)`)
/// - `<length> <op> <feature>` (e.g., `(600px <= width)`)
/// - `<length1> <op1> <feature> <op2> <length2>` (e.g., `(400px <= width <= 800px)`)
#[must_use]
fn evaluate_media_range_feature(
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
fn component_value_to_length_px(cv: &ComponentValue, root_font_size_px: f32) -> Option<f32> {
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

/// Iteratively parses CSS stylesheet rules using `muskitty-css-parser` while evaluating
/// `@media` blocks against `media`.
///
/// Preserves exact CSS source order, supports bounded nested `@media` blocks up to
/// [`MAX_MEDIA_NESTING_DEPTH`], caps processed stylesheet bytes at [`MAX_MEDIA_CSS_BYTES`],
/// and skips non-matching `@media` blocks as well as other `@`-rules cleanly without panicking.
#[must_use]
pub(super) fn parse_stylesheet_rules_with_media(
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
pub(super) fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}
