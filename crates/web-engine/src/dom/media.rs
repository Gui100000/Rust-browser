#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure-Rust CSS `@media` query parsing, bounded block extraction, and
//! responsive / WCAG 2.2 accessibility media-feature evaluation.
//!
//! All evaluation is 100% Pure Rust, iterative (zero unbounded recursion), and
//! fail-closed on unknown or malformed queries.

use serde::{Deserialize, Serialize};

use super::css::{parse_css_declarations, strip_css_comments};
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

    let cleaned = if query_list.contains("/*") {
        strip_css_comments(query_list)
    } else {
        query_list.to_owned()
    };
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        // Per CSS Media Queries Level 4, an empty `@media { ... }` prelude matches `all`.
        return true;
    }

    let clauses = split_top_level_commas(trimmed, MAX_MEDIA_QUERY_CLAUSES);
    for clause in clauses {
        if evaluate_single_media_query(clause, ctx) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaToken<'a> {
    Word(&'a str),
    Paren(&'a str),
}

/// Evaluates a single comma-delimited media query clause.
///
/// Uses three-valued inner evaluation (`Option<bool>`) so unknown features or malformed
/// syntax fail closed (`false`) even when preceded by `not`.
#[must_use]
fn evaluate_single_media_query(query: &str, ctx: &MediaQueryContext) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return false;
    }

    let Some(tokens) = tokenize_media_query(trimmed) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }

    let mut idx = 0usize;
    let mut negated = false;

    if let Some(MediaToken::Word(first)) = tokens.get(idx) {
        if first.eq_ignore_ascii_case("not") {
            negated = true;
            idx += 1;
        } else if first.eq_ignore_ascii_case("only") {
            idx += 1;
        }
    }

    if idx >= tokens.len() {
        return false;
    }

    let mut matched = true;

    if let Some(MediaToken::Word(media_type)) = tokens.get(idx) {
        let Some(type_match) = evaluate_media_type(media_type, ctx) else {
            return false;
        };
        matched &= type_match;
        idx += 1;

        if idx < tokens.len() {
            match tokens.get(idx) {
                Some(MediaToken::Word(kw)) if kw.eq_ignore_ascii_case("and") => {
                    idx += 1;
                    if idx >= tokens.len() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    let mut feature_count = 0usize;
    while idx < tokens.len() {
        if feature_count >= MAX_MEDIA_QUERY_CLAUSES {
            return false;
        }
        let Some(MediaToken::Paren(inner)) = tokens.get(idx) else {
            return false;
        };
        let Some(feature_match) = evaluate_media_feature(inner, ctx) else {
            return false;
        };
        matched &= feature_match;
        feature_count += 1;
        idx += 1;

        if idx < tokens.len() {
            match tokens.get(idx) {
                Some(MediaToken::Word(kw)) if kw.eq_ignore_ascii_case("and") => {
                    idx += 1;
                    if idx >= tokens.len() {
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

#[must_use]
fn evaluate_media_feature(inner: &str, ctx: &MediaQueryContext) -> Option<bool> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some((raw_name, raw_val)) = trimmed.split_once(':') {
        let name = raw_name.trim().to_ascii_lowercase();
        let val = raw_val.trim().to_ascii_lowercase();
        if name.is_empty() || val.is_empty() {
            return None;
        }

        let root_font = ctx.safe_root_font_size_px();
        match name.as_str() {
            "min-width" => {
                let threshold = parse_media_length_px(&val, root_font)?;
                Some(ctx.safe_width_px() >= threshold)
            }
            "max-width" => {
                let threshold = parse_media_length_px(&val, root_font)?;
                Some(ctx.safe_width_px() <= threshold)
            }
            "width" => {
                let target = parse_media_length_px(&val, root_font)?;
                Some((ctx.safe_width_px() - target).abs() < 0.01)
            }
            "min-height" => {
                let threshold = parse_media_length_px(&val, root_font)?;
                Some(ctx.safe_height_px() >= threshold)
            }
            "max-height" => {
                let threshold = parse_media_length_px(&val, root_font)?;
                Some(ctx.safe_height_px() <= threshold)
            }
            "height" => {
                let target = parse_media_length_px(&val, root_font)?;
                Some((ctx.safe_height_px() - target).abs() < 0.01)
            }
            "orientation" => match val.as_str() {
                "landscape" => Some(ctx.effective_orientation() == MediaOrientation::Landscape),
                "portrait" => Some(ctx.effective_orientation() == MediaOrientation::Portrait),
                _ => None,
            },
            "prefers-reduced-motion" => match val.as_str() {
                "reduce" => Some(ctx.prefers_reduced_motion == PreferredReducedMotion::Reduce),
                "no-preference" => {
                    Some(ctx.prefers_reduced_motion == PreferredReducedMotion::NoPreference)
                }
                _ => None,
            },
            "prefers-color-scheme" => match val.as_str() {
                "light" => Some(ctx.prefers_color_scheme == PreferredColorScheme::Light),
                "dark" => Some(ctx.prefers_color_scheme == PreferredColorScheme::Dark),
                _ => None,
            },
            "prefers-contrast" => match val.as_str() {
                "more" => Some(ctx.prefers_contrast == PreferredContrast::More),
                "less" => Some(ctx.prefers_contrast == PreferredContrast::Less),
                "no-preference" => Some(ctx.prefers_contrast == PreferredContrast::NoPreference),
                _ => None,
            },
            _ => None,
        }
    } else {
        // Boolean media feature evaluation (e.g., `(prefers-reduced-motion)`).
        match trimmed.to_ascii_lowercase().as_str() {
            "prefers-reduced-motion" => {
                Some(ctx.prefers_reduced_motion == PreferredReducedMotion::Reduce)
            }
            "prefers-contrast" => Some(ctx.prefers_contrast != PreferredContrast::NoPreference),
            "prefers-color-scheme" | "orientation" => Some(true),
            "width" => Some(ctx.safe_width_px() > 0.0),
            "height" => Some(ctx.safe_height_px() > 0.0),
            _ => None,
        }
    }
}

/// Parses a non-negative CSS media length supporting `px`, `rem`, `em`, and unitless `0`.
#[must_use]
fn parse_media_length_px(raw: &str, root_font_size_px: f32) -> Option<f32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (num_str, multiplier) = if let Some(num) = trimmed.strip_suffix("px") {
        (num.trim(), 1.0_f32)
    } else if let Some(num) = trimmed.strip_suffix("rem") {
        (num.trim(), sanitize_root_font_size_px(root_font_size_px))
    } else if let Some(num) = trimmed.strip_suffix("em") {
        (num.trim(), sanitize_root_font_size_px(root_font_size_px))
    } else {
        let parsed = trimmed.parse::<f32>().ok()?;
        return (parsed.is_finite() && parsed == 0.0).then_some(0.0);
    };

    if num_str.is_empty() {
        return None;
    }
    let parsed = num_str.parse::<f32>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        return None;
    }
    let px = parsed * multiplier;
    px.is_finite().then_some(px)
}

#[must_use]
fn split_top_level_commas(input: &str, max_parts: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'(' {
            paren_depth = paren_depth.saturating_add(1);
        } else if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
        } else if b == b',' && paren_depth == 0 {
            if parts.len() >= max_parts {
                return parts;
            }
            parts.push(&input[start..i]);
            start = i + 1;
        }
    }

    if parts.len() < max_parts {
        parts.push(&input[start..]);
    }
    parts
}

#[must_use]
fn tokenize_media_query(query: &str) -> Option<Vec<MediaToken<'_>>> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            let content_start = i + 1;
            let mut depth = 1usize;
            let mut quote: Option<u8> = None;
            let mut escaped = false;
            i += 1;

            while i < bytes.len() && depth > 0 {
                let ch = bytes[i];
                if let Some(q) = quote {
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == q {
                        quote = None;
                    }
                } else if ch == b'"' || ch == b'\'' {
                    quote = Some(ch);
                } else if ch == b'(' {
                    depth = depth.saturating_add(1);
                    if depth > MAX_MEDIA_PAREN_DEPTH {
                        return None;
                    }
                } else if ch == b')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }

            if depth != 0 || i >= bytes.len() {
                return None;
            }
            tokens.push(MediaToken::Paren(&query[content_start..i]));
            i += 1;
        } else if b == b')' {
            return None;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'('
                && bytes[i] != b')'
            {
                i += 1;
            }
            tokens.push(MediaToken::Word(&query[start..i]));
        }

        if tokens.len() > MAX_MEDIA_QUERY_CLAUSES.saturating_mul(2).saturating_add(4) {
            return None;
        }
    }

    Some(tokens)
}

/// Iteratively parses CSS stylesheet rules while evaluating `@media` blocks against `media`.
///
/// Preserves exact CSS source order, supports bounded nested `@media` blocks up to
/// [`MAX_MEDIA_NESTING_DEPTH`], caps processed stylesheet bytes at [`MAX_MEDIA_CSS_BYTES`],
/// and skips non-matching `@media` blocks as well as other `@`-rules cleanly without panicking.
#[must_use]
pub(super) fn parse_stylesheet_rules_with_media(
    css: &str,
    media: &MediaQueryContext,
) -> Vec<CssRule> {
    let bounded = truncate_utf8(css, MAX_MEDIA_CSS_BYTES);
    let cleaned = strip_css_comments(bounded);

    let mut rules = Vec::new();
    let mut work_stack: Vec<(&str, usize)> = vec![(cleaned.as_str(), 0)];

    while let Some((slice, depth)) = work_stack.pop() {
        let bytes = slice.as_bytes();
        let mut i = 0usize;
        let mut stmt_start = 0usize;
        let mut quote: Option<u8> = None;
        let mut escaped = false;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }

            if b == b'"' || b == b'\'' {
                quote = Some(b);
                i += 1;
                continue;
            }

            if b == b';' {
                if slice[stmt_start..i].trim_start().starts_with('@') {
                    stmt_start = i + 1;
                }
                i += 1;
                continue;
            }

            if b == b'}' {
                // Recover cleanly from stray unmatched closing braces.
                stmt_start = i + 1;
                i += 1;
                continue;
            }

            if b == b'{' {
                let header = slice[stmt_start..i].trim();
                let (body, next_pos, closed) = find_matching_brace(slice, i + 1);

                if let Some(query_list) = parse_at_media_prelude(header) {
                    if next_pos < slice.len() {
                        work_stack.push((&slice[next_pos..], depth));
                    }
                    if closed
                        && depth < MAX_MEDIA_NESTING_DEPTH
                        && evaluate_media_query_list(query_list, media)
                    {
                        work_stack.push((body, depth + 1));
                    }
                    break;
                }

                if !header.is_empty() && !header.starts_with('@') {
                    let declarations = parse_css_declarations(body);
                    if !declarations.is_empty() && rules.len() < MAX_EXTRACTED_CSS_RULES {
                        rules.push(CssRule {
                            selector: header.to_owned(),
                            declarations,
                        });
                    }
                }

                i = next_pos;
                stmt_start = next_pos;
                continue;
            }

            i += 1;
        }
    }

    rules
}

/// Checks whether a block header is an `@media` rule and returns its query prelude.
#[must_use]
fn parse_at_media_prelude(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    if trimmed.len() < 6 {
        return None;
    }
    let (prefix, rest) = trimmed.split_at_checked(6)?;
    if !prefix.eq_ignore_ascii_case("@media") {
        return None;
    }
    match rest.as_bytes().first().copied() {
        None => Some(""),
        Some(b) if b.is_ascii_whitespace() || b == b'(' => Some(rest.trim()),
        _ => None,
    }
}

/// Scans from `body_start` (immediately after `{`) to find the matching `}`, respecting
/// nested `{ ... }` blocks and quoted string literals.
///
/// Returns `(body_slice, next_index_after_close, was_closed)`.
#[must_use]
fn find_matching_brace(slice: &str, body_start: usize) -> (&str, usize, bool) {
    let bytes = slice.as_bytes();
    let mut i = body_start;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'{' {
            depth = depth.saturating_add(1);
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return (&slice[body_start..i], i + 1, true);
            }
        }
        i += 1;
    }

    (&slice[body_start..], slice.len(), false)
}

/// Truncates `input` to at most `max_bytes` along a valid UTF-8 character boundary.
#[must_use]
fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}
