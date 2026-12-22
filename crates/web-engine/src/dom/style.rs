use serde::{Deserialize, Serialize};

use super::values::CssLength;

/// CSS `white-space` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssWhiteSpace {
    /// Collapse whitespace sequences and wrap lines normally (`normal`).
    #[default]
    Normal,
    /// Collapse whitespace sequences without wrapping lines (`nowrap`).
    Nowrap,
    /// Preserve whitespace and line breaks literally without wrapping (`pre`).
    Pre,
    /// Preserve whitespace and line breaks while allowing line wrapping (`pre-wrap`).
    PreWrap,
    /// Collapse horizontal spaces while preserving explicit line breaks (`pre-line`).
    PreLine,
    /// Preserve all whitespace and allow line breaks after any space (`break-spaces`).
    BreakSpaces,
}

impl CssWhiteSpace {
    /// Returns `true` if this `white-space` mode preserves leading/trailing spaces and indentation.
    #[must_use]
    pub const fn preserves_indentation(self) -> bool {
        matches!(self, Self::Pre | Self::PreWrap | Self::BreakSpaces)
    }

    /// Parses a CSS `white-space` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(Self::Normal),
            "nowrap" => Some(Self::Nowrap),
            "pre" => Some(Self::Pre),
            "pre-wrap" => Some(Self::PreWrap),
            "pre-line" => Some(Self::PreLine),
            "break-spaces" => Some(Self::BreakSpaces),
            _ => None,
        }
    }
}

/// CSS `display` computed value (subset relevant to layout & semantic visibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssDisplay {
    /// Block-level box (`block`, `list-item`, `table`, etc.).
    #[default]
    Block,
    /// Inline box (`inline`).
    Inline,
    /// Inline-level block container (`inline-block`).
    InlineBlock,
    /// Flexible box container (`flex`, `inline-flex`).
    Flex,
    /// CSS Grid container (`grid`, `inline-grid`).
    Grid,
    /// Element and subtree are omitted from layout and semantic trees (`none`).
    None,
}

impl CssDisplay {
    /// Parses a CSS `display` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "block" | "list-item" | "table" | "table-row" | "table-cell" => Some(Self::Block),
            "inline" => Some(Self::Inline),
            "inline-block" => Some(Self::InlineBlock),
            "flex" | "inline-flex" => Some(Self::Flex),
            "grid" | "inline-grid" => Some(Self::Grid),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// CSS `position` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssPosition {
    /// Normal document flow (`static`).
    #[default]
    Static,
    /// Positioned relative to normal flow (`relative`), establishing a containing block for
    /// absolutely positioned descendants.
    Relative,
    /// Removed from normal flow and positioned relative to nearest positioned ancestor (`absolute`).
    Absolute,
    /// Removed from normal flow and positioned relative to the viewport (`fixed`).
    Fixed,
    /// Hybrid relative/fixed positioning (`sticky`).
    Sticky,
}

impl CssPosition {
    /// Parses a CSS `position` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "static" => Some(Self::Static),
            "relative" => Some(Self::Relative),
            "absolute" => Some(Self::Absolute),
            "fixed" => Some(Self::Fixed),
            "sticky" => Some(Self::Sticky),
            _ => None,
        }
    }
}

/// CSS `text-align` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssTextAlign {
    /// Align inline content to the left/start edge (`left` or `start`).
    #[default]
    Left,
    /// Center inline content horizontally (`center`).
    Center,
    /// Align inline content to the right/end edge (`right` or `end`).
    Right,
}

impl CssTextAlign {
    /// Parses a CSS `text-align` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "left" | "start" => Some(Self::Left),
            "center" => Some(Self::Center),
            "right" | "end" => Some(Self::Right),
            _ => None,
        }
    }
}

/// CSS `grid-auto-flow` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssGridAutoFlow {
    /// Place items by filling each row in turn (`row`).
    #[default]
    Row,
    /// Place items by filling each column in turn (`column`).
    Column,
    /// Fill rows using dense packing (`row dense` or `dense`).
    RowDense,
    /// Fill columns using dense packing (`column dense`).
    ColumnDense,
}

impl CssGridAutoFlow {
    /// Parses a CSS `grid-auto-flow` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let mut is_column = false;
        let mut is_row = false;
        let mut is_dense = false;
        let mut count = 0usize;
        for token in value.split_ascii_whitespace() {
            count += 1;
            if token.eq_ignore_ascii_case("row") {
                if is_row || is_column {
                    return None;
                }
                is_row = true;
            } else if token.eq_ignore_ascii_case("column") {
                if is_row || is_column {
                    return None;
                }
                is_column = true;
            } else if token.eq_ignore_ascii_case("dense") {
                if is_dense {
                    return None;
                }
                is_dense = true;
            } else {
                return None;
            }
        }
        if count == 0 {
            return None;
        }
        Some(match (is_column, is_dense) {
            (false, false) => Self::Row,
            (true, false) => Self::Column,
            (false, true) => Self::RowDense,
            (true, true) => Self::ColumnDense,
        })
    }
}

/// Default CSS `font-weight` (`400` / `normal`).
pub const DEFAULT_FONT_WEIGHT: u16 = 400;

/// Default CSS `opacity` (`1.0` / fully opaque).
pub const DEFAULT_OPACITY: f32 = 1.0;

const fn default_font_weight() -> u16 {
    DEFAULT_FONT_WEIGHT
}

const fn default_opacity() -> f32 {
    DEFAULT_OPACITY
}

/// Compact visual paint properties extracted from [`ComputedStyle`] for vector/software rendering.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NodeVisualStyle {
    /// Computed foreground text color (`RGBA8`), if specified or inherited.
    #[serde(default)]
    pub color: Option<[u8; 4]>,
    /// Computed element background fill color (`RGBA8`), if specified.
    #[serde(default)]
    pub background_color: Option<[u8; 4]>,
    /// Computed element border stroke color (`RGBA8`), if specified.
    #[serde(default)]
    pub border_color: Option<[u8; 4]>,
    /// Computed border stroke width in logical CSS pixels (`0.0..=128.0`).
    #[serde(default)]
    pub border_width: f32,
    /// Computed border corner radius in logical CSS pixels (`0.0..=512.0`).
    #[serde(default)]
    pub border_radius: f32,
    /// Computed font size in logical CSS pixels (`1.0..=256.0`), if specified or inherited.
    #[serde(default)]
    pub font_size: Option<f32>,
    /// Computed font weight (`100..=900`, e.g., `400` normal / `700` bold).
    #[serde(default = "default_font_weight")]
    pub font_weight: u16,
    /// Computed horizontal text alignment.
    #[serde(default)]
    pub text_align: CssTextAlign,
    /// Computed element opacity multiplier (`0.0..=1.0`).
    #[serde(default = "default_opacity")]
    pub opacity: f32,
    /// Computed uniform inner padding in logical CSS pixels (`0.0..=512.0`).
    #[serde(default)]
    pub padding: f32,
    /// Whether this node was classified during extraction as a composed mixed-inline text block
    /// whose phrasing inline descendants should be suppressed during vector rendering.
    #[serde(default)]
    pub composed_inline_block: bool,
}

impl Default for NodeVisualStyle {
    fn default() -> Self {
        Self {
            color: None,
            background_color: None,
            border_color: None,
            border_width: 0.0,
            border_radius: 0.0,
            font_size: None,
            font_weight: DEFAULT_FONT_WEIGHT,
            text_align: CssTextAlign::Left,
            opacity: DEFAULT_OPACITY,
            padding: 0.0,
            composed_inline_block: false,
        }
    }
}

impl NodeVisualStyle {
    /// Returns `true` when CSS explicitly sets a background fill or border on this node.
    #[must_use]
    pub fn has_explicit_box_paint(&self) -> bool {
        self.background_color.is_some()
            || self.border_color.is_some()
            || (self.border_width.is_finite() && self.border_width > 0.0)
    }
}

/// Computed CSS properties for a DOM element.
///
/// Populated during stylesheet cascade via [`super::DomDocument::parse_html`] (using default
/// desktop [`super::MediaQueryContext`]) or explicitly via
/// [`super::DomDocument::parse_html_with_media`] / [`super::DomDocument::compute_styles_with_media`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputedStyle {
    /// Computed `display` box mode.
    pub display: CssDisplay,
    /// Whether `visibility: hidden` or `visibility: collapse` is active.
    pub visibility_hidden: bool,
    /// Computed `white-space` handling mode (inherited).
    pub white_space: CssWhiteSpace,
    /// Computed `font-family` stack, if specified or inherited.
    pub font_family: Option<String>,
    /// Explicit computed `width` in CSS pixels, if specified.
    pub width_px: Option<f32>,
    /// Explicit computed `height` in CSS pixels, if specified.
    pub height_px: Option<f32>,
    /// `true` for row flex direction; `false` for column flex direction.
    pub flex_direction_row: bool,
    /// Uniform computed `padding` in CSS pixels.
    pub padding_px: f32,
    /// Uniform computed `margin` in CSS pixels.
    pub margin_px: f32,
    /// Computed foreground text `color` (`RGBA8`), inherited down the DOM tree.
    #[serde(default)]
    pub color: Option<[u8; 4]>,
    /// Computed `background-color` (`RGBA8`), not inherited.
    #[serde(default)]
    pub background_color: Option<[u8; 4]>,
    /// Computed `border-color` (`RGBA8`), not inherited.
    #[serde(default)]
    pub border_color: Option<[u8; 4]>,
    /// Computed `border-width` in logical CSS pixels (clamped to `0.0..=128.0`).
    #[serde(default)]
    pub border_width: f32,
    /// Computed `border-radius` in logical CSS pixels (clamped to `0.0..=512.0`).
    #[serde(default)]
    pub border_radius: f32,
    /// Computed `font-size` in logical CSS pixels (clamped to `1.0..=256.0`), inherited.
    #[serde(default)]
    pub font_size: Option<f32>,
    /// Computed `font-weight` (`100..=900`, default `400`), inherited.
    #[serde(default = "default_font_weight")]
    pub font_weight: u16,
    /// Computed `text-align` (`Left`, `Center`, `Right`), inherited.
    #[serde(default)]
    pub text_align: CssTextAlign,
    /// Computed `opacity` (`0.0..=1.0`, default `1.0`), not inherited.
    #[serde(default = "default_opacity")]
    pub opacity: f32,
    /// Computed CSS `position` mode (`static` by default), not inherited.
    #[serde(default)]
    pub position: CssPosition,
    /// Explicit CSS `top` inset offset in logical pixels, if specified.
    #[serde(default)]
    pub top_px: Option<f32>,
    /// Explicit CSS `right` inset offset in logical pixels, if specified.
    #[serde(default)]
    pub right_px: Option<f32>,
    /// Explicit CSS `bottom` inset offset in logical pixels, if specified.
    #[serde(default)]
    pub bottom_px: Option<f32>,
    /// Explicit CSS `left` inset offset in logical pixels, if specified.
    #[serde(default)]
    pub left_px: Option<f32>,
    /// Computed `gap` shorthand fallback in logical pixels (for flex/grid containers).
    #[serde(default)]
    pub gap_px: f32,
    /// Explicit computed `row-gap` in logical pixels, if specified.
    #[serde(default)]
    pub row_gap_px: Option<f32>,
    /// Explicit computed `column-gap` in logical pixels, if specified.
    #[serde(default)]
    pub column_gap_px: Option<f32>,
    /// Raw computed `grid-template-columns` value, if specified.
    #[serde(default)]
    pub grid_template_columns: Option<String>,
    /// Raw computed `grid-template-rows` value, if specified.
    #[serde(default)]
    pub grid_template_rows: Option<String>,
    /// Raw computed `grid-column` placement value, if specified.
    #[serde(default)]
    pub grid_column: Option<String>,
    /// Raw computed `grid-row` placement value, if specified.
    #[serde(default)]
    pub grid_row: Option<String>,
    /// Raw computed `grid-area` placement shorthand value, if specified.
    #[serde(default)]
    pub grid_area: Option<String>,
    /// Computed `grid-auto-flow` value, if specified.
    #[serde(default)]
    pub grid_auto_flow: Option<CssGridAutoFlow>,
    /// Computed `width` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub width: Option<CssLength>,
    /// Computed `height` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub height: Option<CssLength>,
    /// Computed `top` inset preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub top: Option<CssLength>,
    /// Computed `right` inset preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub right: Option<CssLength>,
    /// Computed `bottom` inset preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub bottom: Option<CssLength>,
    /// Computed `left` inset preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub left: Option<CssLength>,
    /// Computed `row-gap` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub row_gap: Option<CssLength>,
    /// Computed `column-gap` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub column_gap: Option<CssLength>,
    /// Computed `padding-top` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub padding_top: Option<CssLength>,
    /// Computed `padding-right` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub padding_right: Option<CssLength>,
    /// Computed `padding-bottom` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub padding_bottom: Option<CssLength>,
    /// Computed `padding-left` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub padding_left: Option<CssLength>,
    /// Computed `margin-top` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub margin_top: Option<CssLength>,
    /// Computed `margin-right` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub margin_right: Option<CssLength>,
    /// Computed `margin-bottom` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub margin_bottom: Option<CssLength>,
    /// Computed `margin-left` preserving pixels, percentages, and `calc()` expressions.
    #[serde(default)]
    pub margin_left: Option<CssLength>,
    /// Explicit computed `padding-top` in logical pixels, overriding `padding_px` when set.
    #[serde(default)]
    pub padding_top_px: Option<f32>,
    /// Explicit computed `padding-right` in logical pixels, overriding `padding_px` when set.
    #[serde(default)]
    pub padding_right_px: Option<f32>,
    /// Explicit computed `padding-bottom` in logical pixels, overriding `padding_px` when set.
    #[serde(default)]
    pub padding_bottom_px: Option<f32>,
    /// Explicit computed `padding-left` in logical pixels, overriding `padding_px` when set.
    #[serde(default)]
    pub padding_left_px: Option<f32>,
    /// Explicit computed `margin-top` in logical pixels, overriding `margin_px` when set.
    #[serde(default)]
    pub margin_top_px: Option<f32>,
    /// Explicit computed `margin-right` in logical pixels, overriding `margin_px` when set.
    #[serde(default)]
    pub margin_right_px: Option<f32>,
    /// Explicit computed `margin-bottom` in logical pixels, overriding `margin_px` when set.
    #[serde(default)]
    pub margin_bottom_px: Option<f32>,
    /// Explicit computed `margin-left` in logical pixels, overriding `margin_px` when set.
    #[serde(default)]
    pub margin_left_px: Option<f32>,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: CssDisplay::Block,
            visibility_hidden: false,
            white_space: CssWhiteSpace::Normal,
            font_family: None,
            width_px: None,
            height_px: None,
            flex_direction_row: true,
            padding_px: 0.0,
            margin_px: 0.0,
            color: None,
            background_color: None,
            border_color: None,
            border_width: 0.0,
            border_radius: 0.0,
            font_size: None,
            font_weight: DEFAULT_FONT_WEIGHT,
            text_align: CssTextAlign::Left,
            opacity: DEFAULT_OPACITY,
            position: CssPosition::Static,
            top_px: None,
            right_px: None,
            bottom_px: None,
            left_px: None,
            gap_px: 0.0,
            row_gap_px: None,
            column_gap_px: None,
            grid_template_columns: None,
            grid_template_rows: None,
            grid_column: None,
            grid_row: None,
            grid_area: None,
            grid_auto_flow: None,
            width: None,
            height: None,
            top: None,
            right: None,
            bottom: None,
            left: None,
            row_gap: None,
            column_gap: None,
            padding_top: None,
            padding_right: None,
            padding_bottom: None,
            padding_left: None,
            margin_top: None,
            margin_right: None,
            margin_bottom: None,
            margin_left: None,
            padding_top_px: None,
            padding_right_px: None,
            padding_bottom_px: None,
            padding_left_px: None,
            margin_top_px: None,
            margin_right_px: None,
            margin_bottom_px: None,
            margin_left_px: None,
        }
    }
}

impl ComputedStyle {
    /// Returns effective `(top, right, bottom, left)` padding in logical CSS pixels.
    #[must_use]
    pub fn effective_padding_sides(&self) -> (f32, f32, f32, f32) {
        let base = if self.padding_px.is_finite() && self.padding_px > 0.0 {
            self.padding_px
        } else {
            0.0
        };
        let pick = |opt: Option<f32>| opt.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(base);
        (
            pick(self.padding_top_px),
            pick(self.padding_right_px),
            pick(self.padding_bottom_px),
            pick(self.padding_left_px),
        )
    }

    /// Returns effective `(top, right, bottom, left)` margin in logical CSS pixels.
    #[must_use]
    pub fn effective_margin_sides(&self) -> (f32, f32, f32, f32) {
        let base = if self.margin_px.is_finite() && self.margin_px > 0.0 {
            self.margin_px
        } else {
            0.0
        };
        let pick = |opt: Option<f32>| opt.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(base);
        (
            pick(self.margin_top_px),
            pick(self.margin_right_px),
            pick(self.margin_bottom_px),
            pick(self.margin_left_px),
        )
    }

    /// Returns the effective `row-gap` in logical CSS pixels (clamped non-negative).
    #[must_use]
    pub fn effective_row_gap(&self) -> f32 {
        let base = if self.gap_px.is_finite() && self.gap_px > 0.0 {
            self.gap_px
        } else {
            0.0
        };
        self.row_gap_px
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(base)
    }

    /// Returns the effective `column-gap` in logical CSS pixels (clamped non-negative).
    #[must_use]
    pub fn effective_column_gap(&self) -> f32 {
        let base = if self.gap_px.is_finite() && self.gap_px > 0.0 {
            self.gap_px
        } else {
            0.0
        };
        self.column_gap_px
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(base)
    }

    /// Returns the effective `width` as a [`CssLength`] (preferring `width`, falling back to
    /// `width_px`).
    #[must_use]
    pub fn effective_width(&self) -> Option<CssLength> {
        self.width.clone().or_else(|| {
            self.width_px
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(CssLength::Px)
        })
    }

    /// Returns the effective `height` as a [`CssLength`] (preferring `height`, falling back to
    /// `height_px`).
    #[must_use]
    pub fn effective_height(&self) -> Option<CssLength> {
        self.height.clone().or_else(|| {
            self.height_px
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(CssLength::Px)
        })
    }

    /// Returns effective `(top, right, bottom, left)` insets as optional [`CssLength`] values.
    #[must_use]
    pub fn effective_inset_lengths(
        &self,
    ) -> (
        Option<CssLength>,
        Option<CssLength>,
        Option<CssLength>,
        Option<CssLength>,
    ) {
        let pick = |len: &Option<CssLength>, px: Option<f32>| {
            len.clone()
                .or_else(|| px.filter(|v| v.is_finite()).map(CssLength::Px))
        };
        (
            pick(&self.top, self.top_px),
            pick(&self.right, self.right_px),
            pick(&self.bottom, self.bottom_px),
            pick(&self.left, self.left_px),
        )
    }

    /// Returns effective `(top, right, bottom, left)` padding as [`CssLength`] values.
    #[must_use]
    pub fn effective_padding_lengths(&self) -> (CssLength, CssLength, CssLength, CssLength) {
        let (pt, pr, pb, pl) = self.effective_padding_sides();
        (
            self.padding_top.clone().unwrap_or(CssLength::Px(pt)),
            self.padding_right.clone().unwrap_or(CssLength::Px(pr)),
            self.padding_bottom.clone().unwrap_or(CssLength::Px(pb)),
            self.padding_left.clone().unwrap_or(CssLength::Px(pl)),
        )
    }

    /// Returns effective `(top, right, bottom, left)` margin as [`CssLength`] values.
    #[must_use]
    pub fn effective_margin_lengths(&self) -> (CssLength, CssLength, CssLength, CssLength) {
        let (mt, mr, mb, ml) = self.effective_margin_sides();
        (
            self.margin_top.clone().unwrap_or(CssLength::Px(mt)),
            self.margin_right.clone().unwrap_or(CssLength::Px(mr)),
            self.margin_bottom.clone().unwrap_or(CssLength::Px(mb)),
            self.margin_left.clone().unwrap_or(CssLength::Px(ml)),
        )
    }

    /// Returns the effective `row-gap` as a [`CssLength`].
    #[must_use]
    pub fn effective_row_gap_length(&self) -> CssLength {
        self.row_gap
            .clone()
            .unwrap_or_else(|| CssLength::Px(self.effective_row_gap()))
    }

    /// Returns the effective `column-gap` as a [`CssLength`].
    #[must_use]
    pub fn effective_column_gap_length(&self) -> CssLength {
        self.column_gap
            .clone()
            .unwrap_or_else(|| CssLength::Px(self.effective_column_gap()))
    }

    /// Extracts the lightweight [`NodeVisualStyle`] snapshot used by screenshot renderers.
    #[must_use]
    pub const fn visual_style(&self) -> NodeVisualStyle {
        NodeVisualStyle {
            color: self.color,
            background_color: self.background_color,
            border_color: self.border_color,
            border_width: self.border_width,
            border_radius: self.border_radius,
            font_size: self.font_size,
            font_weight: self.font_weight,
            text_align: self.text_align,
            opacity: self.opacity,
            padding: self.padding_px,
            composed_inline_block: false,
        }
    }
    /// Returns `true` when `font-family` indicates a monospace/code font.
    #[must_use]
    pub fn is_monospace(&self) -> bool {
        let Some(ref fam) = self.font_family else {
            return false;
        };
        let lower = fam.to_ascii_lowercase();
        const MONOSPACE_HINTS: &[&str] = &[
            "monospace",
            "ui-monospace",
            "fira code",
            "firacode",
            "jetbrains mono",
            "consolas",
            "menlo",
            "monaco",
            "courier",
            "sfmono",
            "sf mono",
            "source code pro",
            "roboto mono",
            "ubuntu mono",
            "cascadia",
            "inconsolata",
            "dejavu sans mono",
            "liberation mono",
            "hack",
        ];
        MONOSPACE_HINTS.iter().any(|hint| lower.contains(hint))
    }

    /// Returns `true` if this element is hidden via `display: none` or `visibility: hidden`.
    #[must_use]
    pub const fn is_hidden(&self) -> bool {
        matches!(self.display, CssDisplay::None) || self.visibility_hidden
    }

    /// Constructs a child [`ComputedStyle`] inheriting only the 7 inherited CSS properties
    /// (`visibility_hidden`, `white_space`, `font_family`, `color`, `font_size`, `font_weight`,
    /// `text_align`), leaving all 27 non-inherited fields at their defaults.
    #[must_use]
    #[allow(dead_code)]
    pub(super) fn inherit_from(&self) -> Self {
        InheritedStyle::from_computed(self).into_computed()
    }
}

/// Lightweight subset of [`ComputedStyle`] containing only the 7 inherited CSS properties
/// pushed onto the style-cascade traversal stack instead of cloning all 34 fields.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct InheritedStyle {
    pub(super) visibility_hidden: bool,
    pub(super) white_space: CssWhiteSpace,
    pub(super) font_family: Option<String>,
    pub(super) color: Option<[u8; 4]>,
    pub(super) font_size: Option<f32>,
    pub(super) font_weight: u16,
    pub(super) text_align: CssTextAlign,
}

impl InheritedStyle {
    #[must_use]
    pub(super) fn from_computed(style: &ComputedStyle) -> Self {
        Self {
            visibility_hidden: style.visibility_hidden,
            white_space: style.white_space,
            font_family: style.font_family.clone(),
            color: style.color,
            font_size: style.font_size,
            font_weight: style.font_weight,
            text_align: style.text_align,
        }
    }

    #[must_use]
    pub(super) fn into_computed(self) -> ComputedStyle {
        ComputedStyle {
            display: CssDisplay::Block,
            visibility_hidden: self.visibility_hidden,
            white_space: self.white_space,
            font_family: self.font_family,
            color: self.color,
            font_size: self.font_size,
            font_weight: self.font_weight,
            text_align: self.text_align,
            ..ComputedStyle::default()
        }
    }
}

/// Simple parsed CSS rule (`selector { prop: val; ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssRule {
    /// Raw CSS selector list preceding the declaration block.
    pub selector: String,
    /// Ordered `(property, value)` declarations parsed from the rule body.
    pub declarations: Vec<(String, String)>,
}
