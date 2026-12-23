use serde::{Deserialize, Serialize};

use super::visual::{default_font_weight, default_opacity};
use super::{
    CssDisplay, CssGridAutoFlow, CssPosition, CssTextAlign, CssWhiteSpace, DEFAULT_FONT_WEIGHT,
    DEFAULT_OPACITY,
};
use crate::dom::values::CssLength;

/// Computed CSS properties for a DOM element.
///
/// Populated during stylesheet cascade via [`crate::dom::DomDocument::parse_html`] (using default
/// desktop [`crate::dom::MediaQueryContext`]) or explicitly via
/// [`crate::dom::DomDocument::parse_html_with_media`] /
/// [`crate::dom::DomDocument::compute_styles_with_media`].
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
