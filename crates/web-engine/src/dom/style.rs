use serde::{Deserialize, Serialize};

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
        }
    }
}

impl ComputedStyle {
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
}

/// Simple parsed CSS rule (`selector { prop: val; ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssRule {
    /// Raw CSS selector list preceding the declaration block.
    pub selector: String,
    /// Ordered `(property, value)` declarations parsed from the rule body.
    pub declarations: Vec<(String, String)>,
}
