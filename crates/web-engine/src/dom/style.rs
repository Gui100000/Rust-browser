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
        }
    }
}

impl ComputedStyle {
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
