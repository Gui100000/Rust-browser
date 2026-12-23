use serde::{Deserialize, Serialize};

use super::CssTextAlign;

/// Default CSS `font-weight` (`400` / `normal`).
pub const DEFAULT_FONT_WEIGHT: u16 = 400;

/// Default CSS `opacity` (`1.0` / fully opaque).
pub const DEFAULT_OPACITY: f32 = 1.0;

pub(super) const fn default_font_weight() -> u16 {
    DEFAULT_FONT_WEIGHT
}

pub(super) const fn default_opacity() -> f32 {
    DEFAULT_OPACITY
}

/// Compact visual paint properties extracted from [`super::ComputedStyle`] for vector/software
/// rendering.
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
