use super::{ComputedStyle, CssDisplay, InheritedStyle, NodeVisualStyle};
use crate::dom::values::CssLength;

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
    pub(in crate::dom) fn inherit_from(&self) -> Self {
        InheritedStyle::from_computed(self).into_computed()
    }
}
