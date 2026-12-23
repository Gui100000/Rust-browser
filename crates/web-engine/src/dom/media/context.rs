use serde::{Deserialize, Serialize};

use super::super::media_interaction::{
    AvailablePointers, CssSafeAreaInsets, DEFAULT_SCALE_FACTOR, HoverCapability, PointerCapability,
};
use super::DEFAULT_ROOT_FONT_SIZE_PX;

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
    pub(super) fn safe_width_px(&self) -> f32 {
        sanitize_non_negative_px(self.viewport_width_px)
    }

    #[must_use]
    pub(super) fn safe_height_px(&self) -> f32 {
        sanitize_non_negative_px(self.viewport_height_px)
    }

    #[must_use]
    pub(super) fn safe_root_font_size_px(&self) -> f32 {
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
pub(super) fn sanitize_root_font_size_px(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        DEFAULT_ROOT_FONT_SIZE_PX
    }
}
