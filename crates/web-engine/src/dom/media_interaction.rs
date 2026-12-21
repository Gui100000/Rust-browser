#![forbid(unsafe_code)]

//! Pure-Rust CSS Media Queries Level 4 interaction (`pointer`, `any-pointer`, `hover`,
//! `any-hover`) and resolution (`resolution`, `min-resolution`, `max-resolution`,
//! `-webkit-min-device-pixel-ratio`) evaluation helpers, plus logical safe-area insets
//! for CSS `env(safe-area-inset-*)`.

use muskitty_css_parser::{ComponentValue, Token};
use serde::{Deserialize, Serialize};

use crate::layout::LayoutViewport;

use super::media::{DEFAULT_ROOT_FONT_SIZE_PX, MediaOrientation, MediaQueryContext};

/// Default CSS device pixel ratio (`1.0dppx`, i.e., `96dpi`).
pub const DEFAULT_SCALE_FACTOR: f32 = 1.0;

/// Standard CSS reference pixels per inch (`96dpi == 1dppx`).
const CSS_DPI_PER_DPPX: f32 = 96.0;

/// Centimeters per inch used to convert CSS `dpcm` into `dppx` (`1in == 2.54cm`).
const CM_PER_INCH: f32 = 2.54;

/// Floating-point tolerance for exact `resolution` equality comparisons in `dppx`.
const RESOLUTION_EQ_EPSILON: f32 = 0.005;

/// Primary or queried pointer accuracy for CSS `pointer` / `any-pointer` media features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PointerCapability {
    /// Accurate pointing device such as a mouse, trackpad, or stylus (`pointer: fine`).
    #[default]
    Fine,
    /// Limited-accuracy pointing device such as a touchscreen finger (`pointer: coarse`).
    Coarse,
    /// No pointing device available (`pointer: none`).
    None,
}

/// Set of all pointing mechanisms available on the host device for CSS `any-pointer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailablePointers {
    /// Whether at least one fine pointer (mouse, trackpad, stylus) is available.
    pub fine: bool,
    /// Whether at least one coarse pointer (touchscreen) is available.
    pub coarse: bool,
}

impl Default for AvailablePointers {
    fn default() -> Self {
        Self::desktop()
    }
}

impl AvailablePointers {
    /// Desktop default: fine pointer available, no touch screen assumed.
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            fine: true,
            coarse: false,
        }
    }

    /// Hybrid tablet default: both coarse touch and optional fine pointer/stylus available.
    #[must_use]
    pub const fn tablet() -> Self {
        Self {
            fine: true,
            coarse: true,
        }
    }

    /// Phone default: touch-only coarse pointer available.
    #[must_use]
    pub const fn phone() -> Self {
        Self {
            fine: false,
            coarse: true,
        }
    }

    /// No pointing mechanisms available (`any-pointer: none`).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            fine: false,
            coarse: false,
        }
    }

    /// Returns `true` if at least one pointer mechanism (fine or coarse) is available.
    #[must_use]
    pub const fn has_any(self) -> bool {
        self.fine || self.coarse
    }

    /// Evaluates whether `any-pointer` matches `capability`.
    #[must_use]
    pub const fn matches(self, capability: PointerCapability) -> bool {
        match capability {
            PointerCapability::Fine => self.fine,
            PointerCapability::Coarse => self.coarse,
            PointerCapability::None => !self.fine && !self.coarse,
        }
    }
}

/// Hover capability for CSS `hover` and `any-hover` media features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HoverCapability {
    /// Input mechanism can conveniently hover over elements (`hover: hover`).
    #[default]
    Hover,
    /// Input mechanism cannot hover or requires a long-press (`hover: none`).
    None,
}

/// Logical CSS pixel safe-area insets for display cutouts, rounded corners, and gesture bars,
/// exposed to stylesheets via `env(safe-area-inset-{top,right,bottom,left})`.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct CssSafeAreaInsets {
    /// Logical top inset in CSS pixels (`env(safe-area-inset-top)`).
    pub top_px: f32,
    /// Logical right inset in CSS pixels (`env(safe-area-inset-right)`).
    pub right_px: f32,
    /// Logical bottom inset in CSS pixels (`env(safe-area-inset-bottom)`).
    pub bottom_px: f32,
    /// Logical left inset in CSS pixels (`env(safe-area-inset-left)`).
    pub left_px: f32,
}

impl CssSafeAreaInsets {
    /// Creates sanitized non-negative [`CssSafeAreaInsets`] in logical CSS pixels.
    #[must_use]
    pub fn new(top_px: f32, right_px: f32, bottom_px: f32, left_px: f32) -> Self {
        Self {
            top_px,
            right_px,
            bottom_px,
            left_px,
        }
        .sanitized()
    }

    /// Returns a copy with any negative or non-finite inset values clamped to `0.0`.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            top_px: sanitize_non_negative_inset(self.top_px),
            right_px: sanitize_non_negative_inset(self.right_px),
            bottom_px: sanitize_non_negative_inset(self.bottom_px),
            left_px: sanitize_non_negative_inset(self.left_px),
        }
    }
}

/// Host interaction capabilities and logical safe-area insets synchronized into
/// [`MediaQueryContext`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewportEnvironment {
    /// Primary pointing device accuracy (`pointer`).
    pub primary_pointer: PointerCapability,
    /// All available pointing mechanisms (`any-pointer`).
    pub available_pointers: AvailablePointers,
    /// Primary input hover capability (`hover`).
    pub hover: HoverCapability,
    /// Whether any available input mechanism can hover (`any-hover`).
    pub any_hover: HoverCapability,
    /// Logical safe-area insets for CSS `env(safe-area-inset-*)`.
    pub safe_area_insets: CssSafeAreaInsets,
}

impl Default for ViewportEnvironment {
    fn default() -> Self {
        Self::desktop()
    }
}

impl ViewportEnvironment {
    /// Desktop environment: fine pointer, hover enabled, zero safe-area insets.
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            primary_pointer: PointerCapability::Fine,
            available_pointers: AvailablePointers::desktop(),
            hover: HoverCapability::Hover,
            any_hover: HoverCapability::Hover,
            safe_area_insets: CssSafeAreaInsets {
                top_px: 0.0,
                right_px: 0.0,
                bottom_px: 0.0,
                left_px: 0.0,
            },
        }
    }

    /// Hybrid tablet environment: coarse primary touch pointer, no primary hover,
    /// with secondary fine pointer and hover available (`any-pointer: fine`, `any-hover: hover`).
    #[must_use]
    pub const fn tablet() -> Self {
        Self {
            primary_pointer: PointerCapability::Coarse,
            available_pointers: AvailablePointers::tablet(),
            hover: HoverCapability::None,
            any_hover: HoverCapability::Hover,
            safe_area_insets: CssSafeAreaInsets {
                top_px: 0.0,
                right_px: 0.0,
                bottom_px: 0.0,
                left_px: 0.0,
            },
        }
    }

    /// Compact phone environment: touch-only coarse pointer, no hover capability.
    #[must_use]
    pub const fn phone() -> Self {
        Self {
            primary_pointer: PointerCapability::Coarse,
            available_pointers: AvailablePointers::phone(),
            hover: HoverCapability::None,
            any_hover: HoverCapability::None,
            safe_area_insets: CssSafeAreaInsets {
                top_px: 0.0,
                right_px: 0.0,
                bottom_px: 0.0,
                left_px: 0.0,
            },
        }
    }

    /// Returns a copy of this environment with sanitized [`CssSafeAreaInsets`].
    #[must_use]
    pub fn with_safe_area_insets(mut self, insets: CssSafeAreaInsets) -> Self {
        self.safe_area_insets = insets.sanitized();
        self
    }

    /// Returns a copy with sanitized safe-area insets.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            safe_area_insets: self.safe_area_insets.sanitized(),
            ..self
        }
    }
}

/// Sanitizes a device pixel ratio (`scale_factor`), replacing non-finite or non-positive values
/// with [`DEFAULT_SCALE_FACTOR`] (`1.0`).
#[must_use]
pub(crate) fn sanitize_scale_factor(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        DEFAULT_SCALE_FACTOR
    }
}

#[must_use]
fn sanitize_non_negative_inset(value: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

/// Updates viewport dimensions, derived orientation, device pixel ratio, and root font size
/// on `ctx` from a sanitized [`LayoutViewport`].
pub(crate) fn apply_viewport_metrics_to_context(
    ctx: &mut MediaQueryContext,
    viewport: LayoutViewport,
) {
    ctx.viewport_width_px = viewport.width as f32;
    ctx.viewport_height_px = viewport.height as f32;
    ctx.orientation = Some(if viewport.height > viewport.width {
        MediaOrientation::Portrait
    } else {
        MediaOrientation::Landscape
    });
    ctx.scale_factor = sanitize_scale_factor(viewport.scale_factor);
    ctx.root_font_size_px = DEFAULT_ROOT_FONT_SIZE_PX * viewport.font_scale;
}

/// Builds a [`MediaQueryContext`] from a sanitized [`LayoutViewport`] using default preferences.
#[must_use]
pub(crate) fn default_media_context_for_viewport(viewport: LayoutViewport) -> MediaQueryContext {
    build_media_context_for_viewport(
        viewport,
        super::media::PreferredColorScheme::default(),
        super::media::PreferredContrast::default(),
        super::media::PreferredReducedMotion::default(),
    )
}

/// Builds a [`MediaQueryContext`] from a sanitized [`LayoutViewport`] and WCAG 2.2 preferences.
#[must_use]
pub(crate) fn build_media_context_for_viewport(
    viewport: LayoutViewport,
    color_scheme: super::media::PreferredColorScheme,
    contrast: super::media::PreferredContrast,
    reduced_motion: super::media::PreferredReducedMotion,
) -> MediaQueryContext {
    let mut ctx = MediaQueryContext::default()
        .with_color_scheme(color_scheme)
        .with_contrast(contrast)
        .with_reduced_motion(reduced_motion);
    apply_viewport_metrics_to_context(&mut ctx, viewport);
    ctx
}

/// Updates WCAG 2.2 user media preferences on `ctx`, returning `true` if any preference changed.
#[must_use]
pub(crate) fn apply_media_preferences_to_context(
    ctx: &mut MediaQueryContext,
    color_scheme: super::media::PreferredColorScheme,
    contrast: super::media::PreferredContrast,
    reduced_motion: super::media::PreferredReducedMotion,
) -> bool {
    if ctx.prefers_color_scheme == color_scheme
        && ctx.prefers_contrast == contrast
        && ctx.prefers_reduced_motion == reduced_motion
    {
        return false;
    }
    ctx.prefers_color_scheme = color_scheme;
    ctx.prefers_contrast = contrast;
    ctx.prefers_reduced_motion = reduced_motion;
    true
}

/// Applies sanitized [`ViewportEnvironment`] fields onto `ctx`, returning `true` if any field
/// actually changed.
#[must_use]
pub(crate) fn apply_viewport_environment_to_context(
    ctx: &mut MediaQueryContext,
    env: ViewportEnvironment,
) -> bool {
    let next = env.sanitized();
    if ctx.primary_pointer == next.primary_pointer
        && ctx.available_pointers == next.available_pointers
        && ctx.hover == next.hover
        && ctx.any_hover == next.any_hover
        && ctx.safe_area_insets == next.safe_area_insets
    {
        return false;
    }
    ctx.primary_pointer = next.primary_pointer;
    ctx.available_pointers = next.available_pointers;
    ctx.hover = next.hover;
    ctx.any_hover = next.any_hover;
    ctx.safe_area_insets = next.safe_area_insets;
    true
}

/// Evaluates legacy `(feature: value)` interaction and resolution media features.
#[must_use]
pub(super) fn evaluate_interaction_or_resolution_feature(
    name: &str,
    value: &ComponentValue,
    ctx: &MediaQueryContext,
) -> Option<bool> {
    match name {
        "pointer" => {
            let cap = parse_pointer_keyword(value)?;
            Some(ctx.primary_pointer == cap)
        }
        "any-pointer" => {
            let cap = parse_pointer_keyword(value)?;
            Some(ctx.available_pointers.matches(cap))
        }
        "hover" => {
            let cap = parse_hover_keyword(value)?;
            Some(ctx.hover == cap)
        }
        "any-hover" => {
            let cap = parse_hover_keyword(value)?;
            Some(ctx.any_hover == cap)
        }
        "resolution" => {
            let target = component_value_to_resolution_dppx(value)?;
            Some((ctx.safe_scale_factor() - target).abs() < RESOLUTION_EQ_EPSILON)
        }
        "min-resolution" => {
            let threshold = component_value_to_resolution_dppx(value)?;
            Some(ctx.safe_scale_factor() >= threshold)
        }
        "max-resolution" => {
            let threshold = component_value_to_resolution_dppx(value)?;
            Some(ctx.safe_scale_factor() <= threshold)
        }
        "-webkit-min-device-pixel-ratio" => {
            let threshold = component_value_to_non_negative_number(value)?;
            Some(ctx.safe_scale_factor() >= threshold)
        }
        _ => None,
    }
}

/// Evaluates boolean media features such as `(pointer)`, `(any-pointer)`, `(hover)`,
/// `(any-hover)`, and `(resolution)`.
#[must_use]
pub(super) fn evaluate_interaction_or_resolution_boolean(
    name: &str,
    ctx: &MediaQueryContext,
) -> Option<bool> {
    match name {
        "pointer" => Some(ctx.primary_pointer != PointerCapability::None),
        "any-pointer" => Some(ctx.available_pointers.has_any()),
        "hover" => Some(ctx.hover == HoverCapability::Hover),
        "any-hover" => Some(ctx.any_hover == HoverCapability::Hover),
        "resolution" => Some(ctx.safe_scale_factor() > 0.0),
        _ => None,
    }
}

/// Converts a CSS `<resolution>` component value (`dppx`, `x`, `dpi`, `dpcm`) to `dppx`.
///
/// Negative, non-finite, unitless, or unknown-unit values fail closed (`None`).
#[must_use]
pub(super) fn component_value_to_resolution_dppx(cv: &ComponentValue) -> Option<f32> {
    let ComponentValue::PreservedToken(Token::Dimension(num, unit)) = cv else {
        return None;
    };
    let raw = num.value as f32;
    if !raw.is_finite() || raw < 0.0 {
        return None;
    }
    let dppx = if unit.eq_ignore_ascii_case("dppx") || unit.eq_ignore_ascii_case("x") {
        raw
    } else if unit.eq_ignore_ascii_case("dpi") {
        raw / CSS_DPI_PER_DPPX
    } else if unit.eq_ignore_ascii_case("dpcm") {
        raw * CM_PER_INCH / CSS_DPI_PER_DPPX
    } else {
        return None;
    };
    dppx.is_finite().then_some(dppx)
}

#[must_use]
fn component_value_to_non_negative_number(cv: &ComponentValue) -> Option<f32> {
    let ComponentValue::PreservedToken(Token::Number(num)) = cv else {
        return None;
    };
    let raw = num.value as f32;
    (raw.is_finite() && raw >= 0.0).then_some(raw)
}

#[must_use]
fn parse_pointer_keyword(cv: &ComponentValue) -> Option<PointerCapability> {
    let ComponentValue::PreservedToken(Token::Ident(val)) = cv else {
        return None;
    };
    match val.to_ascii_lowercase().as_str() {
        "fine" => Some(PointerCapability::Fine),
        "coarse" => Some(PointerCapability::Coarse),
        "none" => Some(PointerCapability::None),
        _ => None,
    }
}

#[must_use]
fn parse_hover_keyword(cv: &ComponentValue) -> Option<HoverCapability> {
    let ComponentValue::PreservedToken(Token::Ident(val)) = cv else {
        return None;
    };
    match val.to_ascii_lowercase().as_str() {
        "hover" => Some(HoverCapability::Hover),
        "none" => Some(HoverCapability::None),
        _ => None,
    }
}

impl MediaQueryContext {
    /// Sets the primary pointer accuracy (`pointer`).
    #[must_use]
    pub const fn with_primary_pointer(mut self, pointer: PointerCapability) -> Self {
        self.primary_pointer = pointer;
        self
    }

    /// Sets all available pointing mechanisms (`any-pointer`).
    #[must_use]
    pub const fn with_available_pointers(mut self, pointers: AvailablePointers) -> Self {
        self.available_pointers = pointers;
        self
    }

    /// Sets the primary hover capability (`hover`).
    #[must_use]
    pub const fn with_hover(mut self, hover: HoverCapability) -> Self {
        self.hover = hover;
        self
    }

    /// Sets whether any available input mechanism can hover (`any-hover`).
    #[must_use]
    pub const fn with_any_hover(mut self, any_hover: HoverCapability) -> Self {
        self.any_hover = any_hover;
        self
    }

    /// Sets the device pixel ratio (`scale_factor`), sanitizing non-finite or non-positive
    /// values to `1.0`.
    #[must_use]
    pub fn with_scale_factor(mut self, scale_factor: f32) -> Self {
        self.scale_factor = sanitize_scale_factor(scale_factor);
        self
    }

    /// Sets logical safe-area insets for CSS `env(safe-area-inset-*)`.
    #[must_use]
    pub fn with_safe_area_insets(mut self, insets: CssSafeAreaInsets) -> Self {
        self.safe_area_insets = insets.sanitized();
        self
    }

    /// Applies a full [`ViewportEnvironment`] (interaction capabilities + safe-area insets).
    #[must_use]
    pub fn with_viewport_environment(mut self, env: ViewportEnvironment) -> Self {
        let sanitized = env.sanitized();
        self.primary_pointer = sanitized.primary_pointer;
        self.available_pointers = sanitized.available_pointers;
        self.hover = sanitized.hover;
        self.any_hover = sanitized.any_hover;
        self.safe_area_insets = sanitized.safe_area_insets;
        self
    }

    /// Returns the active [`ViewportEnvironment`] snapshot from this context.
    #[must_use]
    pub fn viewport_environment(&self) -> ViewportEnvironment {
        ViewportEnvironment {
            primary_pointer: self.primary_pointer,
            available_pointers: self.available_pointers,
            hover: self.hover,
            any_hover: self.any_hover,
            safe_area_insets: self.safe_area_insets.sanitized(),
        }
    }

    /// Returns the sanitized device pixel ratio (`> 0.0`, defaulting to `1.0`).
    #[must_use]
    pub fn safe_scale_factor(&self) -> f32 {
        sanitize_scale_factor(self.scale_factor)
    }

    /// Returns sanitized non-negative [`CssSafeAreaInsets`].
    #[must_use]
    pub fn safe_area_insets_sanitized(&self) -> CssSafeAreaInsets {
        self.safe_area_insets.sanitized()
    }
}
