//! Responsive PC, Tablet, and Phone layout breakpoints, safe-area clamping, and focus landmarks.

use browser_core::ViewportSize;

mod geometry;
mod responsive;

#[cfg(test)]
mod tests;

pub use self::geometry::{
    ChromePlacement, LayoutMode, LayoutScaleMetrics, Rect, SafeAreaInsets, ViewportOrientation,
};
pub use self::responsive::ResponsiveLayout;

/// Base browser chrome font size in logical CSS pixels at `font_scale = 1.0`.
const BASE_CHROME_FONT_SIZE_PX: f32 = 14.0;

/// Minimum interactive target size in logical CSS pixels (WCAG 2.2 SC 2.5.8).
const WCAG_MIN_TOUCH_TARGET_PX: u32 = 24;

/// Preferred touch target size in logical CSS pixels for touch-first devices (`Phone` / `Tablet`).
const TOUCH_PREFERRED_TARGET_PX: u32 = 44;

fn default_viewport() -> ViewportSize {
    ViewportSize::new(1440, 900, 1.0)
}

/// Sanitizes a display pixel density scale factor to `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Sanitizes an accessibility text scale factor to `[0.5, 3.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_font_scale(font_scale: f32) -> f32 {
    if font_scale.is_finite() {
        font_scale.clamp(0.5, 3.0)
    } else {
        1.0
    }
}
