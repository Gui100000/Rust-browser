use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

use super::super::sanitize_finite;

/// Axis-aligned floating-point bounding box in logical CSS pixels for viewport accessibility nodes.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ViewportBounds {
    /// Horizontal origin in logical CSS pixels.
    pub x: f32,
    /// Vertical origin in logical CSS pixels.
    pub y: f32,
    /// Width in logical CSS pixels (non-negative when sanitized).
    pub width: f32,
    /// Height in logical CSS pixels (non-negative when sanitized).
    pub height: f32,
}

impl ViewportBounds {
    /// Creates a new [`ViewportBounds`], sanitizing non-finite values to `0.0` and clamping
    /// `width`/`height` to non-negative values.
    #[must_use]
    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x: sanitize_finite(x),
            y: sanitize_finite(y),
            width: sanitize_finite(width).max(0.0),
            height: sanitize_finite(height).max(0.0),
        }
    }

    /// Translates viewport-relative CSS coordinates into logical window coordinates using
    /// [`ResponsiveLayout::web_viewport_rect`] (which already incorporates [`crate::SafeAreaInsets`],
    /// [`crate::ChromePlacement`], and sidebar geometry).
    #[must_use]
    pub fn translate_to_window(&self, layout: &ResponsiveLayout) -> Self {
        let origin_x = layout.web_viewport_rect.x as f32;
        let origin_y = layout.web_viewport_rect.y as f32;
        Self::new(
            origin_x + sanitize_finite(self.x),
            origin_y + sanitize_finite(self.y),
            self.width,
            self.height,
        )
    }

    /// Translates viewport-relative CSS coordinates into physical device-pixel window coordinates
    /// by applying [`Self::translate_to_window`] and scaling by
    /// [`ResponsiveLayout::scale_metrics`]'s `scale_factor`.
    #[must_use]
    pub fn to_physical_window_bounds(&self, layout: &ResponsiveLayout) -> Self {
        let logical = self.translate_to_window(layout);
        let scale = sanitize_finite(layout.scale_metrics.scale_factor).max(1.0);
        Self::new(
            logical.x * scale,
            logical.y * scale,
            logical.width * scale,
            logical.height * scale,
        )
    }

    /// Converts a logical [`Rect`] into [`ViewportBounds`].
    #[must_use]
    pub const fn from_layout_rect(rect: Rect) -> Self {
        Self {
            x: rect.x as f32,
            y: rect.y as f32,
            width: rect.width as f32,
            height: rect.height as f32,
        }
    }

    /// Converts these bounds into an [`accesskit::Rect`] (`x0..x1`, `y0..y1`).
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub fn to_accesskit_rect(&self) -> accesskit::Rect {
        let x0 = f64::from(sanitize_finite(self.x));
        let y0 = f64::from(sanitize_finite(self.y));
        let w = f64::from(sanitize_finite(self.width).max(0.0));
        let h = f64::from(sanitize_finite(self.height).max(0.0));
        accesskit::Rect {
            x0,
            y0,
            x1: x0 + w,
            y1: y0 + h,
        }
    }
}
