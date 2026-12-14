use browser_core::ViewportSize;
use serde::{Deserialize, Serialize};

/// Base browser chrome font size in logical CSS pixels at `font_scale = 1.0`.
pub(super) const BASE_CHROME_FONT_SIZE_PX: f32 = 14.0;

/// Minimum interactive target size in logical CSS pixels (WCAG 2.2 SC 2.5.8).
pub(super) const WCAG_MIN_TOUCH_TARGET_PX: u32 = 24;

/// Preferred touch target size in logical CSS pixels for touch-first devices (`Phone` / `Tablet`).
pub(super) const TOUCH_PREFERRED_TARGET_PX: u32 = 44;

/// Explicit viewport orientation derived from logical width and height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewportOrientation {
    /// Horizontal layout where `width >= height`.
    #[default]
    Landscape,
    /// Vertical layout where `height > width`.
    Portrait,
}

impl ViewportOrientation {
    /// Derives [`ViewportOrientation`] from a [`ViewportSize`].
    #[must_use]
    pub const fn from_viewport(viewport: ViewportSize) -> Self {
        if viewport.width >= viewport.height {
            Self::Landscape
        } else {
            Self::Portrait
        }
    }

    /// Computes the finite aspect ratio `width / height` for `viewport` (returning `1.0` if height is `0`).
    #[must_use]
    pub fn aspect_ratio(viewport: ViewportSize) -> f32 {
        if viewport.height == 0 {
            1.0
        } else {
            viewport.width as f32 / viewport.height as f32
        }
    }
}

pub(super) fn default_viewport() -> ViewportSize {
    ViewportSize::new(1440, 900, 1.0)
}

/// Sanitizes a display pixel density scale factor to `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
pub(super) fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Sanitizes an accessibility text scale factor to `[0.5, 3.0]`, replacing non-finite values with `1.0`.
#[must_use]
pub(super) fn sanitize_font_scale(font_scale: f32) -> f32 {
    if font_scale.is_finite() {
        font_scale.clamp(0.5, 3.0)
    } else {
        1.0
    }
}

/// Explicit display-density and text-zoom scale metrics derived for a [`super::ResponsiveLayout`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LayoutScaleMetrics {
    /// Sanitized display pixel density scale factor in `[1.0, 10.0]`.
    pub scale_factor: f32,
    /// Sanitized accessibility text zoom factor in `[0.5, 3.0]`.
    pub font_scale: f32,
    /// Scaled browser chrome font size in logical CSS pixels.
    pub chrome_font_size_px: f32,
    /// Scaled primary navigation chrome bar height in logical CSS pixels.
    pub chrome_bar_height_px: u32,
    /// Minimum interactive touch target size in physical device pixels (`logical * scale_factor`).
    pub min_touch_target_physical_px: u32,
}

impl Default for LayoutScaleMetrics {
    fn default() -> Self {
        Self {
            scale_factor: 1.0,
            font_scale: 1.0,
            chrome_font_size_px: BASE_CHROME_FONT_SIZE_PX,
            chrome_bar_height_px: 40,
            min_touch_target_physical_px: 32,
        }
    }
}

/// Responsive layout mode adapted to PC, Tablet, and Phone viewports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutMode {
    /// Wide multi-pane desktop layout (sidebar + tab strip + inspector/handoff panel).
    DesktopMultiPane,
    /// Medium tablet split-view layout supporting touch and optional pointer.
    TabletSplitView,
    /// Compact single-pane phone layout with thumb-reachable bottom controls.
    PhoneCompactSinglePane,
}

/// Ergonomic placement of primary browser navigation chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromePlacement {
    /// Traditional top-mounted address bar used on desktop and tablet viewports.
    TopAddressBar,
    /// Thumb-reachable bottom address and navigation bar used on compact phone viewports.
    BottomReachableBar,
}

/// Safe-area insets for notches, rounded corners, and gesture navigation bars on mobile/tablet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SafeAreaInsets {
    /// Top inset in logical pixels (e.g., status bar or display cutout).
    pub top: u32,
    /// Bottom inset in logical pixels (e.g., home indicator or gesture bar).
    pub bottom: u32,
    /// Left inset in logical pixels (e.g., landscape cutout or curved edge).
    pub left: u32,
    /// Right inset in logical pixels (e.g., landscape cutout or curved edge).
    pub right: u32,
}
