//! Geometry primitives, scale metrics, breakpoints, and safe-area insets for responsive layouts.

use browser_core::ViewportSize;
use serde::{Deserialize, Serialize};

use super::BASE_CHROME_FONT_SIZE_PX;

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

/// Explicit display-density and text-zoom scale metrics derived for a
/// [`ResponsiveLayout`](super::ResponsiveLayout).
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

/// Axis-aligned rectangle in logical CSS pixels used for deterministic chrome and modal hit-testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rect {
    /// Horizontal origin in logical pixels from the left viewport edge.
    pub x: u32,
    /// Vertical origin in logical pixels from the top viewport edge.
    pub y: u32,
    /// Horizontal extent in logical pixels.
    pub width: u32,
    /// Vertical extent in logical pixels.
    pub height: u32,
}

impl Rect {
    /// Creates a new [`Rect`] from origin `(x, y)` and dimensions `(width, height)`.
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns the saturating right edge (`x + width`).
    #[must_use]
    pub const fn right(&self) -> u32 {
        self.x.saturating_add(self.width)
    }

    /// Returns the saturating bottom edge (`y + height`).
    #[must_use]
    pub const fn bottom(&self) -> u32 {
        self.y.saturating_add(self.height)
    }

    /// Returns `true` when either dimension is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Returns the center point `(x, y)` in logical pixels as `f32`.
    #[must_use]
    pub fn center(&self) -> (f32, f32) {
        (
            (f64::from(self.x) + f64::from(self.width) / 2.0) as f32,
            (f64::from(self.y) + f64::from(self.height) / 2.0) as f32,
        )
    }

    /// Performs safe, non-panicking half-open hit-testing (`[x, x + width) × [y, y + height)`).
    ///
    /// Rejects empty rectangles as well as `NaN`, infinite, and negative coordinates.
    #[must_use]
    pub fn contains(&self, x: f32, y: f32) -> bool {
        if self.is_empty() || !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
            return false;
        }
        let px = f64::from(x);
        let py = f64::from(y);
        let min_x = f64::from(self.x);
        let min_y = f64::from(self.y);
        let max_x = f64::from(self.x) + f64::from(self.width);
        let max_y = f64::from(self.y) + f64::from(self.height);
        px >= min_x && px < max_x && py >= min_y && py < max_y
    }

    /// Returns `true` if `self` and `other` have a non-empty area overlap.
    #[must_use]
    pub const fn intersects(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let self_r = (self.x as u64) + (self.width as u64);
        let self_b = (self.y as u64) + (self.height as u64);
        let other_r = (other.x as u64) + (other.width as u64);
        let other_b = (other.y as u64) + (other.height as u64);
        (self.x as u64) < other_r
            && (other.x as u64) < self_r
            && (self.y as u64) < other_b
            && (other.y as u64) < self_b
    }

    /// Returns `true` if `inner` lies completely within `self` (an empty `inner` is always contained).
    #[must_use]
    pub const fn contains_rect(&self, inner: &Self) -> bool {
        if inner.is_empty() {
            return true;
        }
        if self.is_empty() {
            return false;
        }
        let self_r = (self.x as u64) + (self.width as u64);
        let self_b = (self.y as u64) + (self.height as u64);
        let inner_r = (inner.x as u64) + (inner.width as u64);
        let inner_b = (inner.y as u64) + (inner.height as u64);
        (inner.x as u64) >= (self.x as u64)
            && (inner.y as u64) >= (self.y as u64)
            && inner_r <= self_r
            && inner_b <= self_b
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
