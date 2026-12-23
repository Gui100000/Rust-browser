use std::fmt;

use serde::{Deserialize, Serialize};

/// Pixel row tolerance used when sorting controls in top-to-bottom,
/// left-to-right reading order so horizontally aligned toolbar controls remain
/// strictly ordered from left to right despite minor vertical jitter.
const READING_ORDER_ROW_BAND_PX: f32 = 8.0;

/// Viewport pixel dimensions used to classify spatial regions and relative
/// positions on a web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViewportDimensions {
    /// Viewport width in logical pixels.
    pub width: u32,
    /// Viewport height in logical pixels.
    pub height: u32,
}

impl ViewportDimensions {
    /// Creates a new [`ViewportDimensions`] value.
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    /// Returns `true` when both `width` and `height` are strictly positive.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.width > 0 && self.height > 0
    }
}

impl Default for ViewportDimensions {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
        }
    }
}

/// High-level spatial region of a visual section or interactive control on a
/// web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialRegion {
    /// Floating modal dialog, drawer, popover, or banner rendered above page content.
    FloatingOverlay,
    /// Top header or primary navigation bar.
    TopBar,
    /// Left-hand navigation or utility sidebar.
    LeftSidebar,
    /// Central primary content area.
    MainContent,
    /// Right-hand complementary or inspector sidebar.
    RightSidebar,
    /// Bottom footer or action bar.
    BottomBar,
    /// Located outside the currently visible viewport.
    Offscreen,
}

impl SpatialRegion {
    /// Canonical region priority order, placing [`SpatialRegion::FloatingOverlay`]
    /// first because overlays visually sit above and intercept page interactions.
    pub const CANONICAL_ORDER: [Self; 7] = [
        Self::FloatingOverlay,
        Self::TopBar,
        Self::LeftSidebar,
        Self::MainContent,
        Self::RightSidebar,
        Self::BottomBar,
        Self::Offscreen,
    ];

    /// Returns the canonical `snake_case` identifier for this region.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "floating_overlay",
            Self::TopBar => "top_bar",
            Self::LeftSidebar => "left_sidebar",
            Self::MainContent => "main_content",
            Self::RightSidebar => "right_sidebar",
            Self::BottomBar => "bottom_bar",
            Self::Offscreen => "offscreen",
        }
    }

    /// Returns an uppercase tag suitable for compact agent inventories.
    #[must_use]
    pub const fn agent_tag(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "FLOATING_OVERLAY",
            Self::TopBar => "TOP_BAR",
            Self::LeftSidebar => "LEFT_SIDEBAR",
            Self::MainContent => "MAIN_CONTENT",
            Self::RightSidebar => "RIGHT_SIDEBAR",
            Self::BottomBar => "BOTTOM_BAR",
            Self::Offscreen => "OFFSCREEN",
        }
    }

    /// Returns a human-readable heading label for this region.
    #[must_use]
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::FloatingOverlay => "Floating Overlay / Active Modal",
            Self::TopBar => "Top Header & Navigation Bar",
            Self::LeftSidebar => "Left Sidebar",
            Self::MainContent => "Main Content Area",
            Self::RightSidebar => "Right Sidebar",
            Self::BottomBar => "Bottom Bar & Footer",
            Self::Offscreen => "Offscreen Controls",
        }
    }
}

impl fmt::Display for SpatialRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Axis-aligned bounding box in logical CSS viewport pixels.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct VisualBounds {
    /// Left edge X coordinate in logical pixels.
    pub x: f32,
    /// Top edge Y coordinate in logical pixels.
    pub y: f32,
    /// Box width in logical pixels.
    pub width: f32,
    /// Box height in logical pixels.
    pub height: f32,
}

impl VisualBounds {
    /// Creates a new [`VisualBounds`] rectangle.
    #[must_use]
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns `true` if all coordinates and dimensions are finite numbers.
    #[must_use]
    pub const fn is_finite(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
    }

    /// Returns the `(cx, cy)` center point of this bounding box.
    #[must_use]
    pub fn center(self) -> (f32, f32) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    /// Returns `true` when this box has non-positive size, non-finite values, or
    /// does not intersect the given `viewport`.
    #[must_use]
    pub fn is_offscreen(self, viewport: ViewportDimensions) -> bool {
        if !viewport.is_valid() || !self.is_finite() || self.width <= 0.0 || self.height <= 0.0 {
            return true;
        }
        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let right = self.x + self.width;
        let bottom = self.y + self.height;
        right <= 0.0 || bottom <= 0.0 || self.x >= vw || self.y >= vh
    }

    /// Classifies these bounds into a [`SpatialRegion`] relative to `viewport`.
    ///
    /// When `is_overlay` is `true` and the element is visible within `viewport`,
    /// [`SpatialRegion::FloatingOverlay`] is returned.
    #[must_use]
    pub fn classify_region(self, viewport: ViewportDimensions, is_overlay: bool) -> SpatialRegion {
        if self.is_offscreen(viewport) {
            return SpatialRegion::Offscreen;
        }
        if is_overlay {
            return SpatialRegion::FloatingOverlay;
        }

        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let (cx, cy) = self.center();
        let x_ratio = (cx / vw).clamp(0.0, 1.0);
        let y_ratio = (cy / vh).clamp(0.0, 1.0);

        if y_ratio <= 0.16 {
            SpatialRegion::TopBar
        } else if y_ratio >= 0.84 {
            SpatialRegion::BottomBar
        } else if x_ratio <= 0.22 {
            SpatialRegion::LeftSidebar
        } else if x_ratio >= 0.78 {
            SpatialRegion::RightSidebar
        } else {
            SpatialRegion::MainContent
        }
    }

    /// Produces a human-readable spatial placement descriptor such as
    /// `"top-right header"`, `"center main area"`, or `"bottom-left footer"`.
    #[must_use]
    pub fn position_descriptor(
        self,
        viewport: ViewportDimensions,
        region: SpatialRegion,
    ) -> String {
        if region == SpatialRegion::Offscreen || !viewport.is_valid() || !self.is_finite() {
            if viewport.is_valid() && self.is_finite() {
                let vh = viewport.height as f32;
                let vw = viewport.width as f32;
                if self.y >= vh {
                    return "offscreen (below viewport)".to_owned();
                }
                if self.y + self.height <= 0.0 {
                    return "offscreen (above viewport)".to_owned();
                }
                if self.x >= vw {
                    return "offscreen (right of viewport)".to_owned();
                }
                if self.x + self.width <= 0.0 {
                    return "offscreen (left of viewport)".to_owned();
                }
            }
            return "offscreen".to_owned();
        }

        let vw = viewport.width as f32;
        let vh = viewport.height as f32;
        let (cx, cy) = self.center();
        let x_ratio = (cx / vw).clamp(0.0, 1.0);
        let y_ratio = (cy / vh).clamp(0.0, 1.0);

        let horiz = if x_ratio < 0.33 {
            "left"
        } else if x_ratio > 0.67 {
            "right"
        } else {
            "center"
        };

        let vert = if y_ratio < 0.33 {
            "upper"
        } else if y_ratio > 0.67 {
            "lower"
        } else {
            "middle"
        };

        match region {
            SpatialRegion::TopBar => format!("top-{horiz} header"),
            SpatialRegion::BottomBar => format!("bottom-{horiz} footer"),
            SpatialRegion::LeftSidebar => format!("left sidebar ({vert})"),
            SpatialRegion::RightSidebar => format!("right sidebar ({vert})"),
            SpatialRegion::FloatingOverlay => {
                if vert == "middle" && horiz == "center" {
                    "floating overlay (center)".to_owned()
                } else {
                    format!("floating overlay ({vert}-{horiz})")
                }
            }
            SpatialRegion::MainContent => {
                if vert == "middle" && horiz == "center" {
                    "center main area".to_owned()
                } else {
                    format!("{vert}-{horiz} main area")
                }
            }
            SpatialRegion::Offscreen => "offscreen".to_owned(),
        }
    }

    /// Formats rounded pixel coordinates as `(x=...,y=...,w=...,h=...)`.
    #[must_use]
    pub fn format_coordinates(self) -> String {
        if !self.is_finite() {
            return "(x=0,y=0,w=0,h=0)".to_owned();
        }
        format!(
            "(x={},y={},w={},h={})",
            self.x.round() as i32,
            self.y.round() as i32,
            self.width.max(0.0).round() as i32,
            self.height.max(0.0).round() as i32
        )
    }

    pub(in crate::site_description) fn reading_order_key(self) -> (i64, i64) {
        if !self.is_finite() {
            return (i64::MAX, i64::MAX);
        }
        let row_band = (self.y / READING_ORDER_ROW_BAND_PX).floor() as i64;
        let x_tenths = (self.x * 10.0).round() as i64;
        (row_band, x_tenths)
    }
}
