//! Responsive PC, Tablet, and Phone layout breakpoints, safe-area clamping, and focus landmarks.

use browser_core::{DeviceFormFactor, DeviceProfile, ViewportSize};
use serde::{Deserialize, Serialize};

use crate::accessibility::ChromeFocusTarget;

/// Default desktop/tablet top-chrome focus order (WCAG 2.2 SC 2.4.3).
const DESKTOP_FOCUS_LANDMARKS: [ChromeFocusTarget; 6] = [
    ChromeFocusTarget::UrlBar,
    ChromeFocusTarget::TabTree,
    ChromeFocusTarget::HandoffSwitch,
    ChromeFocusTarget::EmergencyStopButton,
    ChromeFocusTarget::SettingsPanel,
    ChromeFocusTarget::WebViewport,
];

/// Desktop/tablet focus order when the vertical tab sidebar is hidden.
const DESKTOP_WITHOUT_SIDEBAR_FOCUS_LANDMARKS: [ChromeFocusTarget; 5] = [
    ChromeFocusTarget::UrlBar,
    ChromeFocusTarget::HandoffSwitch,
    ChromeFocusTarget::EmergencyStopButton,
    ChromeFocusTarget::SettingsPanel,
    ChromeFocusTarget::WebViewport,
];

/// Compact phone bottom-chrome focus order placing primary content before bottom chrome
/// and excluding [`ChromeFocusTarget::TabTree`] while the tab sidebar is hidden.
const PHONE_FOCUS_LANDMARKS: [ChromeFocusTarget; 5] = [
    ChromeFocusTarget::WebViewport,
    ChromeFocusTarget::UrlBar,
    ChromeFocusTarget::HandoffSwitch,
    ChromeFocusTarget::EmergencyStopButton,
    ChromeFocusTarget::SettingsPanel,
];

/// Compact phone focus order when a persistent tab sidebar is explicitly enabled.
const PHONE_WITH_SIDEBAR_FOCUS_LANDMARKS: [ChromeFocusTarget; 6] = [
    ChromeFocusTarget::WebViewport,
    ChromeFocusTarget::UrlBar,
    ChromeFocusTarget::TabTree,
    ChromeFocusTarget::HandoffSwitch,
    ChromeFocusTarget::EmergencyStopButton,
    ChromeFocusTarget::SettingsPanel,
];

/// Base browser chrome font size in logical CSS pixels at `font_scale = 1.0`.
const BASE_CHROME_FONT_SIZE_PX: f32 = 14.0;

/// Minimum interactive target size in logical CSS pixels (WCAG 2.2 SC 2.5.8).
const WCAG_MIN_TOUCH_TARGET_PX: u32 = 24;

/// Preferred touch target size in logical CSS pixels for touch-first devices (`Phone` / `Tablet`).
const TOUCH_PREFERRED_TARGET_PX: u32 = 44;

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

/// Explicit display-density and text-zoom scale metrics derived for a [`ResponsiveLayout`].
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

/// Computed responsive layout configuration and deterministic chrome geometry for a given viewport.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ResponsiveLayout {
    /// Logical viewport dimensions from which this layout was derived.
    #[serde(default = "default_viewport")]
    pub viewport: ViewportSize,
    /// Detected or overridden device form factor (`Desktop`, `Tablet`, or `Phone`).
    pub form_factor: DeviceFormFactor,
    /// Explicit viewport orientation (`Landscape` or `Portrait`) derived from viewport aspect ratio.
    #[serde(default)]
    pub orientation: ViewportOrientation,
    /// Active responsive layout mode derived from [`Self::form_factor`].
    pub mode: LayoutMode,
    /// Ergonomic placement of primary navigation chrome.
    pub chrome_placement: ChromePlacement,
    /// Whether the vertical tree-tab sidebar is persistently visible.
    pub show_tab_sidebar: bool,
    /// Whether the user explicitly collapsed the docked tab sidebar (e.g., on Tablet or Desktop).
    #[serde(default)]
    pub tab_sidebar_collapsed: bool,
    /// Minimum interactive target dimension in logical pixels (satisfies WCAG 2.2 SC 2.5.8).
    pub min_touch_target_px: u32,
    /// Explicit DPI and text-zoom scale metrics computed for this layout.
    #[serde(default)]
    pub scale_metrics: LayoutScaleMetrics,
    /// Safe-area insets clamped to fit strictly within the viewport dimensions.
    pub safe_area: SafeAreaInsets,
    /// Safe-area content rectangle inside the clamped [`Self::safe_area`] insets.
    #[serde(default)]
    pub safe_area_rect: Rect,
    /// Primary navigation chrome bar rectangle (top on desktop/tablet, bottom on phone).
    #[serde(default)]
    pub chrome_bar_rect: Rect,
    /// Interactive Back navigation button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub back_button_rect: Rect,
    /// Interactive Forward navigation button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub forward_button_rect: Rect,
    /// Interactive Reload / Stop button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub reload_stop_button_rect: Rect,
    /// Interactive New Tab button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub new_tab_button_rect: Rect,
    /// Interactive address / URL bar rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub address_bar_rect: Rect,
    /// Interactive Human <-> AI handoff switch rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub handoff_switch_rect: Rect,
    /// Interactive Emergency Stop button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub emergency_stop_rect: Rect,
    /// Interactive Settings button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub settings_button_rect: Rect,
    /// Interactive tab sidebar / phone tab drawer toggle button rectangle inside [`Self::chrome_bar_rect`].
    #[serde(default)]
    pub tab_drawer_toggle_rect: Rect,
    /// Docked vertical tab sidebar rectangle (desktop/tablet) or slide-over tab drawer bounds (phone).
    #[serde(default)]
    pub tab_sidebar_rect: Rect,
    /// Docked utility drawer / panel bounds (Bookmarks, History, Downloads, AI Inspector, Action Log).
    #[serde(default)]
    pub drawer_panel_rect: Rect,
    /// Primary web content viewport rectangle.
    #[serde(default)]
    pub web_viewport_rect: Rect,
}

impl ResponsiveLayout {
    /// Clamps safe-area insets with saturating arithmetic so vertical insets remain below
    /// `viewport.height` and horizontal insets remain below `viewport.width`.
    const fn clamp_safe_area(viewport: ViewportSize, safe_area: SafeAreaInsets) -> SafeAreaInsets {
        let max_vertical = viewport.height.saturating_sub(1);
        let top = if safe_area.top < max_vertical {
            safe_area.top
        } else {
            max_vertical
        };
        let remaining_vertical = max_vertical.saturating_sub(top);
        let bottom = if safe_area.bottom < remaining_vertical {
            safe_area.bottom
        } else {
            remaining_vertical
        };

        let max_horizontal = viewport.width.saturating_sub(1);
        let left = if safe_area.left < max_horizontal {
            safe_area.left
        } else {
            max_horizontal
        };
        let remaining_horizontal = max_horizontal.saturating_sub(left);
        let right = if safe_area.right < remaining_horizontal {
            safe_area.right
        } else {
            remaining_horizontal
        };

        SafeAreaInsets {
            top,
            bottom,
            left,
            right,
        }
    }

    /// Determines whether the chrome bar should use a 2-row layout (primary 5 controls +
    /// secondary 4 browsing controls) so every interactive touch target stays comfortable
    /// (`>= 44px` on touch where space allows, strictly `>= 24px` WCAG 2.2 AA even at 200% zoom).
    fn should_use_two_row_chrome(
        avail_w: u32,
        avail_h: u32,
        form_factor: DeviceFormFactor,
        orientation: ViewportOrientation,
        min_target: u32,
    ) -> bool {
        let single_row_min_w = min_target.saturating_mul(9);
        let touch_min_h = WCAG_MIN_TOUCH_TARGET_PX.saturating_mul(2).saturating_add(8);
        if avail_h < touch_min_h {
            return false;
        }
        match (form_factor, orientation) {
            (DeviceFormFactor::Phone, ViewportOrientation::Portrait) => true,
            (DeviceFormFactor::Phone, ViewportOrientation::Landscape) => {
                avail_w < TOUCH_PREFERRED_TARGET_PX.saturating_mul(9)
            }
            _ => avail_w < single_row_min_w,
        }
    }

    /// Computes horizontal control rectangles inside `chrome_bar_rect` in order:
    /// `[tab_drawer_toggle, back, forward, reload_stop, address_bar, new_tab, handoff_switch, emergency_stop, settings_button]`.
    fn compute_all_chrome_controls(
        chrome_bar: Rect,
        form_factor: DeviceFormFactor,
        orientation: ViewportOrientation,
        min_target: u32,
        font_scale: f32,
        two_row: bool,
    ) -> [Rect; 9] {
        if chrome_bar.is_empty() {
            return [Rect::default(); 9];
        }

        if two_row {
            let row_gap = if chrome_bar.height
                >= WCAG_MIN_TOUCH_TARGET_PX.saturating_mul(2).saturating_add(4)
            {
                4_u32
            } else {
                0_u32
            };
            let row_h = chrome_bar.height.saturating_sub(row_gap) / 2;
            let row1 = Rect::new(chrome_bar.x, chrome_bar.y, chrome_bar.width, row_h);
            let row2_y = chrome_bar.y.saturating_add(row_h).saturating_add(row_gap);
            let row2_h = chrome_bar.bottom().saturating_sub(row2_y);
            let row2 = Rect::new(chrome_bar.x, row2_y, chrome_bar.width, row2_h);

            let effective_target = if matches!(
                form_factor,
                DeviceFormFactor::Phone | DeviceFormFactor::Tablet
            ) {
                min_target
                    .min(row_h)
                    .max(WCAG_MIN_TOUCH_TARGET_PX.min(row_h))
            } else {
                min_target.min(row_h)
            };

            let [toggle, addr, handoff, stop, settings] =
                Self::compute_five_controls_in_row(row1, form_factor, effective_target, font_scale);
            let [back, forward, reload_stop, new_tab] =
                Self::compute_four_nav_controls_in_row(row2, effective_target);

            return [
                toggle,
                back,
                forward,
                reload_stop,
                addr,
                new_tab,
                handoff,
                stop,
                settings,
            ];
        }

        let control_h = min_target.min(chrome_bar.height);
        let control_y = chrome_bar
            .y
            .saturating_add(chrome_bar.height.saturating_sub(control_h) / 2);

        let width_scale = f64::from(font_scale.max(1.0));
        let scale_w =
            |base: u32| -> u32 { ((f64::from(base) * width_scale).round() as u32).max(min_target) };

        let nav_w = match form_factor {
            DeviceFormFactor::Desktop => scale_w(32),
            DeviceFormFactor::Tablet => scale_w(44),
            DeviceFormFactor::Phone => {
                if orientation == ViewportOrientation::Landscape {
                    TOUCH_PREFERRED_TARGET_PX.max(WCAG_MIN_TOUCH_TARGET_PX)
                } else {
                    min_target
                }
            }
        };
        let (pref_toggle, pref_handoff, pref_stop, pref_settings) = match form_factor {
            DeviceFormFactor::Desktop => (scale_w(40), scale_w(96), scale_w(88), scale_w(40)),
            DeviceFormFactor::Tablet => (scale_w(44), scale_w(88), scale_w(80), scale_w(44)),
            DeviceFormFactor::Phone => (
                nav_w,
                scale_w(64).min(nav_w.saturating_mul(2)),
                scale_w(60).min(nav_w.saturating_mul(2)),
                nav_w,
            ),
        };

        let avail_w = chrome_bar.width;
        let pref_fixed = pref_toggle
            .saturating_add(nav_w.saturating_mul(4))
            .saturating_add(pref_handoff)
            .saturating_add(pref_stop)
            .saturating_add(pref_settings);
        let pref_needed = pref_fixed
            .saturating_add(min_target)
            .saturating_add(8 * 4) // 8 gaps of 4px
            .saturating_add(8); // 4px horizontal padding on each side

        let (pad_x, gap, widths) = if avail_w >= pref_needed {
            let addr_w = avail_w
                .saturating_sub(8)
                .saturating_sub(32)
                .saturating_sub(pref_fixed);
            (
                4_u32,
                4_u32,
                [
                    pref_toggle,
                    nav_w,
                    nav_w,
                    nav_w,
                    addr_w,
                    nav_w,
                    pref_handoff,
                    pref_stop,
                    pref_settings,
                ],
            )
        } else {
            let floor_target = if avail_w >= min_target.saturating_mul(9) {
                min_target
            } else if avail_w >= TOUCH_PREFERRED_TARGET_PX.saturating_mul(9)
                && matches!(
                    form_factor,
                    DeviceFormFactor::Phone | DeviceFormFactor::Tablet
                )
            {
                TOUCH_PREFERRED_TARGET_PX
            } else if avail_w >= WCAG_MIN_TOUCH_TARGET_PX.saturating_mul(9) {
                WCAG_MIN_TOUCH_TARGET_PX
            } else {
                avail_w / 9
            };

            let min_nine = floor_target.saturating_mul(9);
            if avail_w >= min_nine.saturating_add(16) {
                let addr_w = avail_w
                    .saturating_sub(16)
                    .saturating_sub(floor_target.saturating_mul(8));
                (
                    0_u32,
                    2_u32,
                    [
                        floor_target,
                        floor_target,
                        floor_target,
                        floor_target,
                        addr_w,
                        floor_target,
                        floor_target,
                        floor_target,
                        floor_target,
                    ],
                )
            } else if avail_w >= min_nine {
                let addr_w = avail_w.saturating_sub(floor_target.saturating_mul(8));
                (
                    0_u32,
                    0_u32,
                    [
                        floor_target,
                        floor_target,
                        floor_target,
                        floor_target,
                        addr_w,
                        floor_target,
                        floor_target,
                        floor_target,
                        floor_target,
                    ],
                )
            } else {
                let slot = avail_w / 9;
                let rem = avail_w % 9;
                (
                    0_u32,
                    0_u32,
                    [
                        slot,
                        slot,
                        slot,
                        slot,
                        slot.saturating_add(rem),
                        slot,
                        slot,
                        slot,
                        slot,
                    ],
                )
            }
        };

        let mut rects = [Rect::default(); 9];
        let mut cursor_x = chrome_bar.x.saturating_add(pad_x);
        for (idx, &w) in widths.iter().enumerate() {
            rects[idx] = Rect::new(cursor_x, control_y, w, control_h);
            cursor_x = cursor_x.saturating_add(w).saturating_add(gap);
        }
        rects
    }

    /// Computes horizontal control rectangles for the 5 primary controls inside a single row:
    /// `[tab_drawer_toggle, address_bar, handoff_switch, emergency_stop, settings_button]`.
    fn compute_five_controls_in_row(
        row: Rect,
        form_factor: DeviceFormFactor,
        min_target: u32,
        font_scale: f32,
    ) -> [Rect; 5] {
        if row.is_empty() {
            return [Rect::default(); 5];
        }

        let control_h = min_target.min(row.height);
        let control_y = row
            .y
            .saturating_add(row.height.saturating_sub(control_h) / 2);

        let width_scale = f64::from(font_scale.max(1.0));
        let scale_w =
            |base: u32| -> u32 { ((f64::from(base) * width_scale).round() as u32).max(min_target) };

        let (pref_toggle, pref_handoff, pref_stop, pref_settings) = match form_factor {
            DeviceFormFactor::Desktop => (scale_w(40), scale_w(96), scale_w(88), scale_w(40)),
            DeviceFormFactor::Tablet => (scale_w(44), scale_w(88), scale_w(80), scale_w(44)),
            DeviceFormFactor::Phone => (min_target, scale_w(64), scale_w(60), min_target),
        };

        let avail_w = row.width;
        let pref_fixed = pref_toggle
            .saturating_add(pref_handoff)
            .saturating_add(pref_stop)
            .saturating_add(pref_settings);
        let pref_needed = pref_fixed
            .saturating_add(min_target)
            .saturating_add(4 * 4)
            .saturating_add(8);

        let (pad_x, gap, widths) = if avail_w >= pref_needed {
            let addr_w = avail_w
                .saturating_sub(8)
                .saturating_sub(16)
                .saturating_sub(pref_fixed);
            (
                4_u32,
                4_u32,
                [pref_toggle, addr_w, pref_handoff, pref_stop, pref_settings],
            )
        } else {
            let floor_target = if avail_w >= min_target.saturating_mul(5) {
                min_target
            } else if avail_w >= TOUCH_PREFERRED_TARGET_PX.saturating_mul(5)
                && matches!(
                    form_factor,
                    DeviceFormFactor::Phone | DeviceFormFactor::Tablet
                )
            {
                TOUCH_PREFERRED_TARGET_PX
            } else if avail_w >= WCAG_MIN_TOUCH_TARGET_PX.saturating_mul(5) {
                WCAG_MIN_TOUCH_TARGET_PX
            } else {
                avail_w / 5
            };
            let min_five = floor_target.saturating_mul(5);
            if avail_w >= min_five.saturating_add(8) {
                let addr_w = avail_w
                    .saturating_sub(8)
                    .saturating_sub(floor_target.saturating_mul(4));
                (
                    0_u32,
                    2_u32,
                    [
                        floor_target,
                        addr_w,
                        floor_target,
                        floor_target,
                        floor_target,
                    ],
                )
            } else if avail_w >= min_five {
                let addr_w = avail_w.saturating_sub(floor_target.saturating_mul(4));
                (
                    0_u32,
                    0_u32,
                    [
                        floor_target,
                        addr_w,
                        floor_target,
                        floor_target,
                        floor_target,
                    ],
                )
            } else {
                let slot = avail_w / 5;
                let rem = avail_w % 5;
                (
                    0_u32,
                    0_u32,
                    [slot, slot.saturating_add(rem), slot, slot, slot],
                )
            }
        };

        let mut rects = [Rect::default(); 5];
        let mut cursor_x = row.x.saturating_add(pad_x);
        for (idx, &w) in widths.iter().enumerate() {
            rects[idx] = Rect::new(cursor_x, control_y, w, control_h);
            cursor_x = cursor_x.saturating_add(w).saturating_add(gap);
        }
        rects
    }

    /// Computes horizontal control rectangles for the 4 browsing controls inside a secondary row:
    /// `[back, forward, reload_stop, new_tab]`.
    fn compute_four_nav_controls_in_row(row: Rect, min_target: u32) -> [Rect; 4] {
        if row.is_empty() {
            return [Rect::default(); 4];
        }
        let control_h = min_target.min(row.height);
        let control_y = row
            .y
            .saturating_add(row.height.saturating_sub(control_h) / 2);
        let avail_w = row.width;
        let gap = if avail_w
            >= WCAG_MIN_TOUCH_TARGET_PX
                .saturating_mul(4)
                .saturating_add(12)
        {
            4_u32
        } else {
            0_u32
        };
        let total_gaps = gap.saturating_mul(3);
        let usable_w = avail_w.saturating_sub(total_gaps);
        let slot = usable_w / 4;
        let rem = usable_w % 4;

        let mut rects = [Rect::default(); 4];
        let mut cursor_x = row.x;
        for (idx, rect) in rects.iter_mut().enumerate() {
            let extra = u32::from((idx as u32) < rem);
            let w = slot.saturating_add(extra);
            *rect = Rect::new(cursor_x, control_y, w, control_h);
            cursor_x = cursor_x.saturating_add(w).saturating_add(gap);
        }
        rects
    }

    /// Computes the responsive layout from a [`ViewportSize`] and [`SafeAreaInsets`].
    #[must_use]
    pub fn from_viewport(viewport: ViewportSize, safe_area: SafeAreaInsets) -> Self {
        Self::from_viewport_with_override(viewport, safe_area, None)
    }

    /// Computes the responsive layout from a [`ViewportSize`], [`SafeAreaInsets`], and an
    /// optional explicit [`DeviceFormFactor`] override using a default `font_scale` of `1.0`.
    ///
    /// When `form_factor_override` is `None`, the form factor is inferred via
    /// [`DeviceProfile::from_viewport`].
    #[must_use]
    pub fn from_viewport_with_override(
        viewport: ViewportSize,
        safe_area: SafeAreaInsets,
        form_factor_override: Option<DeviceFormFactor>,
    ) -> Self {
        Self::from_viewport_and_font_scale(viewport, safe_area, form_factor_override, 1.0)
    }

    /// Computes the responsive layout from a [`ViewportSize`], [`SafeAreaInsets`], optional
    /// [`DeviceFormFactor`] override, and accessibility `font_scale`.
    ///
    /// Non-finite or out-of-range values are sanitized to `scale_factor` in `[1.0, 10.0]` and
    /// `font_scale` in `[0.5, 3.0]`. Logical touch targets (`>= 24px`) and chrome bar height
    /// grow proportionally when `font_scale > 1.0`, while all chrome and content rectangles
    /// remain non-overlapping inside the clamped safe area.
    #[must_use]
    pub fn from_viewport_and_font_scale(
        viewport: ViewportSize,
        safe_area: SafeAreaInsets,
        form_factor_override: Option<DeviceFormFactor>,
        font_scale: f32,
    ) -> Self {
        Self::from_viewport_with_options(
            viewport,
            safe_area,
            form_factor_override,
            font_scale,
            false,
        )
    }

    /// Computes the responsive layout with explicit orientation detection, accessibility
    /// `font_scale`, optional [`DeviceFormFactor`] override, and optional docked sidebar
    /// collapse (`tab_sidebar_collapsed`, supported on Tablet and Desktop).
    #[must_use]
    pub fn from_viewport_with_options(
        viewport: ViewportSize,
        safe_area: SafeAreaInsets,
        form_factor_override: Option<DeviceFormFactor>,
        font_scale: f32,
        tab_sidebar_collapsed: bool,
    ) -> Self {
        let scale_factor = sanitize_scale_factor(viewport.scale_factor);
        let font_scale = sanitize_font_scale(font_scale);
        let form_factor = form_factor_override
            .unwrap_or_else(|| DeviceProfile::from_viewport(viewport).form_factor);
        let orientation = ViewportOrientation::from_viewport(viewport);
        let safe_area = Self::clamp_safe_area(viewport, safe_area);

        let (mode, chrome_placement, default_show_sidebar, base_min_touch_target_px) =
            match form_factor {
                DeviceFormFactor::Desktop => (
                    LayoutMode::DesktopMultiPane,
                    ChromePlacement::TopAddressBar,
                    true,
                    32_u32,
                ),
                DeviceFormFactor::Tablet => (
                    LayoutMode::TabletSplitView,
                    ChromePlacement::TopAddressBar,
                    true,
                    44_u32,
                ),
                DeviceFormFactor::Phone => (
                    LayoutMode::PhoneCompactSinglePane,
                    ChromePlacement::BottomReachableBar,
                    false,
                    48_u32,
                ),
            };
        let show_tab_sidebar = default_show_sidebar && !tab_sidebar_collapsed;

        let min_touch_target_px = if font_scale > 1.0 {
            ((f64::from(base_min_touch_target_px) * f64::from(font_scale)).round() as u32)
                .max(WCAG_MIN_TOUCH_TARGET_PX)
        } else {
            base_min_touch_target_px.max(WCAG_MIN_TOUCH_TARGET_PX)
        };
        let min_touch_target_physical_px =
            (f64::from(min_touch_target_px) * f64::from(scale_factor)).round() as u32;
        let chrome_font_size_px = BASE_CHROME_FONT_SIZE_PX * font_scale;

        let safe_area_rect = if viewport.width == 0 || viewport.height == 0 {
            Rect::default()
        } else {
            Rect::new(
                safe_area.left,
                safe_area.top,
                viewport
                    .width
                    .saturating_sub(safe_area.left)
                    .saturating_sub(safe_area.right),
                viewport
                    .height
                    .saturating_sub(safe_area.top)
                    .saturating_sub(safe_area.bottom),
            )
        };

        let bar_padding = (8.0 * f64::from(font_scale.max(1.0))).round() as u32;
        let two_row = !safe_area_rect.is_empty()
            && Self::should_use_two_row_chrome(
                safe_area_rect.width,
                safe_area_rect.height,
                form_factor,
                orientation,
                min_touch_target_px,
            );
        let bar_h = if safe_area_rect.is_empty() {
            0
        } else if two_row {
            // Keep each row at least WCAG 2.2 AA 24px (aiming for min_touch_target_px or >= 44px
            // on touch) while reserving usable vertical space for web_viewport_rect.
            let desired_two_row = min_touch_target_px
                .saturating_mul(2)
                .saturating_add(4)
                .saturating_add(bar_padding);
            let max_bar_h = (safe_area_rect.height / 2).max(
                WCAG_MIN_TOUCH_TARGET_PX
                    .saturating_mul(2)
                    .saturating_add(4)
                    .min(safe_area_rect.height),
            );
            desired_two_row.min(max_bar_h).min(safe_area_rect.height)
        } else {
            let desired_bar_h = min_touch_target_px.saturating_add(bar_padding);
            desired_bar_h.min(safe_area_rect.height)
        };

        let (chrome_bar_rect, tab_sidebar_rect, drawer_panel_rect, web_viewport_rect) =
            if safe_area_rect.is_empty() {
                (
                    Rect::default(),
                    Rect::default(),
                    Rect::default(),
                    Rect::default(),
                )
            } else {
                match chrome_placement {
                    ChromePlacement::TopAddressBar => {
                        let chrome_bar = Rect::new(
                            safe_area_rect.x,
                            safe_area_rect.y,
                            safe_area_rect.width,
                            bar_h,
                        );
                        let content_y = safe_area_rect.y.saturating_add(bar_h);
                        let content_h = safe_area_rect.height.saturating_sub(bar_h);

                        let preferred_sidebar = match form_factor {
                            DeviceFormFactor::Desktop => 260_u32,
                            DeviceFormFactor::Tablet | DeviceFormFactor::Phone => {
                                if orientation == ViewportOrientation::Landscape {
                                    260_u32
                                } else {
                                    220_u32
                                }
                            }
                        };
                        let max_sidebar = safe_area_rect.width / 3;
                        let sidebar_w = if show_tab_sidebar {
                            preferred_sidebar.min(max_sidebar)
                        } else {
                            0
                        };

                        let tab_sidebar =
                            Rect::new(safe_area_rect.x, content_y, sidebar_w, content_h);
                        let web_viewport = Rect::new(
                            safe_area_rect.x.saturating_add(sidebar_w),
                            content_y,
                            safe_area_rect.width.saturating_sub(sidebar_w),
                            content_h,
                        );
                        let drawer_w = 360_u32.min(web_viewport.width / 2).min(web_viewport.width);
                        let drawer_x = web_viewport.right().saturating_sub(drawer_w);
                        let drawer_panel = Rect::new(drawer_x, content_y, drawer_w, content_h);
                        (chrome_bar, tab_sidebar, drawer_panel, web_viewport)
                    }
                    ChromePlacement::BottomReachableBar => {
                        let web_h = safe_area_rect.height.saturating_sub(bar_h);
                        let chrome_y = safe_area_rect.y.saturating_add(web_h);
                        let chrome_bar =
                            Rect::new(safe_area_rect.x, chrome_y, safe_area_rect.width, bar_h);
                        let web_viewport = Rect::new(
                            safe_area_rect.x,
                            safe_area_rect.y,
                            safe_area_rect.width,
                            web_h,
                        );
                        // Phone slide-over tab drawer overlays the left side of the web viewport
                        // above the bottom chrome bar when opened.
                        let drawer_w = if orientation == ViewportOrientation::Landscape {
                            ((u64::from(safe_area_rect.width) * 2) / 5)
                                .min(360)
                                .min(u64::from(safe_area_rect.width))
                                as u32
                        } else {
                            ((u64::from(safe_area_rect.width) * 4) / 5)
                                .min(320)
                                .min(u64::from(safe_area_rect.width))
                                as u32
                        };
                        let tab_drawer =
                            Rect::new(safe_area_rect.x, safe_area_rect.y, drawer_w, web_h);
                        // Phone utility drawer docks as a bottom sheet above chrome_bar_rect.
                        let sheet_h = ((u64::from(web_h) * 3) / 4).min(u64::from(web_h)) as u32;
                        let sheet_y = web_viewport.bottom().saturating_sub(sheet_h);
                        let drawer_panel =
                            Rect::new(safe_area_rect.x, sheet_y, safe_area_rect.width, sheet_h);
                        (chrome_bar, tab_drawer, drawer_panel, web_viewport)
                    }
                }
            };

        let [
            tab_drawer_toggle_rect,
            back_button_rect,
            forward_button_rect,
            reload_stop_button_rect,
            address_bar_rect,
            new_tab_button_rect,
            handoff_switch_rect,
            emergency_stop_rect,
            settings_button_rect,
        ] = Self::compute_all_chrome_controls(
            chrome_bar_rect,
            form_factor,
            orientation,
            min_touch_target_px,
            font_scale,
            two_row,
        );

        let scale_metrics = LayoutScaleMetrics {
            scale_factor,
            font_scale,
            chrome_font_size_px,
            chrome_bar_height_px: bar_h,
            min_touch_target_physical_px,
        };

        Self {
            viewport,
            form_factor,
            orientation,
            mode,
            chrome_placement,
            show_tab_sidebar,
            tab_sidebar_collapsed,
            min_touch_target_px,
            scale_metrics,
            safe_area,
            safe_area_rect,
            chrome_bar_rect,
            back_button_rect,
            forward_button_rect,
            reload_stop_button_rect,
            new_tab_button_rect,
            address_bar_rect,
            handoff_switch_rect,
            emergency_stop_rect,
            settings_button_rect,
            tab_drawer_toggle_rect,
            tab_sidebar_rect,
            drawer_panel_rect,
            web_viewport_rect,
        }
    }

    /// Returns the deterministic sequential focus order for this layout (WCAG 2.2 SC 2.4.3).
    ///
    /// Excludes [`ChromeFocusTarget::TabTree`] when [`Self::show_tab_sidebar`] is `false`.
    #[must_use]
    pub const fn focus_landmarks(&self) -> &[ChromeFocusTarget] {
        match (self.form_factor, self.show_tab_sidebar) {
            (DeviceFormFactor::Phone, false) => &PHONE_FOCUS_LANDMARKS,
            (DeviceFormFactor::Phone, true) => &PHONE_WITH_SIDEBAR_FOCUS_LANDMARKS,
            (DeviceFormFactor::Desktop | DeviceFormFactor::Tablet, false) => {
                &DESKTOP_WITHOUT_SIDEBAR_FOCUS_LANDMARKS
            }
            (DeviceFormFactor::Desktop | DeviceFormFactor::Tablet, true) => {
                &DESKTOP_FOCUS_LANDMARKS
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapts_layout_mode_and_chrome_placement_across_phone_tablet_desktop() {
        let phone = ResponsiveLayout::from_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(phone.mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(phone.chrome_placement, ChromePlacement::BottomReachableBar);
        assert!(!phone.show_tab_sidebar);
        assert!(phone.min_touch_target_px >= 48);
        assert_eq!(phone.focus_landmarks()[0], ChromeFocusTarget::WebViewport);
        assert!(
            !phone
                .focus_landmarks()
                .contains(&ChromeFocusTarget::TabTree),
            "TabTree must be excluded from phone focus cycle while show_tab_sidebar is false"
        );
        assert!(phone.focus_landmarks().contains(&ChromeFocusTarget::UrlBar));

        let tablet = ResponsiveLayout::from_viewport(
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(tablet.mode, LayoutMode::TabletSplitView);
        assert_eq!(tablet.chrome_placement, ChromePlacement::TopAddressBar);
        assert!(tablet.min_touch_target_px >= 24);
        assert_eq!(tablet.focus_landmarks()[0], ChromeFocusTarget::UrlBar);

        let desktop = ResponsiveLayout::from_viewport(
            ViewportSize::new(1440, 900, 1.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(desktop.mode, LayoutMode::DesktopMultiPane);
        assert!(desktop.show_tab_sidebar);
        assert!(desktop.min_touch_target_px >= 24);
        assert_eq!(desktop.focus_landmarks()[0], ChromeFocusTarget::UrlBar);
    }

    #[test]
    fn all_layouts_satisfy_wcag_target_size_minimum_and_unique_landmarks() {
        for (viewport, expected_len) in [
            (ViewportSize::new(1440, 900, 1.0), 6),
            (ViewportSize::new(820, 1180, 2.0), 6),
            (ViewportSize::new(390, 844, 3.0), 5),
        ] {
            let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
            assert!(
                layout.min_touch_target_px >= 24,
                "WCAG 2.2 SC 2.5.8 requires at least 24px minimum target size"
            );
            let landmarks = layout.focus_landmarks();
            assert_eq!(landmarks.len(), expected_len);
            for (idx, target) in landmarks.iter().enumerate() {
                assert!(
                    !landmarks[idx + 1..].contains(target),
                    "focus_landmarks must not contain duplicate targets"
                );
            }
        }
    }

    #[test]
    fn rect_contains_rejects_non_finite_negative_and_out_of_bounds_coordinates() {
        let rect = Rect::new(10, 20, 100, 50);
        assert!(rect.contains(10.0, 20.0));
        assert!(rect.contains(109.99, 69.99));
        assert!(!rect.contains(110.0, 20.0));
        assert!(!rect.contains(10.0, 70.0));
        assert!(!rect.contains(9.99, 20.0));
        assert!(!rect.contains(-1.0, 25.0));
        assert!(!rect.contains(15.0, -0.01));
        assert!(!rect.contains(f32::NAN, 25.0));
        assert!(!rect.contains(15.0, f32::NAN));
        assert!(!rect.contains(f32::INFINITY, 25.0));
        assert!(!rect.contains(15.0, f32::NEG_INFINITY));

        let empty = Rect::new(10, 20, 0, 50);
        assert!(!empty.contains(10.0, 20.0));

        // Large u32 coordinates must never overflow or panic.
        let extreme = Rect::new(u32::MAX - 10, u32::MAX - 10, 100, 100);
        assert!(!extreme.contains(0.0, 0.0));
        assert!(!extreme.contains(f32::MAX, f32::MAX));
    }

    #[test]
    fn computes_non_overlapping_safe_area_chrome_geometry_across_profiles() {
        let cases = [
            (
                ViewportSize::new(390, 844, 3.0),
                SafeAreaInsets {
                    top: 47,
                    bottom: 34,
                    left: 0,
                    right: 0,
                },
                48_u32,
            ),
            (
                ViewportSize::new(820, 1180, 2.0),
                SafeAreaInsets {
                    top: 24,
                    bottom: 20,
                    left: 0,
                    right: 0,
                },
                44_u32,
            ),
            (
                ViewportSize::new(1440, 900, 1.0),
                SafeAreaInsets::default(),
                32_u32,
            ),
        ];

        for (viewport, safe_area, expected_min_target) in cases {
            let layout = ResponsiveLayout::from_viewport(viewport, safe_area);
            assert_eq!(layout.viewport, viewport);
            assert_eq!(layout.min_touch_target_px, expected_min_target);
            assert!(!layout.safe_area_rect.is_empty());

            // Chrome bar and web viewport are strictly inside safe_area_rect and non-overlapping.
            assert!(layout.safe_area_rect.contains_rect(&layout.chrome_bar_rect));
            assert!(
                layout
                    .safe_area_rect
                    .contains_rect(&layout.web_viewport_rect)
            );
            assert!(
                layout
                    .safe_area_rect
                    .contains_rect(&layout.tab_sidebar_rect)
            );
            assert!(!layout.chrome_bar_rect.intersects(&layout.web_viewport_rect));
            assert!(!layout.chrome_bar_rect.intersects(&layout.tab_sidebar_rect));

            if layout.show_tab_sidebar {
                assert!(
                    !layout
                        .tab_sidebar_rect
                        .intersects(&layout.web_viewport_rect)
                );
                assert_eq!(layout.chrome_bar_rect.y, layout.safe_area_rect.y);
            } else {
                assert_eq!(
                    layout.chrome_bar_rect.bottom(),
                    layout.safe_area_rect.bottom()
                );
            }

            // All 5 interactive chrome bar controls are strictly inside chrome_bar_rect,
            // mutually non-overlapping, and satisfy min_touch_target_px.
            let controls = [
                layout.tab_drawer_toggle_rect,
                layout.address_bar_rect,
                layout.handoff_switch_rect,
                layout.emergency_stop_rect,
                layout.settings_button_rect,
            ];
            for (i, ctrl) in controls.iter().enumerate() {
                assert!(layout.chrome_bar_rect.contains_rect(ctrl));
                assert!(ctrl.width >= expected_min_target);
                assert!(ctrl.height >= expected_min_target);
                for other in &controls[i + 1..] {
                    assert!(!ctrl.intersects(other));
                }
            }
        }
    }

    #[test]
    fn from_viewport_with_override_applies_explicit_form_factor() {
        let desktop_vp = ViewportSize::new(1440, 900, 1.0);
        let forced_phone = ResponsiveLayout::from_viewport_with_override(
            desktop_vp,
            SafeAreaInsets::default(),
            Some(DeviceFormFactor::Phone),
        );
        assert_eq!(forced_phone.form_factor, DeviceFormFactor::Phone);
        assert_eq!(forced_phone.mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(
            forced_phone.chrome_placement,
            ChromePlacement::BottomReachableBar
        );
        assert!(!forced_phone.show_tab_sidebar);
        assert_eq!(forced_phone.min_touch_target_px, 48);
        assert!(
            !forced_phone
                .focus_landmarks()
                .contains(&ChromeFocusTarget::TabTree)
        );

        let phone_vp = ViewportSize::new(390, 844, 3.0);
        let forced_desktop = ResponsiveLayout::from_viewport_with_override(
            phone_vp,
            SafeAreaInsets::default(),
            Some(DeviceFormFactor::Desktop),
        );
        assert_eq!(forced_desktop.form_factor, DeviceFormFactor::Desktop);
        assert_eq!(forced_desktop.mode, LayoutMode::DesktopMultiPane);
        assert!(forced_desktop.show_tab_sidebar);
        assert_eq!(forced_desktop.min_touch_target_px, 32);
    }

    #[test]
    fn clamps_extreme_and_overflowing_safe_area_insets() {
        let viewport = ViewportSize::new(390, 844, 3.0);

        let max_insets = ResponsiveLayout::from_viewport(
            viewport,
            SafeAreaInsets {
                top: u32::MAX,
                bottom: u32::MAX,
                left: u32::MAX,
                right: u32::MAX,
            },
        );
        assert!(
            max_insets
                .safe_area
                .top
                .saturating_add(max_insets.safe_area.bottom)
                < viewport.height
        );
        assert!(
            max_insets
                .safe_area
                .left
                .saturating_add(max_insets.safe_area.right)
                < viewport.width
        );
        assert_eq!(max_insets.safe_area.top, 843);
        assert_eq!(max_insets.safe_area.bottom, 0);
        assert_eq!(max_insets.safe_area.left, 389);
        assert_eq!(max_insets.safe_area.right, 0);

        let oversized = ResponsiveLayout::from_viewport(
            viewport,
            SafeAreaInsets {
                top: 500,
                bottom: 500,
                left: 300,
                right: 300,
            },
        );
        assert_eq!(oversized.safe_area.top, 500);
        assert_eq!(oversized.safe_area.bottom, 343);
        assert_eq!(oversized.safe_area.left, 300);
        assert_eq!(oversized.safe_area.right, 89);
        assert!(oversized.safe_area.top + oversized.safe_area.bottom < viewport.height);
        assert!(oversized.safe_area.left + oversized.safe_area.right < viewport.width);

        let tiny = ResponsiveLayout::from_viewport(
            ViewportSize::new(1, 1, 1.0),
            SafeAreaInsets {
                top: 10,
                bottom: 10,
                left: 10,
                right: 10,
            },
        );
        assert_eq!(tiny.safe_area, SafeAreaInsets::default());

        let zero_literal = ResponsiveLayout::from_viewport(
            ViewportSize {
                width: 0,
                height: 0,
                scale_factor: 1.0,
            },
            SafeAreaInsets {
                top: 10,
                bottom: 10,
                left: 10,
                right: 10,
            },
        );
        assert_eq!(zero_literal.safe_area, SafeAreaInsets::default());
    }

    #[test]
    fn from_viewport_and_font_scale_scales_targets_chrome_and_keeps_rects_non_overlapping() {
        let cases = [
            (
                ViewportSize::new(1440, 900, 2.0),
                SafeAreaInsets::default(),
                32_u32,
                64_u32,
                128_u32,
            ),
            (
                ViewportSize::new(820, 1180, 2.0),
                SafeAreaInsets {
                    top: 24,
                    bottom: 20,
                    left: 0,
                    right: 0,
                },
                44_u32,
                88_u32,
                176_u32,
            ),
            (
                ViewportSize::new(390, 844, 3.0),
                SafeAreaInsets {
                    top: 47,
                    bottom: 34,
                    left: 0,
                    right: 0,
                },
                48_u32,
                96_u32,
                288_u32,
            ),
        ];

        for (viewport, safe_area, base_target, expected_zoom_target, expected_physical) in cases {
            let base = ResponsiveLayout::from_viewport(viewport, safe_area);
            let zoomed =
                ResponsiveLayout::from_viewport_and_font_scale(viewport, safe_area, None, 2.0);

            assert_eq!(base.min_touch_target_px, base_target);
            assert_eq!(zoomed.min_touch_target_px, expected_zoom_target);
            assert_eq!(zoomed.form_factor, base.form_factor);
            assert_eq!(zoomed.mode, base.mode);
            assert!((zoomed.scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
            assert!(
                (zoomed.scale_metrics.scale_factor - viewport.scale_factor).abs() < f32::EPSILON
            );
            assert!(
                (zoomed.scale_metrics.chrome_font_size_px
                    - base.scale_metrics.chrome_font_size_px * 2.0)
                    .abs()
                    < f32::EPSILON
            );
            assert!(
                zoomed.scale_metrics.chrome_bar_height_px > base.scale_metrics.chrome_bar_height_px
            );
            assert_eq!(
                zoomed.scale_metrics.chrome_bar_height_px,
                zoomed.chrome_bar_rect.height
            );
            assert_eq!(
                zoomed.scale_metrics.min_touch_target_physical_px,
                expected_physical
            );

            assert!(zoomed.safe_area_rect.contains_rect(&zoomed.chrome_bar_rect));
            assert!(
                zoomed
                    .safe_area_rect
                    .contains_rect(&zoomed.web_viewport_rect)
            );
            assert!(
                zoomed
                    .safe_area_rect
                    .contains_rect(&zoomed.tab_sidebar_rect)
            );
            assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.web_viewport_rect));
            assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.tab_sidebar_rect));
            if zoomed.show_tab_sidebar {
                assert!(
                    !zoomed
                        .tab_sidebar_rect
                        .intersects(&zoomed.web_viewport_rect)
                );
            }

            let controls = [
                zoomed.tab_drawer_toggle_rect,
                zoomed.address_bar_rect,
                zoomed.handoff_switch_rect,
                zoomed.emergency_stop_rect,
                zoomed.settings_button_rect,
            ];
            for (i, ctrl) in controls.iter().enumerate() {
                assert!(zoomed.chrome_bar_rect.contains_rect(ctrl));
                for other in &controls[i + 1..] {
                    assert!(!ctrl.intersects(other));
                }
            }
        }
    }

    #[test]
    fn physical_touch_target_scales_proportionally_for_2x_and_3x_hidpi_across_profiles() {
        for (width, height, expected_logical) in [
            (1440_u32, 900_u32, 32_u32),
            (820_u32, 1180_u32, 44_u32),
            (390_u32, 844_u32, 48_u32),
        ] {
            let s1 = ResponsiveLayout::from_viewport(
                ViewportSize::new(width, height, 1.0),
                SafeAreaInsets::default(),
            );
            let s2 = ResponsiveLayout::from_viewport(
                ViewportSize::new(width, height, 2.0),
                SafeAreaInsets::default(),
            );
            let s3 = ResponsiveLayout::from_viewport(
                ViewportSize::new(width, height, 3.0),
                SafeAreaInsets::default(),
            );

            assert_eq!(
                s1.scale_metrics.min_touch_target_physical_px,
                expected_logical
            );
            assert_eq!(
                s2.scale_metrics.min_touch_target_physical_px,
                expected_logical * 2
            );
            assert_eq!(
                s3.scale_metrics.min_touch_target_physical_px,
                expected_logical * 3
            );
        }
    }

    #[test]
    fn sanitizes_non_finite_and_out_of_range_scale_and_font_scale_values() {
        for (raw_scale, expected_scale) in [
            (f32::NAN, 1.0),
            (f32::INFINITY, 1.0),
            (f32::NEG_INFINITY, 1.0),
            (-3.0, 1.0),
            (0.25, 1.0),
            (2.5, 2.5),
            (15.0, 10.0),
        ] {
            for (raw_font, expected_font) in [
                (f32::NAN, 1.0),
                (f32::INFINITY, 1.0),
                (f32::NEG_INFINITY, 1.0),
                (-1.0, 0.5),
                (0.2, 0.5),
                (2.0, 2.0),
                (9.0, 3.0),
            ] {
                let layout = ResponsiveLayout::from_viewport_and_font_scale(
                    ViewportSize {
                        width: 1280,
                        height: 800,
                        scale_factor: raw_scale,
                    },
                    SafeAreaInsets::default(),
                    None,
                    raw_font,
                );
                assert!(layout.scale_metrics.scale_factor.is_finite());
                assert!(layout.scale_metrics.font_scale.is_finite());
                assert!(layout.scale_metrics.chrome_font_size_px.is_finite());
                assert!((layout.scale_metrics.scale_factor - expected_scale).abs() < f32::EPSILON);
                assert!((layout.scale_metrics.font_scale - expected_font).abs() < f32::EPSILON);
                assert!(
                    layout.min_touch_target_px >= 24,
                    "WCAG 2.2 SC 2.5.8 minimum must hold even at reduced font_scale"
                );
            }
        }
    }

    #[test]
    fn orientation_detection_tablet_sidebar_collapse_and_phone_200_zoom_ergonomics() {
        // Portrait vs Landscape orientation detection.
        let phone_portrait = ResponsiveLayout::from_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(phone_portrait.orientation, ViewportOrientation::Portrait);
        assert_eq!(phone_portrait.mode, LayoutMode::PhoneCompactSinglePane);

        let phone_landscape = ResponsiveLayout::from_viewport_with_override(
            ViewportSize::new(844, 390, 3.0),
            SafeAreaInsets {
                top: 0,
                bottom: 21,
                left: 44,
                right: 44,
            },
            Some(DeviceFormFactor::Phone),
        );
        assert_eq!(phone_landscape.orientation, ViewportOrientation::Landscape);
        assert_eq!(phone_landscape.mode, LayoutMode::PhoneCompactSinglePane);
        assert!(
            phone_landscape
                .safe_area_rect
                .contains_rect(&phone_landscape.chrome_bar_rect)
        );
        assert!(
            phone_landscape
                .safe_area_rect
                .contains_rect(&phone_landscape.web_viewport_rect)
        );

        // Phone at 200% zoom: every chrome control must be non-overlapping and strictly >= 24px.
        let phone_200 = ResponsiveLayout::from_viewport_and_font_scale(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
            None,
            2.0,
        );
        let controls = [
            phone_200.back_button_rect,
            phone_200.forward_button_rect,
            phone_200.reload_stop_button_rect,
            phone_200.new_tab_button_rect,
            phone_200.tab_drawer_toggle_rect,
            phone_200.address_bar_rect,
            phone_200.handoff_switch_rect,
            phone_200.emergency_stop_rect,
            phone_200.settings_button_rect,
        ];
        for (i, rect) in controls.iter().enumerate() {
            assert!(
                phone_200.chrome_bar_rect.contains_rect(rect),
                "control {i} must stay within chrome_bar_rect: {rect:?}"
            );
            assert!(
                rect.width >= 24 && rect.height >= 24,
                "control {i} must satisfy WCAG 2.2 AA >= 24px at 200% zoom: {rect:?}"
            );
            for other in &controls[i + 1..] {
                assert!(
                    !rect.intersects(other),
                    "controls must not overlap at 200% zoom: {rect:?} vs {other:?}"
                );
            }
        }
        assert!(phone_200.web_viewport_rect.height > 0);

        // Tablet sidebar collapse expands web_viewport_rect to full safe_area width.
        let tablet_open = ResponsiveLayout::from_viewport_with_options(
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets::default(),
            None,
            1.0,
            false,
        );
        assert_eq!(tablet_open.mode, LayoutMode::TabletSplitView);
        assert!(tablet_open.show_tab_sidebar);
        assert!(!tablet_open.tab_sidebar_collapsed);
        assert!(tablet_open.tab_sidebar_rect.width > 0);

        let tablet_collapsed = ResponsiveLayout::from_viewport_with_options(
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets::default(),
            None,
            1.0,
            true,
        );
        assert_eq!(tablet_collapsed.mode, LayoutMode::TabletSplitView);
        assert!(!tablet_collapsed.show_tab_sidebar);
        assert!(tablet_collapsed.tab_sidebar_collapsed);
        assert_eq!(tablet_collapsed.tab_sidebar_rect.width, 0);
        assert_eq!(
            tablet_collapsed.web_viewport_rect.width,
            tablet_collapsed.safe_area_rect.width
        );
        assert!(tablet_collapsed.web_viewport_rect.width > tablet_open.web_viewport_rect.width);
    }
}
