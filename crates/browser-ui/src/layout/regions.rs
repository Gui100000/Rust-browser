use browser_core::{DeviceFormFactor, ViewportSize};
use serde::{Deserialize, Serialize};

use super::ResponsiveLayout;
use super::orientation::{
    SafeAreaInsets, TOUCH_PREFERRED_TARGET_PX, ViewportOrientation, WCAG_MIN_TOUCH_TARGET_PX,
};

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

impl ResponsiveLayout {
    /// Clamps safe-area insets with saturating arithmetic so vertical insets remain below
    /// `viewport.height` and horizontal insets remain below `viewport.width`.
    pub(super) const fn clamp_safe_area(
        viewport: ViewportSize,
        safe_area: SafeAreaInsets,
    ) -> SafeAreaInsets {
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
    pub(super) fn should_use_two_row_chrome(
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
    pub(super) fn compute_all_chrome_controls(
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
}
