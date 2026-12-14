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

/// Compact phone bottom-chrome focus order placing primary content before bottom chrome.
const PHONE_FOCUS_LANDMARKS: [ChromeFocusTarget; 6] = [
    ChromeFocusTarget::WebViewport,
    ChromeFocusTarget::UrlBar,
    ChromeFocusTarget::TabTree,
    ChromeFocusTarget::HandoffSwitch,
    ChromeFocusTarget::EmergencyStopButton,
    ChromeFocusTarget::SettingsPanel,
];

const fn default_focus_landmarks() -> [ChromeFocusTarget; 6] {
    DESKTOP_FOCUS_LANDMARKS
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

/// Computed responsive layout configuration for a given viewport.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ResponsiveLayout {
    /// Detected device form factor (`Desktop`, `Tablet`, or `Phone`).
    pub form_factor: DeviceFormFactor,
    /// Active responsive layout mode derived from [`Self::form_factor`].
    pub mode: LayoutMode,
    /// Ergonomic placement of primary navigation chrome.
    pub chrome_placement: ChromePlacement,
    /// Whether the vertical tree-tab sidebar is persistently visible.
    pub show_tab_sidebar: bool,
    /// Minimum interactive target dimension in logical pixels (satisfies WCAG 2.2 SC 2.5.8).
    pub min_touch_target_px: u32,
    /// Safe-area insets clamped to fit strictly within the viewport dimensions.
    pub safe_area: SafeAreaInsets,
    /// Deterministic sequential keyboard focus order across browser chrome landmarks.
    #[serde(default = "default_focus_landmarks")]
    pub focus_landmarks: [ChromeFocusTarget; 6],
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

    /// Computes the responsive layout from a [`ViewportSize`] and [`SafeAreaInsets`].
    #[must_use]
    pub fn from_viewport(viewport: ViewportSize, safe_area: SafeAreaInsets) -> Self {
        let profile = DeviceProfile::from_viewport(viewport);
        let safe_area = Self::clamp_safe_area(viewport, safe_area);
        match profile.form_factor {
            DeviceFormFactor::Desktop => Self {
                form_factor: DeviceFormFactor::Desktop,
                mode: LayoutMode::DesktopMultiPane,
                chrome_placement: ChromePlacement::TopAddressBar,
                show_tab_sidebar: true,
                min_touch_target_px: 32,
                safe_area,
                focus_landmarks: DESKTOP_FOCUS_LANDMARKS,
            },
            DeviceFormFactor::Tablet => Self {
                form_factor: DeviceFormFactor::Tablet,
                mode: LayoutMode::TabletSplitView,
                chrome_placement: ChromePlacement::TopAddressBar,
                show_tab_sidebar: true,
                min_touch_target_px: 44,
                safe_area,
                focus_landmarks: DESKTOP_FOCUS_LANDMARKS,
            },
            DeviceFormFactor::Phone => Self {
                form_factor: DeviceFormFactor::Phone,
                mode: LayoutMode::PhoneCompactSinglePane,
                chrome_placement: ChromePlacement::BottomReachableBar,
                show_tab_sidebar: false,
                min_touch_target_px: 48,
                safe_area,
                focus_landmarks: PHONE_FOCUS_LANDMARKS,
            },
        }
    }

    /// Returns the deterministic sequential focus order for this layout (WCAG 2.2 SC 2.4.3).
    #[must_use]
    pub const fn focus_landmarks(&self) -> &[ChromeFocusTarget] {
        &self.focus_landmarks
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
        assert!(phone.focus_landmarks().contains(&ChromeFocusTarget::TabTree));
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
        for viewport in [
            ViewportSize::new(1440, 900, 1.0),
            ViewportSize::new(820, 1180, 2.0),
            ViewportSize::new(390, 844, 3.0),
        ] {
            let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
            assert!(
                layout.min_touch_target_px >= 24,
                "WCAG 2.2 SC 2.5.8 requires at least 24px minimum target size"
            );
            let landmarks = layout.focus_landmarks();
            assert_eq!(landmarks.len(), 6);
            for (idx, target) in landmarks.iter().enumerate() {
                assert!(
                    !landmarks[idx + 1..].contains(target),
                    "focus_landmarks must not contain duplicate targets"
                );
            }
        }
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
        assert!(max_insets.safe_area.top.saturating_add(max_insets.safe_area.bottom) < viewport.height);
        assert!(max_insets.safe_area.left.saturating_add(max_insets.safe_area.right) < viewport.width);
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
}
