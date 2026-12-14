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
    TopAddressBar,
    BottomReachableBar,
}

/// Safe-area insets for notches, rounded corners, and gesture navigation bars on mobile/tablet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SafeAreaInsets {
    pub top: u32,
    pub bottom: u32,
    pub left: u32,
    pub right: u32,
}

/// Computed responsive layout configuration for a given viewport.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ResponsiveLayout {
    pub form_factor: DeviceFormFactor,
    pub mode: LayoutMode,
    pub chrome_placement: ChromePlacement,
    pub show_tab_sidebar: bool,
    pub min_touch_target_px: u32,
    pub safe_area: SafeAreaInsets,
    #[serde(default = "default_focus_landmarks")]
    pub focus_landmarks: [ChromeFocusTarget; 6],
}

impl ResponsiveLayout {
    /// Computes the responsive layout from a [`ViewportSize`] and [`SafeAreaInsets`].
    #[must_use]
    pub fn from_viewport(viewport: ViewportSize, safe_area: SafeAreaInsets) -> Self {
        let profile = DeviceProfile::from_viewport(viewport);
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
}
