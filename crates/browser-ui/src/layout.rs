use browser_core::{DeviceFormFactor, DeviceProfile, ViewportSize};
use serde::{Deserialize, Serialize};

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
            },
            DeviceFormFactor::Tablet => Self {
                form_factor: DeviceFormFactor::Tablet,
                mode: LayoutMode::TabletSplitView,
                chrome_placement: ChromePlacement::TopAddressBar,
                show_tab_sidebar: true,
                min_touch_target_px: 44,
                safe_area,
            },
            DeviceFormFactor::Phone => Self {
                form_factor: DeviceFormFactor::Phone,
                mode: LayoutMode::PhoneCompactSinglePane,
                chrome_placement: ChromePlacement::BottomReachableBar,
                show_tab_sidebar: false,
                min_touch_target_px: 48,
                safe_area,
            },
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

        let tablet =
            ResponsiveLayout::from_viewport(ViewportSize::new(820, 1180, 2.0), SafeAreaInsets::default());
        assert_eq!(tablet.mode, LayoutMode::TabletSplitView);
        assert_eq!(tablet.chrome_placement, ChromePlacement::TopAddressBar);

        let desktop =
            ResponsiveLayout::from_viewport(ViewportSize::new(1440, 900, 1.0), SafeAreaInsets::default());
        assert_eq!(desktop.mode, LayoutMode::DesktopMultiPane);
        assert!(desktop.show_tab_sidebar);
    }
}
