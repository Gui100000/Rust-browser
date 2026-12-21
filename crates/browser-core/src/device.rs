//! Cross-device form-factor, viewport, and ergonomic capability abstractions.
//!
//! Classifies viewports by shortest logical side into [`DeviceFormFactor::Phone`] (`< 600px`),
//! [`DeviceFormFactor::Tablet`] (`600..900px`), and [`DeviceFormFactor::Desktop`] (`>= 900px`),
//! while retaining [`DeviceFormFactor::from_logical_width`] for width-only callers,
//! without depending on platform-specific GUI toolkits.

use serde::{Deserialize, Serialize};

/// Target device form-factor abstraction supporting PC, Tablet, and Phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFormFactor {
    /// Traditional desktop or laptop environment with pointer + keyboard.
    Desktop,
    /// Medium-screen touch-first or hybrid tablet environment.
    Tablet,
    /// Compact mobile phone environment with reachability constraints.
    Phone,
}

impl DeviceFormFactor {
    /// Classifies a logical viewport width (in CSS pixels) into a form factor.
    #[must_use]
    pub const fn from_logical_width(width: u32) -> Self {
        if width < 600 {
            Self::Phone
        } else if width < 1024 {
            Self::Tablet
        } else {
            Self::Desktop
        }
    }

    /// Classifies a logical viewport into a form factor using its shortest logical side
    /// (`min(width, height)`): `< 600px` -> [`Self::Phone`], `600..900px` -> [`Self::Tablet`],
    /// and `>= 900px` -> [`Self::Desktop`].
    #[must_use]
    pub const fn from_viewport(viewport: ViewportSize) -> Self {
        let shortest = if viewport.width < viewport.height {
            viewport.width
        } else {
            viewport.height
        };
        if shortest < 600 {
            Self::Phone
        } else if shortest < 900 {
            Self::Tablet
        } else {
            Self::Desktop
        }
    }
}

/// Logical viewport dimensions and display scale factor.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewportSize {
    /// Logical viewport width in CSS pixels (clamped to at least `1` by [`ViewportSize::new`]).
    pub width: u32,
    /// Logical viewport height in CSS pixels (clamped to at least `1` by [`ViewportSize::new`]).
    pub height: u32,
    /// Display pixel density scale factor (sanitized to `1.0..=10.0` by [`ViewportSize::new`]).
    pub scale_factor: f32,
}

impl ViewportSize {
    /// Creates a new viewport size with dimensions clamped to at least `1` and
    /// `scale_factor` sanitized to `[1.0, 10.0]` (replacing non-finite values with `1.0`).
    #[must_use]
    pub fn new(width: u32, height: u32, scale_factor: f32) -> Self {
        let sanitized_scale = if scale_factor.is_finite() {
            scale_factor.clamp(1.0, 10.0)
        } else {
            1.0
        };
        Self {
            width: width.max(1),
            height: height.max(1),
            scale_factor: sanitized_scale,
        }
    }
}

/// Input and ergonomic capabilities for a device profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapabilities {
    /// Whether the device supports direct touch input.
    pub has_touch: bool,
    /// Whether the device has a precision pointer such as a mouse or trackpad.
    pub has_pointer: bool,
    /// Whether a physical hardware keyboard is available by default.
    pub has_hardware_keyboard: bool,
    /// Whether the platform supports multiple simultaneous browser windows.
    pub supports_multi_window: bool,
}

/// Combined device profile used across `browser-core`, `browser-ui`, and `browser-app`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DeviceProfile {
    /// Classified target form factor (`Desktop`, `Tablet`, or `Phone`).
    pub form_factor: DeviceFormFactor,
    /// Logical viewport dimensions and display scale factor.
    pub viewport: ViewportSize,
    /// Input and windowing capabilities associated with the device.
    pub capabilities: DeviceCapabilities,
}

impl DeviceProfile {
    /// Builds a default device profile inferred from viewport dimensions.
    #[must_use]
    pub fn from_viewport(viewport: ViewportSize) -> Self {
        let form_factor = DeviceFormFactor::from_viewport(viewport);
        let capabilities = match form_factor {
            DeviceFormFactor::Desktop => DeviceCapabilities {
                has_touch: false,
                has_pointer: true,
                has_hardware_keyboard: true,
                supports_multi_window: true,
            },
            DeviceFormFactor::Tablet => DeviceCapabilities {
                has_touch: true,
                has_pointer: true,
                has_hardware_keyboard: false,
                supports_multi_window: true,
            },
            DeviceFormFactor::Phone => DeviceCapabilities {
                has_touch: true,
                has_pointer: false,
                has_hardware_keyboard: false,
                supports_multi_window: false,
            },
        };
        Self {
            form_factor,
            viewport,
            capabilities,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_phone_tablet_and_desktop_breakpoints() {
        assert_eq!(
            DeviceFormFactor::from_logical_width(390),
            DeviceFormFactor::Phone
        );
        assert_eq!(
            DeviceFormFactor::from_logical_width(599),
            DeviceFormFactor::Phone
        );
        assert_eq!(
            DeviceFormFactor::from_logical_width(600),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_logical_width(820),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_logical_width(1024),
            DeviceFormFactor::Desktop
        );
        assert_eq!(
            DeviceFormFactor::from_logical_width(1920),
            DeviceFormFactor::Desktop
        );
    }

    #[test]
    fn derives_capabilities_for_each_form_factor() {
        let phone = DeviceProfile::from_viewport(ViewportSize::new(390, 844, 3.0));
        assert!(phone.capabilities.has_touch);
        assert!(!phone.capabilities.supports_multi_window);

        let desktop = DeviceProfile::from_viewport(ViewportSize::new(1440, 900, 2.0));
        assert_eq!(desktop.form_factor, DeviceFormFactor::Desktop);
        assert!(desktop.capabilities.has_pointer);
        assert!(desktop.capabilities.has_hardware_keyboard);
    }

    #[test]
    fn classifies_viewports_by_shortest_logical_side_across_orientations() {
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(390, 844, 3.0)),
            DeviceFormFactor::Phone
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(844, 390, 3.0)),
            DeviceFormFactor::Phone
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(1200, 599, 2.0)),
            DeviceFormFactor::Phone
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(600, 1200, 2.0)),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(820, 1180, 2.0)),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(1180, 820, 2.0)),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(1440, 899, 1.0)),
            DeviceFormFactor::Tablet
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(1440, 900, 1.0)),
            DeviceFormFactor::Desktop
        );
        assert_eq!(
            DeviceFormFactor::from_viewport(ViewportSize::new(1920, 1080, 1.0)),
            DeviceFormFactor::Desktop
        );

        let landscape_phone = DeviceProfile::from_viewport(ViewportSize::new(844, 390, 3.0));
        assert_eq!(landscape_phone.form_factor, DeviceFormFactor::Phone);
        assert!(landscape_phone.capabilities.has_touch);
        assert!(!landscape_phone.capabilities.supports_multi_window);

        let landscape_tablet = DeviceProfile::from_viewport(ViewportSize::new(1180, 820, 2.0));
        assert_eq!(landscape_tablet.form_factor, DeviceFormFactor::Tablet);
        assert!(landscape_tablet.capabilities.has_touch);
        assert!(!landscape_tablet.capabilities.has_hardware_keyboard);

        let desktop = DeviceProfile::from_viewport(ViewportSize::new(1440, 900, 1.0));
        assert_eq!(desktop.form_factor, DeviceFormFactor::Desktop);
    }

    #[test]
    fn viewport_size_clamps_dimensions_and_sanitizes_scale_factor() {
        let zero = ViewportSize::new(0, 0, 0.0);
        assert_eq!(zero.width, 1);
        assert_eq!(zero.height, 1);
        assert!((zero.scale_factor - 1.0).abs() < f32::EPSILON);

        let max_dims = ViewportSize::new(u32::MAX, u32::MAX, 100.0);
        assert_eq!(max_dims.width, u32::MAX);
        assert_eq!(max_dims.height, u32::MAX);
        assert!((max_dims.scale_factor - 10.0).abs() < f32::EPSILON);

        for non_finite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let vp = ViewportSize::new(800, 600, non_finite);
            assert!(vp.scale_factor.is_finite());
            assert!((vp.scale_factor - 1.0).abs() < f32::EPSILON);
        }

        let negative = ViewportSize::new(390, 844, -2.5);
        assert!((negative.scale_factor - 1.0).abs() < f32::EPSILON);

        let normal = ViewportSize::new(1440, 900, 2.5);
        assert_eq!(normal.width, 1440);
        assert_eq!(normal.height, 900);
        assert!((normal.scale_factor - 2.5).abs() < f32::EPSILON);
    }
}
