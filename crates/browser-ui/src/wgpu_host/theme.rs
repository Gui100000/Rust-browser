//! Unified semantic light, dark, and high-contrast palettes for the desktop `egui 0.38` +
//! `wgpu 30` browser chrome, verified against WCAG 2.2 Level AA contrast ratios (4.5:1 normal
//! text, 3.0:1 UI controls and borders).

use crate::shell::{HeadlessUiShell, UiShell};

/// Semantic color palette driving all desktop browser chrome surfaces, text, controls, and
/// the `wgpu` swapchain clear color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromePalette {
    /// Whether this palette targets a dark color scheme.
    pub is_dark: bool,
    /// Whether this palette targets WCAG high-contrast mode.
    pub is_high_contrast: bool,
    /// Side/top/bottom panel fill (`panel_fill`).
    pub surface_container_low: egui::Color32,
    /// Address bar / input field / extreme background (`extreme_bg_color`).
    pub surface_container: egui::Color32,
    /// Window and modal fill (`window_fill`).
    pub window_bg: egui::Color32,
    /// Central web content viewport background and `wgpu` swapchain clear color.
    pub viewport_bg: egui::Color32,
    /// Selected control background fill (`selection.bg_fill`).
    pub primary: egui::Color32,
    /// High-contrast foreground text rendered on top of [`Self::primary`].
    pub on_primary: egui::Color32,
    /// Primary accent color for badges and indicators rendered on [`Self::surface_container_low`].
    pub primary_accent: egui::Color32,
    /// Crimson fill for the Emergency Stop control and default-safe modal action.
    pub emergency_crimson: egui::Color32,
    /// Foreground text rendered on top of [`Self::emergency_crimson`].
    pub on_emergency: egui::Color32,
    /// Primary body and heading text on chrome surfaces.
    pub on_surface: egui::Color32,
    /// Muted / secondary text on chrome surfaces.
    pub on_surface_variant: egui::Color32,
    /// Control borders and subtle panel outlines (meets >= 3.0:1 against panel/input fills).
    pub outline_variant: egui::Color32,
    /// Compatibility notice banner background fill.
    pub notice_bg: egui::Color32,
    /// Compatibility notice banner border and CPU fallback status dot.
    pub notice_border: egui::Color32,
    /// Inline validation / error text rendered on chrome surfaces.
    pub error_text: egui::Color32,
    /// Positive / sandbox-invariant status text rendered on chrome surfaces.
    pub status_positive: egui::Color32,
    /// Tinted chrome / banner surface fill used when AI Agent mode is active.
    pub agent_banner_bg: egui::Color32,
    /// High-contrast accent color for AI Agent mode badges, borders, and status indicators.
    pub agent_accent: egui::Color32,
    /// Foreground text rendered on top of [`Self::agent_accent`].
    pub agent_on_accent: egui::Color32,
    /// Tinted chrome / banner surface fill used when Headless Grounding mode is active.
    pub headless_banner_bg: egui::Color32,
    /// High-contrast accent color for Headless Grounding badges, borders, and status indicators.
    pub headless_accent: egui::Color32,
    /// Foreground text rendered on top of [`Self::headless_accent`].
    pub headless_on_accent: egui::Color32,
}

impl ChromePalette {
    /// Standard light theme matching the approved Stitch desktop design system with WCAG 2.2 AA
    /// text (>= 4.5:1) and control/border (>= 3.0:1) contrast.
    #[must_use]
    pub const fn standard_light() -> Self {
        Self {
            is_dark: false,
            is_high_contrast: false,
            surface_container_low: egui::Color32::from_rgb(0xf2, 0xf3, 0xff),
            surface_container: egui::Color32::from_rgb(0xea, 0xed, 0xff),
            window_bg: egui::Color32::WHITE,
            viewport_bg: egui::Color32::WHITE,
            primary: egui::Color32::from_rgb(0x35, 0x25, 0xcd),
            on_primary: egui::Color32::WHITE,
            primary_accent: egui::Color32::from_rgb(0x35, 0x25, 0xcd),
            emergency_crimson: egui::Color32::from_rgb(0xbb, 0x01, 0x12),
            on_emergency: egui::Color32::WHITE,
            on_surface: egui::Color32::from_rgb(0x13, 0x1b, 0x2e),
            on_surface_variant: egui::Color32::from_rgb(0x46, 0x45, 0x55),
            outline_variant: egui::Color32::from_rgb(0x6e, 0x6b, 0x85),
            notice_bg: egui::Color32::from_rgb(0xff, 0xf4, 0xe5),
            notice_border: egui::Color32::from_rgb(0x9a, 0x45, 0x06),
            error_text: egui::Color32::from_rgb(0xb4, 0x23, 0x18),
            status_positive: egui::Color32::from_rgb(0x16, 0x65, 0x34),
            agent_banner_bg: egui::Color32::from_rgb(0xee, 0xe8, 0xff),
            agent_accent: egui::Color32::from_rgb(0x5b, 0x21, 0xb6),
            agent_on_accent: egui::Color32::WHITE,
            headless_banner_bg: egui::Color32::from_rgb(0xe6, 0xf4, 0xf1),
            headless_accent: egui::Color32::from_rgb(0x0f, 0x5c, 0x5c),
            headless_on_accent: egui::Color32::WHITE,
        }
    }

    /// Standard dark theme tuned for low-glare night browsing with WCAG 2.2 AA contrast.
    #[must_use]
    pub const fn standard_dark() -> Self {
        Self {
            is_dark: true,
            is_high_contrast: false,
            surface_container_low: egui::Color32::from_rgb(0x14, 0x18, 0x24),
            surface_container: egui::Color32::from_rgb(0x1d, 0x23, 0x35),
            window_bg: egui::Color32::from_rgb(0x11, 0x15, 0x20),
            viewport_bg: egui::Color32::from_rgb(0x0f, 0x13, 0x1d),
            primary: egui::Color32::from_rgb(0x4f, 0x46, 0xe5),
            on_primary: egui::Color32::WHITE,
            primary_accent: egui::Color32::from_rgb(0xa5, 0xb4, 0xfc),
            emergency_crimson: egui::Color32::from_rgb(0xdc, 0x26, 0x26),
            on_emergency: egui::Color32::WHITE,
            on_surface: egui::Color32::from_rgb(0xf1, 0xf5, 0xf9),
            on_surface_variant: egui::Color32::from_rgb(0xb8, 0xc1, 0xd9),
            outline_variant: egui::Color32::from_rgb(0x7b, 0x85, 0xa3),
            notice_bg: egui::Color32::from_rgb(0x2d, 0x22, 0x12),
            notice_border: egui::Color32::from_rgb(0xf5, 0x9e, 0x0b),
            error_text: egui::Color32::from_rgb(0xfc, 0xa5, 0xa5),
            status_positive: egui::Color32::from_rgb(0x86, 0xef, 0xac),
            agent_banner_bg: egui::Color32::from_rgb(0x1f, 0x1b, 0x3a),
            agent_accent: egui::Color32::from_rgb(0xc4, 0xb5, 0xfd),
            agent_on_accent: egui::Color32::from_rgb(0x11, 0x15, 0x20),
            headless_banner_bg: egui::Color32::from_rgb(0x10, 0x28, 0x29),
            headless_accent: egui::Color32::from_rgb(0x5e, 0xea, 0xd4),
            headless_on_accent: egui::Color32::from_rgb(0x0a, 0x1a, 0x1b),
        }
    }

    /// High-contrast light theme (WCAG 2.2 SC 1.4.3 / Technique G174).
    #[must_use]
    pub const fn high_contrast_light() -> Self {
        Self {
            is_dark: false,
            is_high_contrast: true,
            surface_container_low: egui::Color32::WHITE,
            surface_container: egui::Color32::WHITE,
            window_bg: egui::Color32::WHITE,
            viewport_bg: egui::Color32::WHITE,
            primary: egui::Color32::BLACK,
            on_primary: egui::Color32::WHITE,
            primary_accent: egui::Color32::from_rgb(0x00, 0x00, 0xaa),
            emergency_crimson: egui::Color32::from_rgb(0x99, 0x00, 0x00),
            on_emergency: egui::Color32::WHITE,
            on_surface: egui::Color32::BLACK,
            on_surface_variant: egui::Color32::BLACK,
            outline_variant: egui::Color32::BLACK,
            notice_bg: egui::Color32::WHITE,
            notice_border: egui::Color32::BLACK,
            error_text: egui::Color32::from_rgb(0x99, 0x00, 0x00),
            status_positive: egui::Color32::from_rgb(0x00, 0x5a, 0x00),
            agent_banner_bg: egui::Color32::WHITE,
            agent_accent: egui::Color32::from_rgb(0x4c, 0x1d, 0x95),
            agent_on_accent: egui::Color32::WHITE,
            headless_banner_bg: egui::Color32::WHITE,
            headless_accent: egui::Color32::from_rgb(0x00, 0x4d, 0x4d),
            headless_on_accent: egui::Color32::WHITE,
        }
    }

    /// High-contrast dark theme (WCAG 2.2 SC 1.4.3 / Technique G174).
    #[must_use]
    pub const fn high_contrast_dark() -> Self {
        Self {
            is_dark: true,
            is_high_contrast: true,
            surface_container_low: egui::Color32::BLACK,
            surface_container: egui::Color32::BLACK,
            window_bg: egui::Color32::BLACK,
            viewport_bg: egui::Color32::BLACK,
            primary: egui::Color32::WHITE,
            on_primary: egui::Color32::BLACK,
            primary_accent: egui::Color32::from_rgb(0x93, 0xc5, 0xfd),
            emergency_crimson: egui::Color32::from_rgb(0xdc, 0x26, 0x26),
            on_emergency: egui::Color32::WHITE,
            on_surface: egui::Color32::WHITE,
            on_surface_variant: egui::Color32::WHITE,
            outline_variant: egui::Color32::WHITE,
            notice_bg: egui::Color32::BLACK,
            notice_border: egui::Color32::from_rgb(0xfa, 0xcc, 0x15),
            error_text: egui::Color32::from_rgb(0xfc, 0xa5, 0xa5),
            status_positive: egui::Color32::from_rgb(0x86, 0xef, 0xac),
            agent_banner_bg: egui::Color32::BLACK,
            agent_accent: egui::Color32::from_rgb(0xd8, 0xb4, 0xfe),
            agent_on_accent: egui::Color32::BLACK,
            headless_banner_bg: egui::Color32::BLACK,
            headless_accent: egui::Color32::from_rgb(0x5e, 0xea, 0xd4),
            headless_on_accent: egui::Color32::BLACK,
        }
    }

    /// Resolves the active [`ChromePalette`] from dark-mode and high-contrast flags.
    #[must_use]
    pub const fn resolve(is_dark: bool, high_contrast: bool) -> Self {
        match (is_dark, high_contrast) {
            (false, false) => Self::standard_light(),
            (true, false) => Self::standard_dark(),
            (false, true) => Self::high_contrast_light(),
            (true, true) => Self::high_contrast_dark(),
        }
    }

    /// Resolves the active [`ChromePalette`] directly from a [`HeadlessUiShell`].
    #[must_use]
    pub fn for_shell(shell: &HeadlessUiShell) -> Self {
        Self::resolve(
            shell.resolved_dark_mode(),
            shell.settings().high_contrast_mode,
        )
    }

    /// High-contrast keyboard focus ring color (`>= 3.0:1` against all adjacent chrome surfaces).
    #[must_use]
    pub const fn focus_ring_color(&self) -> egui::Color32 {
        self.primary_accent
    }

    /// Keyboard focus ring stroke (`2.5px` standard, `3.0px` high-contrast) for WCAG 2.2 SC 2.4.7.
    #[must_use]
    pub const fn focus_ring_stroke(&self) -> egui::Stroke {
        let width = if self.is_high_contrast { 3.0 } else { 2.5 };
        egui::Stroke {
            width,
            color: self.focus_ring_color(),
        }
    }

    /// Converts [`Self::viewport_bg`] into a linear-space `wgpu::Color` suitable for
    /// `wgpu::LoadOp::Clear` on an sRGB swapchain render target.
    #[must_use]
    pub fn wgpu_clear_color(&self) -> wgpu::Color {
        wgpu::Color {
            r: srgb_channel_to_linear(self.viewport_bg.r()),
            g: srgb_channel_to_linear(self.viewport_bg.g()),
            b: srgb_channel_to_linear(self.viewport_bg.b()),
            a: 1.0,
        }
    }

    /// Constructs `egui::Visuals` configured for this semantic palette.
    #[must_use]
    pub fn to_egui_visuals(&self) -> egui::Visuals {
        let mut visuals = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        let border_width = if self.is_high_contrast { 1.5 } else { 1.0 };
        visuals.panel_fill = self.surface_container_low;
        visuals.window_fill = self.window_bg;
        visuals.extreme_bg_color = self.surface_container;
        visuals.override_text_color = Some(self.on_surface);
        visuals.weak_text_color = Some(self.on_surface_variant);
        visuals.selection.bg_fill = self.primary;
        visuals.selection.stroke = egui::Stroke::new(border_width, self.on_primary);
        visuals.widgets.noninteractive.bg_stroke =
            egui::Stroke::new(border_width, self.outline_variant);
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(border_width, self.outline_variant);
        visuals.window_corner_radius = egui::CornerRadius::same(8);
        visuals
    }
}

/// Converts an 8-bit sRGB channel (`0..=255`) to WCAG 2.2 / IEC 61966-2-1 linear luminance.
#[must_use]
pub fn srgb_channel_to_linear(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes the WCAG 2.2 relative luminance (`0.0..=1.0`) of an sRGB [`egui::Color32`].
#[must_use]
pub fn relative_luminance(color: egui::Color32) -> f64 {
    0.2126 * srgb_channel_to_linear(color.r())
        + 0.7152 * srgb_channel_to_linear(color.g())
        + 0.0722 * srgb_channel_to_linear(color.b())
}

/// Computes the WCAG 2.2 contrast ratio (`1.0..=21.0`) between two sRGB colors.
#[must_use]
pub fn wcag_contrast_ratio(a: egui::Color32, b: egui::Color32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_palettes_meet_wcag_2_2_aa_text_and_control_contrast() {
        let palettes = [
            ("standard_light", ChromePalette::standard_light()),
            ("standard_dark", ChromePalette::standard_dark()),
            ("high_contrast_light", ChromePalette::high_contrast_light()),
            ("high_contrast_dark", ChromePalette::high_contrast_dark()),
        ];

        for (name, p) in palettes {
            // Normal text pairs: must meet >= 4.5:1 (WCAG 2.2 SC 1.4.3).
            let text_pairs = [
                (
                    "on_surface / surface_container_low",
                    p.on_surface,
                    p.surface_container_low,
                ),
                (
                    "on_surface / surface_container",
                    p.on_surface,
                    p.surface_container,
                ),
                ("on_surface / window_bg", p.on_surface, p.window_bg),
                ("on_surface / viewport_bg", p.on_surface, p.viewport_bg),
                ("on_surface / notice_bg", p.on_surface, p.notice_bg),
                (
                    "on_surface_variant / surface_container_low",
                    p.on_surface_variant,
                    p.surface_container_low,
                ),
                (
                    "on_surface_variant / surface_container",
                    p.on_surface_variant,
                    p.surface_container,
                ),
                (
                    "on_surface_variant / window_bg",
                    p.on_surface_variant,
                    p.window_bg,
                ),
                ("on_primary / primary", p.on_primary, p.primary),
                (
                    "on_emergency / emergency_crimson",
                    p.on_emergency,
                    p.emergency_crimson,
                ),
                (
                    "primary_accent / surface_container_low",
                    p.primary_accent,
                    p.surface_container_low,
                ),
                (
                    "error_text / surface_container_low",
                    p.error_text,
                    p.surface_container_low,
                ),
                ("error_text / window_bg", p.error_text, p.window_bg),
                (
                    "status_positive / surface_container_low",
                    p.status_positive,
                    p.surface_container_low,
                ),
                (
                    "on_surface / agent_banner_bg",
                    p.on_surface,
                    p.agent_banner_bg,
                ),
                (
                    "agent_accent / agent_banner_bg",
                    p.agent_accent,
                    p.agent_banner_bg,
                ),
                (
                    "agent_accent / surface_container_low",
                    p.agent_accent,
                    p.surface_container_low,
                ),
                (
                    "agent_on_accent / agent_accent",
                    p.agent_on_accent,
                    p.agent_accent,
                ),
                (
                    "on_surface / headless_banner_bg",
                    p.on_surface,
                    p.headless_banner_bg,
                ),
                (
                    "headless_accent / headless_banner_bg",
                    p.headless_accent,
                    p.headless_banner_bg,
                ),
                (
                    "headless_accent / surface_container_low",
                    p.headless_accent,
                    p.surface_container_low,
                ),
                (
                    "headless_on_accent / headless_accent",
                    p.headless_on_accent,
                    p.headless_accent,
                ),
            ];
            for (pair_name, fg, bg) in text_pairs {
                let ratio = wcag_contrast_ratio(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "palette '{name}' text pair '{pair_name}' failed WCAG AA 4.5:1 (got {ratio:.2}:1)"
                );
            }

            // UI control & border pairs: must meet >= 3.0:1 (WCAG 2.2 SC 1.4.11).
            let control_pairs = [
                (
                    "outline_variant / surface_container_low",
                    p.outline_variant,
                    p.surface_container_low,
                ),
                (
                    "outline_variant / surface_container",
                    p.outline_variant,
                    p.surface_container,
                ),
                (
                    "outline_variant / window_bg",
                    p.outline_variant,
                    p.window_bg,
                ),
                ("notice_border / notice_bg", p.notice_border, p.notice_bg),
                (
                    "notice_border / surface_container_low",
                    p.notice_border,
                    p.surface_container_low,
                ),
                (
                    "emergency_crimson / surface_container_low",
                    p.emergency_crimson,
                    p.surface_container_low,
                ),
                (
                    "focus_ring / surface_container_low",
                    p.focus_ring_color(),
                    p.surface_container_low,
                ),
                (
                    "focus_ring / surface_container",
                    p.focus_ring_color(),
                    p.surface_container,
                ),
                ("focus_ring / window_bg", p.focus_ring_color(), p.window_bg),
                (
                    "focus_ring / viewport_bg",
                    p.focus_ring_color(),
                    p.viewport_bg,
                ),
                (
                    "focus_ring / agent_banner_bg",
                    p.focus_ring_color(),
                    p.agent_banner_bg,
                ),
                (
                    "focus_ring / headless_banner_bg",
                    p.focus_ring_color(),
                    p.headless_banner_bg,
                ),
                ("focus_ring / notice_bg", p.focus_ring_color(), p.notice_bg),
            ];
            for (pair_name, fg, bg) in control_pairs {
                let ratio = wcag_contrast_ratio(fg, bg);
                assert!(
                    ratio >= 3.0,
                    "palette '{name}' control pair '{pair_name}' failed WCAG AA 3.0:1 (got {ratio:.2}:1)"
                );
            }

            // Explicit egui Visuals weak_text_color: must match on_surface_variant without 0.6 alpha fade
            // and satisfy WCAG 2.2 AA (>= 4.5:1) and High Contrast (21.00:1) across all chrome surfaces.
            let visuals = p.to_egui_visuals();
            assert_eq!(
                visuals.weak_text_color,
                Some(p.on_surface_variant),
                "palette '{name}' must explicitly set visuals.weak_text_color to on_surface_variant"
            );
            let weak_fg = visuals.weak_text_color();
            assert_eq!(
                weak_fg, p.on_surface_variant,
                "palette '{name}' visuals.weak_text_color() must resolve without alpha wash"
            );
            let weak_surface_pairs = [
                ("weak_text / surface_container_low", p.surface_container_low),
                ("weak_text / surface_container", p.surface_container),
                ("weak_text / window_bg", p.window_bg),
                ("weak_text / notice_bg", p.notice_bg),
            ];
            for (pair_name, bg) in weak_surface_pairs {
                let ratio = wcag_contrast_ratio(weak_fg, bg);
                assert!(
                    ratio >= 4.5,
                    "palette '{name}' weak text pair '{pair_name}' failed WCAG AA 4.5:1 (got {ratio:.2}:1)"
                );
                if p.is_high_contrast {
                    assert!(
                        (ratio - 21.0).abs() < 1e-6,
                        "palette '{name}' high-contrast weak text pair '{pair_name}' expected 21.00:1 (got {ratio:.2}:1)"
                    );
                }
            }
        }
    }

    #[test]
    fn wgpu_clear_color_tracks_light_and_dark_palettes() {
        let light = ChromePalette::standard_light().wgpu_clear_color();
        assert!((light.r - 1.0).abs() < 1e-6);
        assert!((light.g - 1.0).abs() < 1e-6);
        assert!((light.b - 1.0).abs() < 1e-6);

        let dark = ChromePalette::standard_dark().wgpu_clear_color();
        assert!(dark.r < 0.05 && dark.g < 0.05 && dark.b < 0.05);

        let hc_dark = ChromePalette::high_contrast_dark().wgpu_clear_color();
        assert!(hc_dark.r == 0.0 && hc_dark.g == 0.0 && hc_dark.b == 0.0);
    }
}
