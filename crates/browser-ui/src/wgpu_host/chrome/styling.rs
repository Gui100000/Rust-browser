//! Theme application, WCAG 2.2 keyboard focus rings, button text contrast, and viewport
//! texture aspect-ratio fitting helpers for desktop `egui 0.38` chrome.

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::theme::ChromePalette;

/// Applies the resolved semantic light, dark, or high-contrast [`ChromePalette`] and
/// `font_scale` to `ctx`, returning the applied palette.
pub fn apply_desktop_theme(ctx: &egui::Context, shell: &HeadlessUiShell) -> ChromePalette {
    let palette = ChromePalette::for_shell(shell);
    ctx.set_visuals(palette.to_egui_visuals());
    ctx.options_mut(|opts| opts.zoom_with_keyboard = false);
    ctx.set_zoom_factor(shell.settings().sanitized_font_scale());
    palette
}

/// Paints a high-contrast WCAG 2.2 SC 2.4.7 keyboard focus ring outside `rect` using the
/// active [`ChromePalette`] focus ring token (`>= 3.0:1` across light, dark, and high-contrast).
pub(crate) fn paint_focus_ring(ui: &egui::Ui, palette: &ChromePalette, rect: egui::Rect) {
    if !rect.is_finite() || rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    let ring_rect = rect.expand(2.0);
    ui.painter().rect_stroke(
        ring_rect,
        egui::CornerRadius::same(4),
        palette.focus_ring_stroke(),
        egui::StrokeKind::Outside,
    );
}

/// Paints a high-contrast keyboard focus ring around `rect` when `shell.focus_state()` is in
/// [`FocusVisibleMode::Keyboard`] and its active target matches `target`.
pub(crate) fn paint_focus_ring_if_focused(
    ui: &egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    target: ChromeFocusTarget,
    rect: egui::Rect,
) {
    let focus = shell.focus_state();
    if focus.focus_visible == FocusVisibleMode::Keyboard && focus.active_target == target {
        paint_focus_ring(ui, palette, rect);
    }
}

/// Returns high-contrast button text whose color never collides with `selection.bg_fill`.
pub(crate) fn selectable_button_text(
    label: impl Into<String>,
    selected: bool,
    palette: &ChromePalette,
) -> egui::RichText {
    let color = if selected {
        palette.on_primary
    } else {
        palette.on_surface
    };
    egui::RichText::new(label).color(color)
}

pub(super) fn muted_selectable_text(
    label: &str,
    selected: bool,
    palette: &ChromePalette,
) -> egui::RichText {
    if selected {
        egui::RichText::new(label)
            .color(palette.on_primary)
            .strong()
    } else {
        egui::RichText::new(label).color(palette.on_surface_variant)
    }
}

/// Computes the aspect-ratio-preserving fitted display size `(width, height)` in logical points
/// for a texture of pixel dimensions `(tex_width, tex_height)` inside a container of
/// `available_size` logical points.
///
/// The returned dimensions never exceed `available_size` on either axis and preserve
/// `tex_width / tex_height` without stretching or distortion. Non-finite or non-positive
/// `available_size` clamps safely to `(0.0, 0.0)`, and a zero texture dimension falls back
/// to the clamped `available_size`.
#[must_use]
pub fn fit_viewport_texture_size(
    available_size: egui::Vec2,
    texture_dimensions: (u32, u32),
) -> egui::Vec2 {
    let avail_w = if available_size.x.is_finite() {
        available_size.x.max(0.0)
    } else {
        0.0
    };
    let avail_h = if available_size.y.is_finite() {
        available_size.y.max(0.0)
    } else {
        0.0
    };
    if avail_w <= 0.0 || avail_h <= 0.0 {
        return egui::vec2(0.0, 0.0);
    }
    let (tex_w, tex_h) = texture_dimensions;
    if tex_w == 0 || tex_h == 0 {
        return egui::vec2(avail_w, avail_h);
    }
    let tex_w_f = tex_w as f32;
    let tex_h_f = tex_h as f32;
    let scale = (avail_w / tex_w_f).min(avail_h / tex_h_f);
    egui::vec2(
        (tex_w_f * scale).min(avail_w),
        (tex_h_f * scale).min(avail_h),
    )
}
