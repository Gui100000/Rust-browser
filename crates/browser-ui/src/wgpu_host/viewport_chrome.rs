//! Central web content viewport rendering, scroll/zoom gesture capture, and pointer hit routing
//! for desktop `egui 0.38` chrome.

use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::viewport::ViewportSurfaceBinding;

use super::{ChromeRenderAction, ChromeRenderResult, fit_viewport_texture_size};

/// Renders the central web content viewport surface and captures pointer scroll, pinch/wheel zoom
/// (`egui::InputState::zoom_delta`), and primary-click actions when no blocking overlay is active.
pub(super) fn render_central_viewport(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    viewport_binding: Option<ViewportSurfaceBinding>,
    result: &mut ChromeRenderResult,
) {
    let viewport_rect = ui.available_rect_before_wrap();
    let has_blocking_overlay = shell.active_safety_prompt().is_some()
        || (!shell.layout().show_tab_sidebar
            && (shell.is_tab_drawer_open() || shell.active_drawer().is_some()));
    if !has_blocking_overlay && ui.rect_contains_pointer(viewport_rect) {
        let zoom_delta = ui.input(|i| i.zoom_delta());
        if zoom_delta.is_finite() && zoom_delta > 0.0 && (zoom_delta - 1.0).abs() > f32::EPSILON {
            result
                .actions
                .push(ChromeRenderAction::ZoomViewport { delta: zoom_delta });
        } else {
            let delta = ui.input(|i| i.smooth_scroll_delta);
            if delta.x.is_finite()
                && delta.y.is_finite()
                && (delta.x.abs() > f32::EPSILON || delta.y.abs() > f32::EPSILON)
            {
                result.actions.push(ChromeRenderAction::ScrollViewport {
                    delta_x: delta.x,
                    delta_y: delta.y,
                });
            }
        }
    }
    if let Some(binding) = viewport_binding {
        let (tex_w, tex_h) = binding.dimensions();
        let fitted = fit_viewport_texture_size(viewport_rect.size(), (tex_w, tex_h));
        if fitted.x > 0.0 && fitted.y > 0.0 {
            let intrinsic = if tex_w > 0 && tex_h > 0 {
                egui::vec2(tex_w as f32, tex_h as f32)
            } else {
                fitted
            };
            let image_rect = egui::Rect::from_center_size(viewport_rect.center(), fitted);
            let img_resp = ui.put(
                image_rect,
                egui::Image::new(egui::load::SizedTexture::new(
                    binding.texture_id(),
                    intrinsic,
                ))
                .max_size(fitted)
                .fit_to_exact_size(fitted)
                .sense(egui::Sense::click()),
            );
            if !has_blocking_overlay
                && img_resp.clicked_by(egui::PointerButton::Primary)
                && let Some(pos) = img_resp.interact_pointer_pos()
            {
                let web_rect = shell.layout().web_viewport_rect;
                let scale_x = if web_rect.width > 0 && image_rect.width() > 0.0 {
                    web_rect.width as f32 / image_rect.width()
                } else {
                    1.0
                };
                let scale_y = if web_rect.height > 0 && image_rect.height() > 0.0 {
                    web_rect.height as f32 / image_rect.height()
                } else {
                    1.0
                };
                let local_x = ((pos.x - image_rect.min.x) * scale_x).max(0.0);
                let local_y = ((pos.y - image_rect.min.y) * scale_y).max(0.0);
                if local_x.is_finite() && local_y.is_finite() {
                    result
                        .actions
                        .push(ChromeRenderAction::ClickViewport { local_x, local_y });
                }
            }
        }
    } else {
        let surface_resp = ui.interact(
            viewport_rect,
            ui.scope_id().with("central_viewport_surface"),
            egui::Sense::click(),
        );
        if !has_blocking_overlay
            && surface_resp.clicked_by(egui::PointerButton::Primary)
            && let Some(pos) = surface_resp.interact_pointer_pos()
        {
            let local_x = (pos.x - viewport_rect.min.x).max(0.0);
            let local_y = (pos.y - viewport_rect.min.y).max(0.0);
            if local_x.is_finite() && local_y.is_finite() {
                result
                    .actions
                    .push(ChromeRenderAction::ClickViewport { local_x, local_y });
            }
        }
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.heading(if shell.url_bar().value.is_empty() {
                    "Rust-browser"
                } else {
                    shell.url_bar().value.as_str()
                });
                ui.weak("Waiting for web engine frame surface (GPU zero-copy or CPU fallback)...");
            });
        });
    }
}
