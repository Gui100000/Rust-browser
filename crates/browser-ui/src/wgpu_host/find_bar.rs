//! Non-blocking floating desktop Find-in-Page overlay rendered above the web viewport.

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::browsing::{FindInPageModel, MAX_FIND_QUERY_CHARS};
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{
    ChromeRenderResult, paint_focus_ring_if_focused, responsive_min_target_px,
    selectable_button_text,
};
use crate::wgpu_host::keyboard::{find_in_page_egui_id, record_chrome_bounds};
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// Renders the non-blocking floating Find-in-Page bar in the top-right corner of the central
/// web viewport when `shell.find_in_page().is_open` is `true` and no blocking
/// [`crate::SafetyPromptModel`] modal is active.
pub(super) fn render_find_in_page_overlay(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    viewport_rect_points: Option<[f32; 4]>,
    result: &mut ChromeRenderResult,
) {
    if !shell.find_in_page().is_open || shell.active_safety_prompt().is_some() {
        return;
    }

    let content_rect = ctx.content_rect();
    let (anchor_right, anchor_top, max_bar_width) = match viewport_rect_points {
        Some([vx, vy, vw, _vh]) if vw > 40.0 => (vx + vw - 12.0, vy + 10.0, (vw - 24.0).max(220.0)),
        _ => (
            content_rect.right() - 12.0,
            content_rect.top() + 56.0,
            (content_rect.width() - 24.0).max(220.0),
        ),
    };
    let bar_width = max_bar_width.min(420.0);
    let target_px = responsive_min_target_px(shell).max(MIN_TARGET_PX);

    let area_pos = egui::pos2((anchor_right - bar_width).max(8.0), anchor_top.max(8.0));

    egui::Area::new(egui::Id::unique("rust_browser_find_in_page_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(area_pos)
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style())
                .fill(palette.window_bg)
                .stroke(egui::Stroke::new(1.5, palette.outline_variant))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_max_width(bar_width);
                    ui.horizontal(|ui| {
                        let current = shell.find_in_page().clone();
                        let mut query_draft = current.query.clone();
                        let mut case_sensitive = current.case_sensitive;
                        let counter_label = current.counter_label();
                        let has_matches = current.total_matches > 0;

                        let input_width = (bar_width - 4.0 * target_px - 96.0).clamp(110.0, 210.0);
                        let edit_resp = ui.add_sized(
                            [input_width, target_px],
                            egui::TextEdit::singleline(&mut query_draft)
                                .id(find_in_page_egui_id())
                                .char_limit(MAX_FIND_QUERY_CHARS)
                                .hint_text("Find in page..."),
                        );
                        record_chrome_bounds(
                            ui,
                            shell,
                            result,
                            AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID,
                            edit_resp.rect,
                        );
                        paint_focus_ring_if_focused(
                            ui,
                            shell,
                            palette,
                            ChromeFocusTarget::FindInPageInput,
                            edit_resp.rect,
                        );
                        if edit_resp.gained_focus() {
                            shell.set_focus(ChromeFocusTarget::FindInPageInput);
                        }

                        if edit_resp.changed() {
                            let sanitized = FindInPageModel::sanitize_query(&query_draft);
                            shell.update_find_query(sanitized, case_sensitive);
                        }

                        let counter_text = if counter_label.is_empty() {
                            "0 / 0".to_owned()
                        } else {
                            counter_label
                        };
                        let counter_color = if !current.query.is_empty() && !has_matches {
                            palette.error_text
                        } else {
                            palette.on_surface_variant
                        };
                        ui.label(egui::RichText::new(counter_text).color(counter_color));

                        let case_btn = ui
                            .add_sized(
                                [target_px, target_px],
                                egui::Button::selectable(
                                    case_sensitive,
                                    selectable_button_text("Aa", case_sensitive, palette),
                                ),
                            )
                            .on_hover_text("Match case");
                        if case_btn.clicked() {
                            case_sensitive = !case_sensitive;
                            shell.update_find_query(query_draft, case_sensitive);
                        }

                        let prev_btn = ui
                            .add_enabled_ui(has_matches, |ui| {
                                ui.add_sized([target_px, target_px], egui::Button::new("▲"))
                                    .on_hover_text("Previous match (Shift+Enter)")
                            })
                            .inner;
                        if prev_btn.clicked() {
                            shell.find_previous_match();
                        }

                        let next_btn = ui
                            .add_enabled_ui(has_matches, |ui| {
                                ui.add_sized([target_px, target_px], egui::Button::new("▼"))
                                    .on_hover_text("Next match (Enter)")
                            })
                            .inner;
                        if next_btn.clicked() {
                            shell.find_next_match();
                        }

                        let close_btn = ui
                            .add_sized([target_px, target_px], egui::Button::new("×"))
                            .on_hover_text("Close Find in Page (Escape)");
                        if close_btn.clicked() {
                            shell.close_find_in_page();
                        }
                    });
                });
        });
}
