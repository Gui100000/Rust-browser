//! Shared WCAG 2.2 AA drawer button and bounded read-only export preview helpers for the
//! Bookmarks, History, and Downloads utility drawers.

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::theme::ChromePalette;

use super::super::{
    ChromeDrawerInputState, MAX_EXPORT_PREVIEW_BYTES, MIN_DRAWER_TARGET_PX, truncate_utf8_prefix,
};

/// Renders a focus-tracked drawer action button sized to at least [`MIN_DRAWER_TARGET_PX`] with
/// hover text, returning `true` if clicked.
pub(super) fn render_drawer_action_button(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    label: &str,
    hover_text: &str,
) -> bool {
    let resp = ui
        .add(
            egui::Button::new(label)
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        )
        .on_hover_text(hover_text);
    drawer_state.record_focusable_response(ui, shell, palette, &resp);
    resp.clicked()
}

/// Renders a bounded, read-only export preview box capped at [`MAX_EXPORT_PREVIEW_BYTES`],
/// returning `true` if the user clicked `Clear`.
pub(super) fn render_export_preview_box(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    scroll_id: &str,
    heading: &str,
    payload: &str,
) -> bool {
    let mut clear_clicked = false;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.strong(format!("{heading} ({} bytes)", payload.len()));
        let clear_resp = ui.add(
            egui::Button::new("Clear")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &clear_resp);
        if clear_resp.clicked() {
            clear_clicked = true;
        }
    });
    let (mut preview_slice, truncated) = truncate_utf8_prefix(payload, MAX_EXPORT_PREVIEW_BYTES);
    egui::ScrollArea::vertical()
        .id_salt(scroll_id)
        .max_height(84.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut preview_slice)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .interactive(false),
            );
        });
    if truncated {
        ui.weak(format!(
            "Preview truncated to {} of {} bytes.",
            preview_slice.len(),
            payload.len()
        ));
    }
    clear_clicked
}
