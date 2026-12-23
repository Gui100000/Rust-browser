//! Action Log export, deletion, import, and bounded read-only export preview controls for the
//! Segmented Action Log drawer.

use browser_core::{ActionLogFileFormat, ImportMode};

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::theme::ChromePalette;

use super::super::{
    ChromeDrawerInputState, MAX_EXPORT_PREVIEW_BYTES, MIN_DRAWER_TARGET_PX, truncate_utf8_prefix,
};

pub(super) fn render_action_log_io_controls(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    palette: &ChromePalette,
    target_px: f32,
) {
    let any_segment_enabled = shell.action_log_viewer().show_human
        || shell.action_log_viewer().show_ai_agent
        || shell.action_log_viewer().show_non_agentic_llm;
    let can_delete_filtered =
        any_segment_enabled && !shell.action_log_viewer().visible_entries().is_empty();

    ui.horizontal_wrapped(|ui| {
        let json_resp = ui.add(
            egui::Button::new("Export JSON")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &json_resp);
        if json_resp.clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Json);
            shell.push_action_log_command(cmd);
        }
        let ndjson_resp = ui.add(
            egui::Button::new("Export NDJSON")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &ndjson_resp);
        if ndjson_resp.clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Ndjson);
            shell.push_action_log_command(cmd);
        }
        if !shell.action_log_viewer().selected_entry_ids.is_empty() {
            let del_resp = ui.add(
                egui::Button::new("Delete Selected")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            );
            drawer_state.record_focusable_response(ui, shell, palette, &del_resp);
            if del_resp.clicked()
                && let Some(del_cmd) = shell.action_log_viewer().delete_selected_command()
            {
                shell.push_action_log_command(del_cmd);
            }
        }
        let del_filtered_resp = ui
            .add_enabled(
                can_delete_filtered,
                egui::Button::new("Delete Filtered")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_disabled_hover_text(
                "Enable at least one actor segment with matching entries to delete filtered rows.",
            );
        drawer_state.record_focusable_response(ui, shell, palette, &del_filtered_resp);
        if del_filtered_resp.clicked() && can_delete_filtered {
            let cmd = shell.action_log_viewer().delete_filtered_command();
            shell.push_action_log_command(cmd);
        }
        let clear_resp = ui.add(
            egui::Button::new("Clear All")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &clear_resp);
        if clear_resp.clicked() {
            let cmd = shell.action_log_viewer().clear_all_command();
            shell.push_action_log_command(cmd);
        }
    });

    ui.horizontal_wrapped(|ui| {
        ui.small("Import:");
        for (format, label) in [
            (ActionLogFileFormat::Json, "JSON"),
            (ActionLogFileFormat::Ndjson, "NDJSON"),
        ] {
            let selected = drawer_state.action_log_import_format == format;
            let resp = ui.add(
                egui::Button::new(selectable_button_text(label, selected, palette))
                    .selected(selected)
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            );
            drawer_state.record_focusable_response(ui, shell, palette, &resp);
            if resp.clicked() {
                drawer_state.action_log_import_format = format;
            }
        }
        for (mode, label) in [
            (ImportMode::Append, "Append"),
            (ImportMode::Replace, "Replace"),
        ] {
            let selected = drawer_state.action_log_import_mode == mode;
            let resp = ui.add(
                egui::Button::new(selectable_button_text(label, selected, palette))
                    .selected(selected)
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            );
            drawer_state.record_focusable_response(ui, shell, palette, &resp);
            if resp.clicked() {
                drawer_state.action_log_import_mode = mode;
            }
        }
        let has_import_draft = !drawer_state.action_log_import_draft.trim().is_empty();
        let import_btn_resp = ui.add_enabled(
            has_import_draft,
            egui::Button::new("Import")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &import_btn_resp);
        if import_btn_resp.clicked() && has_import_draft {
            let payload = std::mem::take(&mut drawer_state.action_log_import_draft);
            let cmd = shell.action_log_viewer().import_command(
                drawer_state.action_log_import_format,
                payload,
                drawer_state.action_log_import_mode,
            );
            shell.push_action_log_command(cmd);
        }
    });

    let import_hint = match drawer_state.action_log_import_format {
        ActionLogFileFormat::Json => "Paste multi-line JSON action log bundle to import...",
        ActionLogFileFormat::Ndjson => "Paste multi-line NDJSON action log entries to import...",
    };
    let import_rows = if drawer_state.action_log_import_draft.is_empty() {
        1
    } else {
        3
    };
    let import_edit_resp = ui.add(
        egui::TextEdit::multiline(&mut drawer_state.action_log_import_draft)
            .desired_rows(import_rows)
            .desired_width(f32::INFINITY)
            .hint_text(import_hint),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &import_edit_resp);

    if let (Some(format), Some(payload)) = (
        shell.action_log_viewer().last_export_format,
        shell.action_log_viewer().last_export_payload.as_deref(),
    ) {
        let format_label = match format {
            ActionLogFileFormat::Json => "JSON",
            ActionLogFileFormat::Ndjson => "NDJSON",
        };
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "Last Export ({format_label}, {} bytes)",
                payload.len()
            ));
            let copy_resp = ui
                .add(egui::Button::new("Copy").min_size(egui::vec2(target_px, target_px)))
                .on_hover_text("Copy full redacted export payload to clipboard");
            drawer_state.record_focusable_response(ui, shell, palette, &copy_resp);
            if copy_resp.clicked() {
                ui.ctx().copy_text(payload.to_owned());
            }
            let save_resp = ui
                .add(egui::Button::new("Save to Disk").min_size(egui::vec2(target_px, target_px)))
                .on_hover_text("Write full redacted export payload to a local file");
            drawer_state.record_focusable_response(ui, shell, palette, &save_resp);
            if save_resp.clicked() {
                result.actions.push(ChromeRenderAction::SaveActionLogExport);
            }
            let clear_export_resp =
                ui.add(egui::Button::new("Clear").min_size(egui::vec2(target_px, target_px)));
            drawer_state.record_focusable_response(ui, shell, palette, &clear_export_resp);
            if clear_export_resp.clicked() {
                result
                    .actions
                    .push(ChromeRenderAction::ClearActionLogExport);
            }
        });
        let (mut preview_slice, truncated) =
            truncate_utf8_prefix(payload, MAX_EXPORT_PREVIEW_BYTES);
        egui::ScrollArea::vertical()
            .id_salt("action_log_export_preview_scroll")
            .max_height(48.0)
            .show(ui, |ui| {
                let preview_resp = ui.add(
                    egui::TextEdit::multiline(&mut preview_slice)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                drawer_state.record_focusable_response(ui, shell, palette, &preview_resp);
            });
        if truncated {
            ui.weak(format!(
                "Preview truncated to {} of {} bytes (full export preserved).",
                preview_slice.len(),
                payload.len()
            ));
        }
    }
    if let Some(status) = shell.action_log_viewer().last_export_status() {
        ui.small(status);
    }
}
