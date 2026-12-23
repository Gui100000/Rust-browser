//! Virtualized History utility drawer and CSV migration controls.

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::theme::ChromePalette;

use super::super::{ChromeDrawerInputState, MIN_DRAWER_TARGET_PX, two_line_drawer_row_height};
use super::shared::{render_drawer_action_button, render_export_preview_box};

pub(in super::super) fn render_history_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    ui.horizontal(|ui| {
        let mut filter = shell.history().filter_query.clone();
        let filter_resp =
            ui.add(egui::TextEdit::singleline(&mut filter).hint_text("Filter history..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &filter_resp);
        if filter_resp.changed() {
            shell.history_mut().set_filter_query(filter);
        }
        let clear_resp = ui.add(
            egui::Button::new("Clear")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &clear_resp);
        if clear_resp.clicked() {
            shell.history_mut().clear();
            result.actions.push(ChromeRenderAction::ClearHistory);
        }
    });
    ui.add_space(6.0);

    render_history_migration_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(6.0);
    ui.separator();

    let mut navigate_url: Option<String> = None;
    let mut remove_id: Option<u64> = None;
    {
        let entries = shell.history().filtered_entries();
        if entries.is_empty() {
            ui.weak("No history entries.");
            return;
        }

        let row_height = two_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("history_drawer_scroll")
            .show_rows(ui, row_height, entries.len(), |ui, row_range| {
                for entry in entries.get(row_range).into_iter().flatten() {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if render_drawer_action_button(
                                            ui,
                                            shell,
                                            &palette,
                                            drawer_state,
                                            "×",
                                            "Remove entry",
                                        ) {
                                            remove_id = Some(entry.id);
                                        }
                                        ui.weak(format!("({}x)", entry.visit_count));
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let nav_resp = ui
                                                    .selectable_label(false, &entry.title)
                                                    .on_hover_text(&entry.title);
                                                drawer_state.record_focusable_response(
                                                    ui, shell, &palette, &nav_resp,
                                                );
                                                if nav_resp.clicked() {
                                                    navigate_url = Some(entry.url.clone());
                                                }
                                            },
                                        );
                                    },
                                );
                            });
                            ui.add(
                                egui::Label::new(egui::RichText::new(&entry.url).weak()).truncate(),
                            )
                            .on_hover_text(&entry.url);
                            ui.separator();
                        },
                    );
                }
            });
    }

    if let Some(url) = navigate_url {
        let _ = shell.navigate_to_url(url);
    }
    if let Some(id) = remove_id {
        let _ = shell.history_mut().remove_entry(id);
        result
            .actions
            .push(ChromeRenderAction::RemoveHistoryEntry(id));
    }
}

fn render_history_migration_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Import / Export History (CSV)");
    ui.horizontal_wrapped(|ui| {
        if render_drawer_action_button(
            ui,
            shell,
            palette,
            drawer_state,
            "Export CSV",
            "Export browsing history in RFC 4180 CSV format",
        ) {
            result.actions.push(ChromeRenderAction::ExportHistoryCsv);
        }
    });

    let import_edit_resp = ui.add_sized(
        [ui.available_width().max(120.0), MIN_DRAWER_TARGET_PX],
        egui::TextEdit::singleline(&mut drawer_state.history_import_draft)
            .hint_text("Paste RFC 4180 CSV history (url,title,visit_count)..."),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &import_edit_resp);

    let has_draft = !drawer_state.history_import_draft.trim().is_empty();
    let import_csv_resp = ui
        .add_enabled(
            has_draft,
            egui::Button::new("Import CSV")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        )
        .on_hover_text("Import browsing history entries from pasted CSV");
    drawer_state.record_focusable_response(ui, shell, palette, &import_csv_resp);
    if import_csv_resp.clicked() && has_draft {
        let payload = std::mem::take(&mut drawer_state.history_import_draft);
        result
            .actions
            .push(ChromeRenderAction::ImportHistoryCsv(payload));
    }

    if let Some(status) = shell.migration_feedback().history_status.as_deref() {
        ui.small(status);
    }

    let mut clear_export = false;
    if let Some(payload) = shell.migration_feedback().history_export.as_deref() {
        clear_export = render_export_preview_box(
            ui,
            shell,
            palette,
            drawer_state,
            "history_export_preview_scroll",
            "History Export",
            payload,
        );
    }
    if clear_export {
        shell.migration_feedback_mut().history_export = None;
    }
}
