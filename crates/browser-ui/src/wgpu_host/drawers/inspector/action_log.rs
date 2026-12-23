//! Segmented Action Log drawer: error analysis badge and diagnostic findings, actor segment /
//! severity / outcome filters, search bar, and virtualized three-line entry list.

use browser_core::{ActionActorSegment, ActionOutcome, ActionSeverity};

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::theme::ChromePalette;

use super::super::{
    ChromeDrawerInputState, MIN_DRAWER_TARGET_PX, drawer_target_px, two_line_drawer_row_height,
};
use super::action_log_io::render_action_log_io_controls;

fn three_line_drawer_row_height(ui: &egui::Ui) -> f32 {
    let body_height = ui.text_style_height(&egui::TextStyle::Body);
    let spacing_y = ui.spacing().item_spacing.y;
    two_line_drawer_row_height(ui) + body_height + spacing_y
}

pub(in super::super) fn render_action_log_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let target_px = drawer_target_px(shell);
    let badge = shell.action_log_viewer().error_analysis_badge();
    ui.strong(badge);

    {
        let findings = shell.action_log_viewer().findings();
        if !findings.is_empty() {
            ui.add_space(4.0);
            for finding in findings {
                let severity_color = match finding.severity {
                    ActionSeverity::Error | ActionSeverity::Blocked => palette.error_text,
                    ActionSeverity::Warning => palette.notice_border,
                    ActionSeverity::Info => palette.on_surface_variant,
                };
                ui.group(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            severity_color,
                            egui::RichText::new(format!("[{}]", finding.severity.label())).strong(),
                        );
                        ui.strong(&finding.title);
                    });
                    ui.label(&finding.detail);
                    ui.weak(format!("Recommendation: {}", finding.recommendation));
                });
            }
        }
    }

    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(4.0, 3.0);

        ui.horizontal_wrapped(|ui| {
            let mut show_human = shell
                .action_log_viewer()
                .is_segment_enabled(ActionActorSegment::Human);
            let mut show_ai = shell
                .action_log_viewer()
                .is_segment_enabled(ActionActorSegment::AiAgent);
            let mut show_llm = shell
                .action_log_viewer()
                .is_segment_enabled(ActionActorSegment::NonAgenticLlm);

            let human_resp = ui.checkbox(&mut show_human, "Human");
            drawer_state.record_focusable_response(ui, shell, &palette, &human_resp);
            if human_resp.changed() {
                shell
                    .action_log_viewer_mut()
                    .set_segment_enabled(ActionActorSegment::Human, show_human);
            }
            let ai_resp = ui.checkbox(&mut show_ai, "AI Agent");
            drawer_state.record_focusable_response(ui, shell, &palette, &ai_resp);
            if ai_resp.changed() {
                shell
                    .action_log_viewer_mut()
                    .set_segment_enabled(ActionActorSegment::AiAgent, show_ai);
            }
            let llm_resp = ui.checkbox(&mut show_llm, "Non-Agentic LLM");
            drawer_state.record_focusable_response(ui, shell, &palette, &llm_resp);
            if llm_resp.changed() {
                shell
                    .action_log_viewer_mut()
                    .set_segment_enabled(ActionActorSegment::NonAgenticLlm, show_llm);
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.small("Severity:");
            for severity in [
                ActionSeverity::Info,
                ActionSeverity::Warning,
                ActionSeverity::Error,
                ActionSeverity::Blocked,
            ] {
                let selected = shell.action_log_viewer().is_severity_selected(severity);
                let resp = ui.add(
                    egui::Button::new(selectable_button_text(severity.label(), selected, &palette))
                        .selected(selected)
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &resp);
                if resp.clicked() {
                    shell.action_log_viewer_mut().toggle_severity(severity);
                }
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.small("Outcome:");
            for outcome in [
                ActionOutcome::Succeeded,
                ActionOutcome::Failed,
                ActionOutcome::DeniedByPolicy,
                ActionOutcome::RolledBack,
                ActionOutcome::WaitingForHuman,
            ] {
                let selected = shell.action_log_viewer().is_outcome_selected(outcome);
                let resp = ui.add(
                    egui::Button::new(selectable_button_text(outcome.label(), selected, &palette))
                        .selected(selected)
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &resp);
                if resp.clicked() {
                    shell.action_log_viewer_mut().toggle_outcome(outcome);
                }
            }
        });

        let mut query = shell.action_log_viewer().search_query.clone();
        let query_resp =
            ui.add(egui::TextEdit::singleline(&mut query).hint_text("Search action log..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &query_resp);
        if query_resp.changed() {
            shell.action_log_viewer_mut().set_search_query(query);
        }

        render_action_log_io_controls(ui, shell, drawer_state, result, &palette, target_px);
    });

    ui.separator();
    let mut toggle_select: Option<u64> = None;
    {
        let viewer = shell.action_log_viewer();
        let entries = viewer.visible_entries();
        let row_height = three_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("action_log_drawer_scroll")
            .show_rows(ui, row_height, entries.len(), |ui, row_range| {
                for entry in entries.get(row_range).into_iter().flatten() {
                    let mut selected = viewer.selected_entry_ids.contains(&entry.entry_id);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                let header = format!(
                                    "Select entry {} - [{}] {}",
                                    entry.entry_id,
                                    entry.segment.label(),
                                    entry.action_kind
                                );
                                let cb_resp =
                                    ui.checkbox(&mut selected, &header).on_hover_text(&header);
                                drawer_state
                                    .record_focusable_response(ui, shell, &palette, &cb_resp);
                                if cb_resp.changed() {
                                    toggle_select = Some(entry.entry_id);
                                }
                            });
                            let meta = match entry.error_code.as_deref() {
                                Some(code) => format!(
                                    "{} | {} | {} | ts: {}",
                                    entry.severity.label(),
                                    entry.outcome.label(),
                                    code,
                                    entry.timestamp_ms
                                ),
                                None => format!(
                                    "{} | {} | ts: {}",
                                    entry.severity.label(),
                                    entry.outcome.label(),
                                    entry.timestamp_ms
                                ),
                            };
                            ui.add(egui::Label::new(egui::RichText::new(&meta).weak()).truncate())
                                .on_hover_text(&meta);
                            ui.add(egui::Label::new(&entry.summary).truncate())
                                .on_hover_text(&entry.summary);
                            ui.separator();
                        },
                    );
                }
            });
    }
    if let Some(id) = toggle_select {
        shell.action_log_viewer_mut().toggle_select_entry(id);
    }
}
