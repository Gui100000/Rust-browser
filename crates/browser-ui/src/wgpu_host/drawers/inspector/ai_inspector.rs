//! Live AI Inspector & Rollback drawer: active agent pause/resume, circuit-breaker telemetry,
//! bridge channel selection, human steering directives, step-by-step rollback & checkpoints,
//! and virtualized Live Activity Stream.

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::ChromeRenderResult;
use crate::wgpu_host::theme::ChromePalette;

use super::super::inspector_diagnostics::{activity_kind_label, render_circuit_breaker_telemetry};
use super::super::{
    ChromeDrawerInputState, MIN_DRAWER_TARGET_PX, render_translation_override_section,
    two_line_drawer_row_height,
};
use super::chat_moderation::render_multi_agent_chat_controls_section;

pub(in super::super) fn render_ai_inspector_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let is_paused = shell.ai_inspector().is_paused;
    let active_agent = shell
        .ai_inspector()
        .active_agent_id
        .clone()
        .unwrap_or_else(|| "None".to_owned());

    ui.horizontal(|ui| {
        ui.label(format!("Agent: {active_agent}"));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if is_paused {
                let resume_resp = ui.add(
                    egui::Button::new("Resume")
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &resume_resp);
                if resume_resp.clicked() {
                    let cmd = shell.ai_inspector_mut().resume_agent();
                    shell.push_ai_inspector_command(cmd);
                }
            } else {
                let pause_resp = ui.add(
                    egui::Button::new("Pause")
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &pause_resp);
                if pause_resp.clicked() {
                    let cmd = shell
                        .ai_inspector_mut()
                        .pause_agent("Paused from desktop AI Inspector");
                    shell.push_ai_inspector_command(cmd);
                }
            }
        });
    });

    render_circuit_breaker_telemetry(ui, &shell.ai_inspector().circuit_breaker, &palette);

    let available_channels = shell.ai_inspector().available_bridge_channels();
    if !available_channels.is_empty() {
        let mut selected = shell
            .ai_inspector()
            .active_bridge_channel()
            .unwrap_or("")
            .to_owned();
        ui.horizontal(|ui| {
            ui.label("Bridge Channel:");
            let combo_resp = egui::ComboBox::from_id_salt("ai_inspector_bridge_channel")
                .selected_text(if selected.is_empty() {
                    "None"
                } else {
                    selected.as_str()
                })
                .show_ui(ui, |ui| {
                    for channel in &available_channels {
                        if ui
                            .selectable_value(&mut selected, channel.clone(), channel)
                            .changed()
                        {
                            shell
                                .ai_inspector_mut()
                                .set_selected_bridge_channel(Some(selected.clone()));
                        }
                    }
                });
            drawer_state.record_focusable_response(ui, shell, &palette, &combo_resp.response);
        });
    }

    ui.add_space(6.0);
    ui.label("Inject Human Steering Directive");
    let mut directive = shell.ai_inspector().directive_draft.clone();
    let directive_resp =
        ui.add(egui::TextEdit::singleline(&mut directive).hint_text("Type directive..."));
    drawer_state.record_focusable_response(ui, shell, &palette, &directive_resp);
    if directive_resp.changed() {
        shell.ai_inspector_mut().set_directive_draft(directive);
    }
    let send_resp = ui.add(
        egui::Button::new("Send Directive")
            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
    );
    drawer_state.record_focusable_response(ui, shell, &palette, &send_resp);
    if send_resp.clicked()
        && let Some(cmd) = shell.ai_inspector_mut().submit_directive()
    {
        shell.push_ai_inspector_command(cmd);
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label("Step-by-Step Rollback");
    let reason_resp = ui.add(
        egui::TextEdit::singleline(&mut drawer_state.rollback_reason_draft)
            .hint_text("Human rationale for rollback (required)..."),
    );
    drawer_state.record_focusable_response(ui, shell, &palette, &reason_resp);
    let reason_non_empty = !drawer_state.rollback_reason_draft.trim().is_empty();
    let has_steps = !shell.ai_inspector().activity_stream.is_empty();
    ui.horizontal(|ui| {
        let rb1_resp = ui.add_enabled(
            reason_non_empty && has_steps,
            egui::Button::new("Rollback 1 Step")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &rb1_resp);
        if rb1_resp.clicked()
            && let Some(cmd) = shell
                .ai_inspector()
                .rollback_one_step(drawer_state.rollback_reason_draft.clone())
        {
            shell.push_ai_inspector_command(cmd);
        }
        let mut steps_u32 = u32::try_from(drawer_state.rollback_steps.max(1)).unwrap_or(1);
        let drag_resp = ui.add(egui::DragValue::new(&mut steps_u32).range(1..=20));
        drawer_state.record_focusable_response(ui, shell, &palette, &drag_resp);
        drawer_state.rollback_steps = usize::try_from(steps_u32).unwrap_or(1).max(1);
        let rbn_resp = ui.add_enabled(
            reason_non_empty && has_steps,
            egui::Button::new(format!("Rollback {} Steps", drawer_state.rollback_steps))
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &rbn_resp);
        if rbn_resp.clicked()
            && let Some(cmd) = shell.ai_inspector().rollback_steps(
                drawer_state.rollback_steps,
                drawer_state.rollback_reason_draft.clone(),
            )
        {
            shell.push_ai_inspector_command(cmd);
        }
    });

    let mut restore_checkpoint_id: Option<u64> = None;
    {
        let checkpoints = &shell.ai_inspector().checkpoints;
        if !checkpoints.is_empty() {
            ui.add_space(6.0);
            ui.label("Checkpoints");
            for cp in checkpoints {
                ui.horizontal(|ui| {
                    ui.label(format!("#{} {}", cp.step_index, cp.label));
                    let restore_resp = ui.add_enabled(
                        reason_non_empty,
                        egui::Button::new("Restore")
                            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                    );
                    drawer_state.record_focusable_response(ui, shell, &palette, &restore_resp);
                    if restore_resp.clicked() {
                        restore_checkpoint_id = Some(cp.checkpoint_id);
                    }
                });
                let cp_meta = format!("{} • {} ms", cp.url, cp.created_at_ms);
                ui.add(egui::Label::new(egui::RichText::new(&cp_meta).weak()).truncate())
                    .on_hover_text(cp_meta);
            }
        }
    }
    if let Some(checkpoint_id) = restore_checkpoint_id
        && let Some(cmd) = shell
            .ai_inspector()
            .restore_checkpoint(checkpoint_id, drawer_state.rollback_reason_draft.clone())
    {
        shell.push_ai_inspector_command(cmd);
    }

    ui.add_space(8.0);
    ui.separator();
    render_translation_override_section(ui, shell, drawer_state, result);

    ui.add_space(8.0);
    ui.separator();
    render_multi_agent_chat_controls_section(ui, shell, drawer_state);

    ui.add_space(8.0);
    ui.separator();
    ui.label("Live Activity Stream");
    let mut redact_id: Option<u64> = None;
    {
        let stream = &shell.ai_inspector().activity_stream;
        let total = stream.len();
        let row_height = two_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("ai_inspector_activity_scroll")
            .show_rows(ui, row_height, total, |ui, row_range| {
                for row_idx in row_range {
                    let Some(entry) = total
                        .checked_sub(1 + row_idx)
                        .and_then(|idx| stream.get(idx))
                    else {
                        continue;
                    };
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if !entry.redacted {
                                            let redact_resp = ui.add(
                                                egui::Button::new("Redact").min_size(egui::vec2(
                                                    MIN_DRAWER_TARGET_PX,
                                                    MIN_DRAWER_TARGET_PX,
                                                )),
                                            );
                                            drawer_state.record_focusable_response(
                                                ui,
                                                shell,
                                                &palette,
                                                &redact_resp,
                                            );
                                            if redact_resp.clicked() {
                                                redact_id = Some(entry.entry_id);
                                            }
                                        }
                                        if let Some(channel) = entry.bridge_channel.as_deref() {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(format!("({channel})"))
                                                        .weak(),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(channel);
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let kind_label = activity_kind_label(entry.kind);
                                                let header = format!(
                                                    "[S{}] [{}] {} • {} ms",
                                                    entry.step_index,
                                                    kind_label,
                                                    entry.agent_id,
                                                    entry.timestamp_ms
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&header).strong(),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(header);
                                            },
                                        );
                                    },
                                );
                            });
                            ui.add(egui::Label::new(&entry.summary).truncate())
                                .on_hover_text(&entry.summary);
                            ui.separator();
                        },
                    );
                }
            });
    }
    if let Some(entry_id) = redact_id
        && let Some(cmd) = shell.ai_inspector_mut().redact_entry(entry_id)
    {
        shell.push_ai_inspector_command(cmd);
    }
}
