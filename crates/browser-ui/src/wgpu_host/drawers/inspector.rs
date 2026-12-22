//! Virtualized Live AI Inspector & Rollback and Segmented Action Log drawers that borrow
//! collections directly from [`HeadlessUiShell`], bound read-only export previews, and defer
//! mutations until after immutable borrow scopes exit.

use browser_core::{
    ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity, ImportMode,
};

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::theme::ChromePalette;

use super::inspector_diagnostics::{
    activity_kind_label, render_circuit_breaker_telemetry, render_inspected_participant_card,
};
use super::{
    ChromeDrawerInputState, MAX_EXPORT_PREVIEW_BYTES, MIN_DRAWER_TARGET_PX, drawer_target_px,
    render_translation_override_section, truncate_utf8_prefix, two_line_drawer_row_height,
};

pub(super) fn render_ai_inspector_drawer(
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

fn render_multi_agent_chat_controls_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
) {
    let palette = ChromePalette::for_shell(shell);
    ui.strong("Multi-Agent Text Chat Controls");
    ui.weak(shell.ai_inspector().chat_policy_summary_label());

    let mut unban_id: Option<String> = None;
    {
        let banned = &shell.ai_inspector().banned_participants;
        ui.add_space(4.0);
        if banned.is_empty() {
            ui.weak("Permanently banned participants: None");
        } else {
            ui.label(format!(
                "Permanently banned participants ({}):",
                banned.len()
            ));
            for record in banned {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&record.participant_id);
                    ui.weak(format!("- {}", record.reason));
                    let unban_resp = ui.add(
                        egui::Button::new("Unban")
                            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                    );
                    drawer_state.record_focusable_response(ui, shell, &palette, &unban_resp);
                    if unban_resp.clicked() {
                        unban_id = Some(record.participant_id.clone());
                    }
                });
            }
        }
    }
    if let Some(id) = unban_id
        && let Ok(cmd) = shell
            .ai_inspector_mut()
            .unban_chat_participant(&id, "Unbanned from desktop AI Inspector")
    {
        shell.push_chat_moderation_command(cmd);
    }

    let mut unsilence_id: Option<String> = None;
    {
        let silenced = &shell.ai_inspector().silenced_participants;
        ui.add_space(4.0);
        if silenced.is_empty() {
            ui.weak("Silenced participants: None");
        } else {
            ui.label(format!("Silenced participants ({}):", silenced.len()));
            for participant_id in silenced {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(participant_id);
                    let unsilence_resp = ui.add(
                        egui::Button::new("Unsilence")
                            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                    );
                    drawer_state.record_focusable_response(ui, shell, &palette, &unsilence_resp);
                    if unsilence_resp.clicked() {
                        unsilence_id = Some(participant_id.clone());
                    }
                });
            }
        }
    }
    if let Some(id) = unsilence_id
        && let Ok(cmd) = shell
            .ai_inspector_mut()
            .unsilence_chat_participant(&id, "Unsilenced from desktop AI Inspector")
    {
        shell.push_chat_moderation_command(cmd);
    }

    ui.add_space(4.0);
    let mut participant_draft = shell.ai_inspector().moderation_participant_draft.clone();
    let part_resp = ui.add_sized(
        [ui.available_width(), MIN_DRAWER_TARGET_PX],
        egui::TextEdit::singleline(&mut participant_draft)
            .hint_text("Participant ID to moderate..."),
    );
    drawer_state.record_focusable_response(ui, shell, &palette, &part_resp);
    if part_resp.changed() {
        shell.ai_inspector_mut().moderation_participant_draft = participant_draft;
    }

    let mut reason_draft = shell.ai_inspector().moderation_reason_draft.clone();
    let reason_resp = ui.add_sized(
        [ui.available_width(), MIN_DRAWER_TARGET_PX],
        egui::TextEdit::singleline(&mut reason_draft).hint_text("Optional moderation rationale..."),
    );
    drawer_state.record_focusable_response(ui, shell, &palette, &reason_resp);
    if reason_resp.changed() {
        shell.ai_inspector_mut().moderation_reason_draft = reason_draft;
    }

    ui.horizontal_wrapped(|ui| {
        let inspect_resp = ui.add(
            egui::Button::new("Inspect")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &inspect_resp);
        if inspect_resp.clicked() {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            if let Ok(cmd) = shell.ai_inspector_mut().inspect_chat_participant(&target) {
                shell.push_chat_moderation_command(cmd);
            }
        }
        let ban_resp = ui.add(
            egui::Button::new("Ban")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &ban_resp);
        if ban_resp.clicked() {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .ban_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
        let unban_btn_resp = ui.add(
            egui::Button::new("Unban")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &unban_btn_resp);
        if unban_btn_resp.clicked() {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .unban_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
        let silence_resp = ui.add(
            egui::Button::new("Silence")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &silence_resp);
        if silence_resp.clicked() {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .silence_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
        let unsilence_btn_resp = ui.add(
            egui::Button::new("Unsilence")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &unsilence_btn_resp);
        if unsilence_btn_resp.clicked() {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .unsilence_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
    });

    if let Some(summary) = shell.ai_inspector().last_inspected_participant.as_ref() {
        render_inspected_participant_card(ui, summary);
    }

    if let Some(err) = shell.ai_inspector().last_moderation_error.as_deref() {
        ui.colored_label(palette.error_text, err);
    }
}

fn three_line_drawer_row_height(ui: &egui::Ui) -> f32 {
    let body_height = ui.text_style_height(&egui::TextStyle::Body);
    let spacing_y = ui.spacing().item_spacing.y;
    two_line_drawer_row_height(ui) + body_height + spacing_y
}

pub(super) fn render_action_log_drawer(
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
                    egui::Button::new(selectable_button_text(
                        severity.label(),
                        selected,
                        &palette,
                    ))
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
            drawer_state.record_focusable_response(ui, shell, &palette, &json_resp);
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
            drawer_state.record_focusable_response(ui, shell, &palette, &ndjson_resp);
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
                drawer_state.record_focusable_response(ui, shell, &palette, &del_resp);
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
            drawer_state.record_focusable_response(ui, shell, &palette, &del_filtered_resp);
            if del_filtered_resp.clicked() && can_delete_filtered {
                let cmd = shell.action_log_viewer().delete_filtered_command();
                shell.push_action_log_command(cmd);
            }
            let clear_resp = ui.add(
                egui::Button::new("Clear All")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &clear_resp);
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
                    egui::Button::new(selectable_button_text(label, selected, &palette))
                        .selected(selected)
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &resp);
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
                    egui::Button::new(selectable_button_text(label, selected, &palette))
                        .selected(selected)
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &resp);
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
            drawer_state.record_focusable_response(ui, shell, &palette, &import_btn_resp);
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
        drawer_state.record_focusable_response(ui, shell, &palette, &import_edit_resp);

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
                drawer_state.record_focusable_response(ui, shell, &palette, &copy_resp);
                if copy_resp.clicked() {
                    ui.ctx().copy_text(payload.to_owned());
                }
                let save_resp = ui
                    .add(
                        egui::Button::new("Save to Disk")
                            .min_size(egui::vec2(target_px, target_px)),
                    )
                    .on_hover_text("Write full redacted export payload to a local file");
                drawer_state.record_focusable_response(ui, shell, &palette, &save_resp);
                if save_resp.clicked() {
                    result.actions.push(ChromeRenderAction::SaveActionLogExport);
                }
                let clear_export_resp =
                    ui.add(egui::Button::new("Clear").min_size(egui::vec2(target_px, target_px)));
                drawer_state.record_focusable_response(ui, shell, &palette, &clear_export_resp);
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
                    drawer_state.record_focusable_response(ui, shell, &palette, &preview_resp);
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
