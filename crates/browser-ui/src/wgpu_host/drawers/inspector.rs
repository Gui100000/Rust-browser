//! Virtualized Live AI Inspector & Rollback and Segmented Action Log drawers that borrow
//! collections directly from [`HeadlessUiShell`], bound read-only export previews, and defer
//! mutations until after immutable borrow scopes exit.

use browser_core::{ActionActorSegment, ActionLogFileFormat, ImportMode};

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::ChromeRenderResult;
use crate::wgpu_host::theme::ChromePalette;

use super::{
    ChromeDrawerInputState, MAX_EXPORT_PREVIEW_BYTES, MIN_DRAWER_TARGET_PX,
    render_translation_override_section, truncate_utf8_prefix, two_line_drawer_row_height,
};

pub(super) fn render_ai_inspector_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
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
                if ui.button("Resume").clicked() {
                    let cmd = shell.ai_inspector_mut().resume_agent();
                    shell.push_ai_inspector_command(cmd);
                }
            } else if ui.button("Pause").clicked() {
                let cmd = shell
                    .ai_inspector_mut()
                    .pause_agent("Paused from desktop AI Inspector");
                shell.push_ai_inspector_command(cmd);
            }
        });
    });

    let available_channels = shell.ai_inspector().available_bridge_channels();
    if !available_channels.is_empty() {
        let mut selected = shell
            .ai_inspector()
            .active_bridge_channel()
            .unwrap_or("")
            .to_owned();
        ui.horizontal(|ui| {
            ui.label("Bridge Channel:");
            egui::ComboBox::from_id_salt("ai_inspector_bridge_channel")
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
        });
    }

    ui.add_space(6.0);
    ui.label("Inject Human Steering Directive");
    let mut directive = shell.ai_inspector().directive_draft.clone();
    let directive_resp =
        ui.add(egui::TextEdit::singleline(&mut directive).hint_text("Type directive..."));
    if directive_resp.changed() {
        shell.ai_inspector_mut().set_directive_draft(directive);
    }
    if ui.button("Send Directive").clicked()
        && let Some(cmd) = shell.ai_inspector_mut().submit_directive()
    {
        shell.push_ai_inspector_command(cmd);
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label("Step-by-Step Rollback");
    ui.add(
        egui::TextEdit::singleline(&mut drawer_state.rollback_reason_draft)
            .hint_text("Human rationale for rollback (required)..."),
    );
    let reason_non_empty = !drawer_state.rollback_reason_draft.trim().is_empty();
    let has_steps = !shell.ai_inspector().activity_stream.is_empty();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                reason_non_empty && has_steps,
                egui::Button::new("Rollback 1 Step"),
            )
            .clicked()
            && let Some(cmd) = shell
                .ai_inspector()
                .rollback_one_step(drawer_state.rollback_reason_draft.clone())
        {
            shell.push_ai_inspector_command(cmd);
        }
        let mut steps_u32 = u32::try_from(drawer_state.rollback_steps.max(1)).unwrap_or(1);
        ui.add(egui::DragValue::new(&mut steps_u32).range(1..=20));
        drawer_state.rollback_steps = usize::try_from(steps_u32).unwrap_or(1).max(1);
        if ui
            .add_enabled(
                reason_non_empty && has_steps,
                egui::Button::new(format!("Rollback {} Steps", drawer_state.rollback_steps)),
            )
            .clicked()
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
                    if ui
                        .add_enabled(reason_non_empty, egui::Button::new("Restore"))
                        .clicked()
                    {
                        restore_checkpoint_id = Some(cp.checkpoint_id);
                    }
                });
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
    render_translation_override_section(ui, shell, result);

    ui.add_space(8.0);
    ui.separator();
    render_multi_agent_chat_controls_section(ui, shell);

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
                                        if !entry.redacted
                                            && ui
                                                .add(egui::Button::new("Redact").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .clicked()
                                        {
                                            redact_id = Some(entry.entry_id);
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
                                                let header = format!(
                                                    "[S{}] {}",
                                                    entry.step_index, entry.agent_id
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

fn render_multi_agent_chat_controls_section(ui: &mut egui::Ui, shell: &mut HeadlessUiShell) {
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
                    if ui
                        .add(
                            egui::Button::new("Unban")
                                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                        )
                        .clicked()
                    {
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

    {
        let silenced = &shell.ai_inspector().silenced_participants;
        if !silenced.is_empty() {
            ui.weak(format!("Silenced participants: {}", silenced.join(", ")));
        }
    }

    ui.add_space(4.0);
    let mut participant_draft = shell.ai_inspector().moderation_participant_draft.clone();
    if ui
        .add_sized(
            [ui.available_width(), MIN_DRAWER_TARGET_PX],
            egui::TextEdit::singleline(&mut participant_draft)
                .hint_text("Participant ID to moderate..."),
        )
        .changed()
    {
        shell.ai_inspector_mut().moderation_participant_draft = participant_draft;
    }

    let mut reason_draft = shell.ai_inspector().moderation_reason_draft.clone();
    if ui
        .add_sized(
            [ui.available_width(), MIN_DRAWER_TARGET_PX],
            egui::TextEdit::singleline(&mut reason_draft)
                .hint_text("Optional moderation rationale..."),
        )
        .changed()
    {
        shell.ai_inspector_mut().moderation_reason_draft = reason_draft;
    }

    ui.horizontal_wrapped(|ui| {
        if ui
            .add(
                egui::Button::new("Inspect")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
        {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            if let Ok(cmd) = shell.ai_inspector_mut().inspect_chat_participant(&target) {
                shell.push_chat_moderation_command(cmd);
            }
        }
        if ui
            .add(
                egui::Button::new("Ban")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
        {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .ban_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
        if ui
            .add(
                egui::Button::new("Unban")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
        {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .unban_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
        if ui
            .add(
                egui::Button::new("Silence")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
        {
            let target = shell.ai_inspector().moderation_participant_draft.clone();
            let reason = shell.ai_inspector().moderation_reason_draft.clone();
            if let Ok(cmd) = shell
                .ai_inspector_mut()
                .silence_chat_participant(&target, reason)
            {
                shell.push_chat_moderation_command(cmd);
            }
        }
    });

    if let Some(err) = shell.ai_inspector().last_moderation_error.as_deref() {
        let palette = ChromePalette::for_shell(shell);
        ui.colored_label(palette.error_text, err);
    }
}

pub(super) fn render_action_log_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
) {
    let badge = shell.action_log_viewer().error_analysis_badge();
    ui.strong(badge);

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

        if ui.checkbox(&mut show_human, "Human").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::Human, show_human);
        }
        if ui.checkbox(&mut show_ai, "AI Agent").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::AiAgent, show_ai);
        }
        if ui.checkbox(&mut show_llm, "Non-Agentic LLM").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::NonAgenticLlm, show_llm);
        }
    });

    let mut query = shell.action_log_viewer().search_query.clone();
    if ui
        .add(egui::TextEdit::singleline(&mut query).hint_text("Search action log..."))
        .changed()
    {
        shell.action_log_viewer_mut().set_search_query(query);
    }

    ui.horizontal_wrapped(|ui| {
        if ui.button("Export JSON").clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Json);
            shell.push_action_log_command(cmd);
        }
        if ui.button("Export NDJSON").clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Ndjson);
            shell.push_action_log_command(cmd);
        }
        if !shell.action_log_viewer().selected_entry_ids.is_empty()
            && ui.button("Delete Selected").clicked()
            && let Some(del_cmd) = shell.action_log_viewer().delete_selected_command()
        {
            shell.push_action_log_command(del_cmd);
        }
        if ui.button("Clear All").clicked() {
            let cmd = shell.action_log_viewer().clear_all_command();
            shell.push_action_log_command(cmd);
        }
    });

    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut drawer_state.action_log_import_draft)
                .hint_text("Paste NDJSON to import..."),
        );
        if ui.button("Import").clicked() && !drawer_state.action_log_import_draft.trim().is_empty()
        {
            let payload = std::mem::take(&mut drawer_state.action_log_import_draft);
            let cmd = shell.action_log_viewer().import_command(
                ActionLogFileFormat::Ndjson,
                payload,
                ImportMode::Append,
            );
            shell.push_action_log_command(cmd);
        }
    });

    let mut clear_export = false;
    if let (Some(format), Some(payload)) = (
        shell.action_log_viewer().last_export_format,
        shell.action_log_viewer().last_export_payload.as_deref(),
    ) {
        let format_label = match format {
            ActionLogFileFormat::Json => "JSON",
            ActionLogFileFormat::Ndjson => "NDJSON",
        };
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong(format!(
                "Last Export ({format_label}, {} bytes)",
                payload.len()
            ));
            if ui
                .add(
                    egui::Button::new("Clear")
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                )
                .clicked()
            {
                clear_export = true;
            }
        });
        let (mut preview_slice, truncated) =
            truncate_utf8_prefix(payload, MAX_EXPORT_PREVIEW_BYTES);
        egui::ScrollArea::vertical()
            .id_salt("action_log_export_preview_scroll")
            .max_height(96.0)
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
                "Preview truncated to {} of {} bytes (full export preserved).",
                preview_slice.len(),
                payload.len()
            ));
        }
    }
    if clear_export {
        shell.action_log_viewer_mut().clear_last_export();
    }

    ui.separator();
    let mut toggle_select: Option<u64> = None;
    {
        let viewer = shell.action_log_viewer();
        let entries = viewer.visible_entries();
        let row_height = two_line_drawer_row_height(ui);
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
                                if ui.checkbox(&mut selected, "").changed() {
                                    toggle_select = Some(entry.entry_id);
                                }
                                let header = format!("[{:?}] {}", entry.segment, entry.action_kind);
                                ui.add(
                                    egui::Label::new(egui::RichText::new(&header).strong())
                                        .truncate(),
                                )
                                .on_hover_text(header);
                            });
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
