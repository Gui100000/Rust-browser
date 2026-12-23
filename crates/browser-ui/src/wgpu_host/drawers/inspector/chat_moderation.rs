//! Multi-Agent Text Chat Controls section for the Live AI Inspector drawer: participant ban and
//! silence lists, moderation drafts and actions, inspected participant card, and error feedback.

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::theme::ChromePalette;

use super::super::inspector_diagnostics::render_inspected_participant_card;
use super::super::{ChromeDrawerInputState, MIN_DRAWER_TARGET_PX};

pub(super) fn render_multi_agent_chat_controls_section(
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
