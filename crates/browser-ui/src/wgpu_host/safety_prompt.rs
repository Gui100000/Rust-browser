//! Desktop `egui 0.38` Safety Prompt modal and bottom status bar rendering.
//!
//! Extracted from [`super::chrome`] to keep every desktop UI module well under 1,000 production lines.

use browser_core::TrustLevel;

use crate::accessibility::{
    AccessKitBridge, AnnouncementSeverity, ChromeFocusTarget, FocusVisibleMode, ViewportBounds,
};
use crate::host::SurfaceAttachmentState;
use crate::safety_prompt::{
    MAX_ALLOW_TIMES_COUNT, MIN_ALLOW_TIMES_COUNT, PreAuthDecisionCommand, SafetyPromptActionKind,
    format_allow_times_label,
};
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{
    ChromeRenderAction, ChromeRenderResult, paint_focus_ring, paint_focus_ring_if_focused,
};
use crate::wgpu_host::keyboard::{record_chrome_bounds, safety_prompt_message_egui_id};
use crate::wgpu_host::mode_chrome::render_mode_status_pill;
use crate::wgpu_host::theme::ChromePalette;
use crate::wgpu_host::viewport::ViewportSurfaceBinding;

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// Formats a pre-authorization trust score and [`TrustLevel`] into a plain-language label.
fn format_safety_prompt_trust_label(trust_score: u8, source_trust: TrustLevel) -> String {
    format!("Trust: {trust_score}/100 ({source_trust})")
}

pub(crate) fn render_safety_prompt_modal(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
) {
    let Some(prompt) = shell.active_safety_prompt().cloned() else {
        return;
    };

    let mut chosen: Option<(SafetyPromptActionKind, Option<PreAuthDecisionCommand>)> = None;
    let mut updated_human_draft: Option<String> = None;
    let mut human_draft = prompt.human_message_draft.clone();
    let mut selected_allow_times = prompt
        .allow_times_count
        .clamp(MIN_ALLOW_TIMES_COUNT, MAX_ALLOW_TIMES_COUNT);
    let initial_allow_times = selected_allow_times;
    let is_over_limit = prompt.is_human_message_over_limit();
    let counter_label = prompt.human_message_counter_label();
    let mut msg_gained_focus = false;

    let screen = ctx.content_rect();
    let max_content_width = (screen.width() - 32.0).clamp(120.0, 560.0);
    let min_content_width = 420.0_f32.min(max_content_width);
    let approx_buttons_per_row = (max_content_width / 130.0).floor().max(1.0);
    let approx_button_rows = (prompt.actions.len() as f32 / approx_buttons_per_row)
        .ceil()
        .max(1.0);
    let footer_reserve = approx_button_rows * 34.0 + 20.0;
    let header_rows = if max_content_width < 260.0 { 3.0 } else { 2.0 };
    let header_and_frame_reserve = header_rows * 24.0 + 48.0;
    let max_scroll_height = (screen.height() - header_and_frame_reserve - footer_reserve)
        .clamp(64.0, (screen.height() * 0.6).max(64.0));

    let modal_resp =
        egui::Modal::new(egui::Id::unique("rust_browser_safety_prompt_modal")).show(ctx, |ui| {
            ui.set_min_width(min_content_width);
            ui.set_max_width(max_content_width);

            ui.heading(&prompt.title);
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("rust_browser_safety_prompt_scroll")
                .max_height(max_scroll_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.label(&prompt.description);
                    ui.add_space(6.0);
                    ui.weak(&prompt.provenance_or_reason);

                    if let Some(agent_msg) = &prompt.agent_message {
                        ui.add_space(8.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.strong("Message from AI Agent");
                            ui.label(agent_msg);
                        });
                    }

                    if let Some(details) = &prompt.pre_auth_details {
                        ui.add_space(8.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(format!(
                                    "Risk: {} ({}/100)",
                                    details.risk_level, details.risk_score
                                ));
                                ui.separator();
                                ui.label(format_safety_prompt_trust_label(
                                    details.trust_score,
                                    details.source_trust,
                                ));
                            });
                            ui.label(format!("Origin: {}", details.origin));
                            ui.label(format!("Action: {}", details.action_kind));
                            if let Some(taint) = &details.taint_source {
                                ui.colored_label(
                                    palette.error_text,
                                    format!("Taint provenance: {taint}"),
                                );
                            }
                            for reason in &details.risk_reasons {
                                ui.weak(format!("- {reason}"));
                            }
                        });
                    }

                    ui.add_space(8.0);
                    ui.strong("Optional Message to AI Agent (max 1,000 chars)");
                    let msg_resp = ui.add(
                        egui::TextEdit::multiline(&mut human_draft)
                            .id(safety_prompt_message_egui_id())
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text(
                                "Explain your decision or suggest an alternative for the agent...",
                            ),
                    );
                    record_chrome_bounds(
                        ui,
                        shell,
                        result,
                        AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
                        msg_resp.rect,
                    );
                    paint_focus_ring_if_focused(
                        ui,
                        shell,
                        palette,
                        ChromeFocusTarget::SafetyPromptMessageInput,
                        msg_resp.rect,
                    );
                    if msg_resp.gained_focus()
                        && ui
                            .ctx()
                            .input(|i| i.pointer.any_pressed() || i.pointer.any_released())
                    {
                        msg_gained_focus = true;
                    }
                    if msg_resp.changed() {
                        updated_human_draft = Some(human_draft.clone());
                    }
                    if is_over_limit {
                        ui.colored_label(palette.error_text, &counter_label);
                    } else {
                        ui.weak(&counter_label);
                    }
                });

            ui.separator();
            ui.add_space(4.0);
            let kb_focus_visible = shell.focus_state().focus_visible == FocusVisibleMode::Keyboard;
            ui.horizontal_wrapped(|ui| {
                for (action_idx, action) in prompt.actions.iter().enumerate() {
                    if matches!(
                        action.pre_auth_decision,
                        Some(PreAuthDecisionCommand::AllowTimes(_))
                    ) {
                        let dec_resp = ui
                            .add_enabled(
                                !is_over_limit && selected_allow_times > MIN_ALLOW_TIMES_COUNT,
                                egui::Button::new("-").min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
                            )
                            .on_hover_text("Decrease repeat count");
                        if dec_resp.has_focus() && kb_focus_visible {
                            paint_focus_ring(ui, palette, dec_resp.rect);
                        }
                        if dec_resp.clicked() {
                            selected_allow_times = selected_allow_times
                                .saturating_sub(1)
                                .clamp(MIN_ALLOW_TIMES_COUNT, MAX_ALLOW_TIMES_COUNT);
                        }

                        let val_resp = ui
                            .add_enabled(
                                !is_over_limit,
                                egui::DragValue::new(&mut selected_allow_times)
                                    .range(MIN_ALLOW_TIMES_COUNT..=MAX_ALLOW_TIMES_COUNT)
                                    .clamp_existing_to_range(true)
                                    .speed(0.2),
                            )
                            .on_hover_text("Repeat count (1 to 100)");
                        if val_resp.has_focus() && kb_focus_visible {
                            paint_focus_ring(ui, palette, val_resp.rect);
                        }

                        let inc_resp = ui
                            .add_enabled(
                                !is_over_limit && selected_allow_times < MAX_ALLOW_TIMES_COUNT,
                                egui::Button::new("+").min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
                            )
                            .on_hover_text("Increase repeat count");
                        if inc_resp.has_focus() && kb_focus_visible {
                            paint_focus_ring(ui, palette, inc_resp.rect);
                        }
                        if inc_resp.clicked() {
                            selected_allow_times = selected_allow_times
                                .saturating_add(1)
                                .clamp(MIN_ALLOW_TIMES_COUNT, MAX_ALLOW_TIMES_COUNT);
                        }

                        let stepper_union = dec_resp.rect.union(val_resp.rect).union(inc_resp.rect);
                        record_chrome_bounds(
                            ui,
                            shell,
                            result,
                            AccessKitBridge::SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID,
                            stepper_union,
                        );

                        let allow_label = format_allow_times_label(selected_allow_times);
                        let allow_btn = egui::Button::new(
                            egui::RichText::new(&allow_label)
                                .color(palette.on_primary)
                                .strong(),
                        )
                        .fill(palette.primary_accent)
                        .min_size(egui::vec2(MIN_TARGET_PX, 28.0));
                        let btn_resp = ui.add_enabled(!is_over_limit, allow_btn);
                        record_chrome_bounds(
                            ui,
                            shell,
                            result,
                            AccessKitBridge::safety_prompt_action_node_id(action_idx),
                            btn_resp.rect,
                        );
                        paint_focus_ring_if_focused(
                            ui,
                            shell,
                            palette,
                            ChromeFocusTarget::SafetyPromptAction(action_idx),
                            btn_resp.rect,
                        );
                        if btn_resp.clicked() {
                            chosen = Some((
                                action.kind,
                                Some(PreAuthDecisionCommand::AllowTimes(selected_allow_times)),
                            ));
                        }
                        continue;
                    }

                    let btn = if action.is_default_safe {
                        egui::Button::new(
                            egui::RichText::new(&action.label)
                                .color(palette.on_emergency)
                                .strong(),
                        )
                        .fill(palette.emergency_crimson)
                        .min_size(egui::vec2(MIN_TARGET_PX, 28.0))
                    } else {
                        egui::Button::new(&action.label).min_size(egui::vec2(MIN_TARGET_PX, 28.0))
                    };
                    let btn_resp = ui.add_enabled(!is_over_limit, btn);
                    record_chrome_bounds(
                        ui,
                        shell,
                        result,
                        AccessKitBridge::safety_prompt_action_node_id(action_idx),
                        btn_resp.rect,
                    );
                    paint_focus_ring_if_focused(
                        ui,
                        shell,
                        palette,
                        ChromeFocusTarget::SafetyPromptAction(action_idx),
                        btn_resp.rect,
                    );
                    if btn_resp.clicked() {
                        chosen = Some((action.kind, action.pre_auth_decision));
                    }
                }
            });
        });
    if shell.is_accessibility_attached() {
        let ppp = ctx.pixels_per_point();
        let rect = modal_resp.response.rect;
        if ppp.is_finite() && ppp > 0.0 && rect.is_finite() {
            result.chrome_bounds.insert(
                AccessKitBridge::SAFETY_PROMPT_NODE_ID,
                ViewportBounds::new(
                    rect.min.x * ppp,
                    rect.min.y * ppp,
                    (rect.width() * ppp).max(0.0),
                    (rect.height() * ppp).max(0.0),
                ),
            );
        }
    }

    if msg_gained_focus {
        shell.set_focus(ChromeFocusTarget::SafetyPromptMessageInput);
    }

    if selected_allow_times != initial_allow_times
        && let Some(active) = shell.active_safety_prompt_mut()
    {
        active.set_allow_times_count(selected_allow_times);
    }

    if let Some(draft) = updated_human_draft
        && let Some(active) = shell.active_safety_prompt_mut()
    {
        active.update_human_message_draft_unvalidated(draft);
    }

    if let Some((action_kind, pre_auth)) = chosen {
        if let Some(decision) = pre_auth {
            let has_draft = shell
                .active_safety_prompt()
                .is_some_and(|p| !p.human_message_draft.is_empty());
            if has_draft {
                if shell
                    .resolve_pre_auth_prompt_with_message(decision, None)
                    .is_err()
                {
                    return;
                }
            } else {
                let _ = shell.resolve_pre_auth_prompt(decision);
            }
        } else {
            shell.dismiss_safety_prompt();
        }
        result
            .actions
            .push(ChromeRenderAction::ResolveSafetyPrompt {
                action: action_kind,
                pre_auth,
            });
    }
}

pub(crate) fn render_status_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
) {
    let mut dismiss_clicked = false;
    let status_severity = shell.latest_announcement().severity;
    let status_msg = shell.latest_announcement().message.trim().to_owned();

    ui.horizontal(|ui| {
        let (dot_color, surface_label) = match (attachment, viewport_binding) {
            (
                SurfaceAttachmentState::Attached { .. },
                Some(ViewportSurfaceBinding::CpuFallback { .. }),
            ) => (palette.notice_border, "CPU Fallback Surface Attached"),
            (SurfaceAttachmentState::Attached { .. }, _) => {
                (palette.primary_accent, "Zero-Copy GPU Surface Attached")
            }
            (SurfaceAttachmentState::Detached, _) => {
                (palette.on_surface_variant, "Surface Detached (Headless)")
            }
        };
        let (dot_rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(dot_rect.center(), 4.0, dot_color);
        ui.weak(surface_label);
        ui.separator();
        render_mode_status_pill(ui, shell, palette);
        ui.separator();
        ui.weak(format!(
            "AI Translation: {}",
            shell.translation_override().active_mode_badge()
        ));
        if !status_msg.is_empty() {
            ui.separator();
            match status_severity {
                AnnouncementSeverity::Error => {
                    let stroke_width = if palette.is_high_contrast { 1.5 } else { 1.0 };
                    egui::Frame::NONE
                        .fill(palette.window_bg)
                        .stroke(egui::Stroke::new(stroke_width, palette.error_text))
                        .corner_radius(egui::CornerRadius::same(12))
                        .inner_margin(egui::Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (err_dot, _) = ui.allocate_exact_size(
                                    egui::vec2(10.0, 10.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(
                                    err_dot.center(),
                                    4.0,
                                    palette.error_text,
                                );
                                ui.label(
                                    egui::RichText::new(&status_msg)
                                        .color(palette.error_text)
                                        .strong(),
                                );
                                let dismiss_btn = ui
                                    .add(
                                        egui::Button::new(
                                            egui::RichText::new("Dismiss")
                                                .color(palette.error_text)
                                                .strong(),
                                        )
                                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                                    )
                                    .on_hover_text("Dismiss error message");
                                if dismiss_btn.clicked() {
                                    dismiss_clicked = true;
                                }
                            });
                        });
                }
                AnnouncementSeverity::Warning => {
                    ui.label(
                        egui::RichText::new(&status_msg)
                            .color(palette.notice_border)
                            .strong(),
                    );
                }
                AnnouncementSeverity::Info => {
                    ui.weak(&status_msg);
                }
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let a11y_label = if shell.is_accessibility_attached() {
                "Accessibility Tree Active"
            } else {
                "Accessibility Tree Detached"
            };
            ui.weak(a11y_label);
        });
    });

    if dismiss_clicked {
        shell.dismiss_status_announcement();
    }
}

#[cfg(test)]
mod tests {
    use browser_core::TrustLevel;

    use super::format_safety_prompt_trust_label;

    #[test]
    fn safety_prompt_trust_label_uses_plain_language_display_for_all_variants() {
        let cases = [
            (
                18,
                TrustLevel::UntrustedWebContent,
                "Trust: 18/100 (untrusted web content)",
                "UntrustedWebContent",
            ),
            (
                55,
                TrustLevel::ExternalToolOutput,
                "Trust: 55/100 (external tool output)",
                "ExternalToolOutput",
            ),
            (
                92,
                TrustLevel::UserDirect,
                "Trust: 92/100 (user direct)",
                "UserDirect",
            ),
            (
                100,
                TrustLevel::TrustedSystem,
                "Trust: 100/100 (trusted system)",
                "TrustedSystem",
            ),
        ];

        for (score, level, expected, debug_name) in cases {
            let rendered = format_safety_prompt_trust_label(score, level);
            assert_eq!(rendered, expected);
            assert!(
                !rendered.contains(debug_name),
                "safety prompt trust label leaked raw Debug variant: {rendered}"
            );
        }
    }
}
