//! Mode-aware visual differentiation for Human GUI, AI Agent Mode, Headless Grounding, and
//! Waiting-for-Human (Zero-Token Sleep) states in the desktop `egui 0.38` browser chrome.

use browser_core::ControlMode;

use crate::browsing::BrowserDrawerKind;
use crate::safety_prompt::SafetyPromptActionKind;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, responsive_min_target_px};
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum logical width (in `egui` points) required to render the active mode banner on a
/// single horizontal row without clipping right-aligned recovery buttons at 200% zoom.
const MODE_BANNER_SINGLE_ROW_MIN_WIDTH: f32 = 900.0;

/// Returns a mode-differentiated frame for the top navigation bar so AI Agent Mode, Headless
/// Grounding, and Waiting-for-Human states are immediately distinguishable from Human browsing.
pub(crate) fn top_bar_frame(
    ui: &egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
) -> egui::Frame {
    let sw = shell.handoff_switch();
    let (fill, stroke) = if sw.waiting_for_human {
        (
            palette.notice_bg,
            egui::Stroke::new(2.0, palette.emergency_crimson),
        )
    } else {
        match sw.active_mode {
            ControlMode::AutonomousAgent | ControlMode::Collaborative => (
                palette.agent_banner_bg,
                egui::Stroke::new(2.0, palette.agent_accent),
            ),
            ControlMode::HeadlessGrounding => (
                palette.headless_banner_bg,
                egui::Stroke::new(2.0, palette.headless_accent),
            ),
            ControlMode::HumanGui => (palette.surface_container_low, egui::Stroke::NONE),
        }
    };
    egui::Frame::side_top_panel(ui.style())
        .fill(fill)
        .stroke(stroke)
        .inner_margin(egui::Margin::symmetric(10, 6))
}

/// Returns a mode-differentiated frame for the central web content viewport, adding a clear
/// semantic accent outline during AI Agent, Headless Grounding, or Waiting-for-Human states.
pub(crate) fn viewport_panel_frame(
    ui: &egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
) -> egui::Frame {
    let sw = shell.handoff_switch();
    let stroke = if sw.waiting_for_human {
        egui::Stroke::new(2.0, palette.emergency_crimson)
    } else {
        match sw.active_mode {
            ControlMode::AutonomousAgent | ControlMode::Collaborative => {
                egui::Stroke::new(2.0, palette.agent_accent)
            }
            ControlMode::HeadlessGrounding => egui::Stroke::new(2.0, palette.headless_accent),
            ControlMode::HumanGui => egui::Stroke::NONE,
        }
    };
    egui::Frame::central_panel(ui.style())
        .fill(palette.viewport_bg)
        .stroke(stroke)
        .inner_margin(egui::Margin::same(0))
}

/// Renders a dedicated, non-overlapping top status & handoff banner whenever the browser is in
/// AI Agent Mode, Headless Grounding Mode, or paused Waiting for Human.
///
/// Returns `true` when the banner was rendered (`false` in standard Human GUI browsing).
pub(crate) fn render_active_mode_banner(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) -> bool {
    let sw = shell.handoff_switch().clone();
    if !sw.waiting_for_human && sw.active_mode == ControlMode::HumanGui {
        return false;
    }

    let (bg, border, badge_fill, badge_fg, badge_text, status_copy) = if sw.waiting_for_human {
        (
            palette.notice_bg,
            palette.emergency_crimson,
            palette.emergency_crimson,
            palette.on_emergency,
            "PAUSED — ZERO-TOKEN SLEEP",
            "Agent execution is halted awaiting human review.",
        )
    } else {
        match sw.active_mode {
            ControlMode::AutonomousAgent => (
                palette.agent_banner_bg,
                palette.agent_accent,
                palette.agent_accent,
                palette.agent_on_accent,
                "AI AGENT MODE",
                "Autonomous agent controls active — Emergency Stop is armed.",
            ),
            ControlMode::Collaborative => (
                palette.agent_banner_bg,
                palette.agent_accent,
                palette.agent_accent,
                palette.agent_on_accent,
                "COLLABORATIVE AI MODE",
                "Human + AI co-browsing active — Emergency Stop is armed.",
            ),
            ControlMode::HeadlessGrounding => (
                palette.headless_banner_bg,
                palette.headless_accent,
                palette.headless_accent,
                palette.headless_on_accent,
                "HEADLESS GROUNDING",
                "Background grounding active — window kept open with all tabs preserved.",
            ),
            ControlMode::HumanGui => return false,
        }
    };

    let target_px = responsive_min_target_px(shell);

    egui::Panel::top("rust_browser_mode_banner")
        .frame(
            egui::Frame::side_top_panel(ui.style())
                .fill(bg)
                .stroke(egui::Stroke::new(1.0, border))
                .inner_margin(egui::Margin::symmetric(12, 5)),
        )
        .show(ui, |ui| {
            let single_row = ui.available_width() >= MODE_BANNER_SINGLE_ROW_MIN_WIDTH;
            if single_row {
                ui.horizontal(|ui| {
                    render_mode_banner_badge_and_copy(
                        ui,
                        badge_fill,
                        badge_fg,
                        badge_text,
                        status_copy,
                        palette,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        render_mode_banner_actions(
                            ui,
                            shell,
                            palette,
                            drawer_state,
                            result,
                            sw.waiting_for_human,
                            sw.active_mode,
                            target_px,
                            true,
                        );
                    });
                });
            } else {
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        render_mode_banner_badge_and_copy(
                            ui,
                            badge_fill,
                            badge_fg,
                            badge_text,
                            status_copy,
                            palette,
                        );
                    });
                    ui.horizontal_wrapped(|ui| {
                        render_mode_banner_actions(
                            ui,
                            shell,
                            palette,
                            drawer_state,
                            result,
                            sw.waiting_for_human,
                            sw.active_mode,
                            target_px,
                            false,
                        );
                    });
                });
            }
        });

    true
}

fn render_mode_banner_badge_and_copy(
    ui: &mut egui::Ui,
    badge_fill: egui::Color32,
    badge_fg: egui::Color32,
    badge_text: &str,
    status_copy: &str,
    palette: &ChromePalette,
) {
    egui::Frame::NONE
        .fill(badge_fill)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(badge_text).color(badge_fg).strong());
        });
    ui.add_space(6.0);
    ui.label(egui::RichText::new(status_copy).color(palette.on_surface));
}

#[allow(clippy::too_many_arguments)]
fn render_mode_banner_actions(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    waiting_for_human: bool,
    active_mode: ControlMode,
    target_px: f32,
    right_to_left: bool,
) {
    if waiting_for_human {
        let render_review = |ui: &mut egui::Ui, result: &mut ChromeRenderResult| {
            if ui
                .add(egui::Button::new("Review Prompt").min_size(egui::vec2(target_px, target_px)))
                .on_hover_text("Reopen the safety prompt to review why execution paused")
                .clicked()
            {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui,
                ));
            }
        };
        let render_take_manual = |ui: &mut egui::Ui, result: &mut ChromeRenderResult| {
            if ui
                .add(
                    egui::Button::new("Take Manual Control")
                        .min_size(egui::vec2(target_px, target_px)),
                )
                .on_hover_text(
                    "Exit paused state and return full interactive control to Human Mode",
                )
                .clicked()
            {
                result
                    .actions
                    .push(ChromeRenderAction::ResolveSafetyPrompt {
                        action: SafetyPromptActionKind::TakeManualControl,
                        pre_auth: None,
                    });
            }
        };
        let render_resume = |ui: &mut egui::Ui, result: &mut ChromeRenderResult| {
            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("Resume Agent")
                            .color(palette.on_primary)
                            .strong(),
                    )
                    .fill(palette.primary_accent)
                    .min_size(egui::vec2(target_px, target_px)),
                )
                .on_hover_text("Resolve paused handoff and resume AI Agent execution")
                .clicked()
            {
                result
                    .actions
                    .push(ChromeRenderAction::ResolveSafetyPrompt {
                        action: SafetyPromptActionKind::ResumeAgent,
                        pre_auth: None,
                    });
            }
        };

        if right_to_left {
            // In right-to-left layout, first added appears rightmost, matching
            // [Resume Agent] [Take Manual Control] [Review Prompt] left-to-right.
            render_review(ui, result);
            render_take_manual(ui, result);
            render_resume(ui, result);
        } else {
            render_resume(ui, result);
            render_take_manual(ui, result);
            render_review(ui, result);
        }
        return;
    }

    match active_mode {
        ControlMode::AutonomousAgent | ControlMode::Collaborative => {
            if ui
                .add(
                    egui::Button::new("Hand Off to Human")
                        .min_size(egui::vec2(target_px, target_px)),
                )
                .on_hover_text("Return full interactive control to Human Mode")
                .clicked()
            {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui,
                ));
            }
            let ai_open = shell.active_drawer() == Some(BrowserDrawerKind::AiInspector)
                && !drawer_state.settings_open
                && !drawer_state.media_editor_open
                && !drawer_state.metadata_inspector_open;
            if ui
                .add(
                    egui::Button::new(if ai_open {
                        "Hide AI Inspector"
                    } else {
                        "Open AI Inspector"
                    })
                    .min_size(egui::vec2(target_px, target_px)),
                )
                .clicked()
            {
                drawer_state.settings_open = false;
                drawer_state.media_editor_open = false;
                drawer_state.metadata_inspector_open = false;
                if shell.is_tab_context_panel_open() {
                    shell.close_tab_context_panel();
                }
                if ai_open {
                    shell.close_drawer();
                } else {
                    shell.open_drawer(BrowserDrawerKind::AiInspector);
                }
            }
        }
        ControlMode::HeadlessGrounding => {
            if ui
                .add(
                    egui::Button::new("Return to Human Browsing")
                        .min_size(egui::vec2(target_px, target_px)),
                )
                .on_hover_text("Resume interactive Human browsing")
                .clicked()
            {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui,
                ));
            }
            if ui
                .add(
                    egui::Button::new("Switch to AI Agent Mode")
                        .min_size(egui::vec2(target_px, target_px)),
                )
                .on_hover_text("Switch to visible AI Agent Mode")
                .clicked()
            {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::AutonomousAgent,
                ));
            }
        }
        ControlMode::HumanGui => {}
    }
}

/// Renders a concise mode indicator badge in the bottom status bar.
pub(crate) fn render_mode_status_pill(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
) {
    let sw = shell.handoff_switch();
    let (color, label) = if sw.waiting_for_human {
        (palette.error_text, "Mode: Waiting for Human")
    } else {
        match sw.active_mode {
            ControlMode::HumanGui => (palette.on_surface_variant, "Mode: Human"),
            ControlMode::AutonomousAgent => (palette.agent_accent, "Mode: AI Agent"),
            ControlMode::Collaborative => (palette.agent_accent, "Mode: Collaborative AI"),
            ControlMode::HeadlessGrounding => (palette.headless_accent, "Mode: Headless Grounding"),
        }
    };
    ui.label(egui::RichText::new(label).color(color).strong());
}
