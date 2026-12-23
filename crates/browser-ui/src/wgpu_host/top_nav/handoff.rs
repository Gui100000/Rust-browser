//! Four-segment Handoff Switch and crimson Emergency Stop controls for the top navigation bar.

use browser_core::ControlMode;

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::input::InputEvent;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::keyboard::record_chrome_bounds;
use crate::wgpu_host::theme::ChromePalette;

use super::super::{
    ChromeRenderAction, ChromeRenderResult, muted_selectable_text, paint_focus_ring_if_focused,
};

/// Renders the high-visibility crimson Emergency Stop button that immediately halts AI execution
/// and activates Zero-Token Sleep.
pub(super) fn render_emergency_stop_button(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    target_px: f32,
) {
    let stop_btn = egui::Button::new(
        egui::RichText::new("Emergency Stop")
            .color(palette.on_emergency)
            .strong(),
    )
    .fill(palette.emergency_crimson)
    .min_size(egui::vec2(target_px, target_px.max(28.0)));
    let stop_resp = ui
        .add(stop_btn)
        .on_hover_text("Halt AI agent immediately and activate Zero-Token Sleep");
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        stop_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::EmergencyStopButton,
        stop_resp.rect,
    );
    if stop_resp.clicked() {
        let _ = shell.handle_input_command(InputEvent::EmergencyStopHotkey);
        result.actions.push(ChromeRenderAction::EmergencyStop);
    }
}

/// Renders the 4-segment Human / Collab / AI Agent Mode / Headless Handoff Switch and records
/// its combined AccessKit bounding rectangle.
pub(super) fn render_handoff_switch(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    reverse_for_rtl: bool,
    target_px: f32,
) {
    let handoff_switch = shell.handoff_switch();
    let is_waiting = handoff_switch.waiting_for_human;
    let active_mode = handoff_switch.active_mode;
    let items = [
        (
            ControlMode::HumanGui,
            "Human",
            Some("Interactive Human browsing mode"),
        ),
        (
            ControlMode::Collaborative,
            "Collab",
            Some("Switch to Collaborative mode for shared Human + AI co-browsing"),
        ),
        (
            ControlMode::AutonomousAgent,
            "AI Agent Mode",
            Some("Switch to AI Agent Mode with live agent controls and Emergency Stop"),
        ),
        (
            ControlMode::HeadlessGrounding,
            "Headless",
            Some("Switch to Headless Grounding mode (keeps window open and preserves tabs)"),
        ),
    ];
    let iter_items = if reverse_for_rtl {
        [items[3], items[2], items[1], items[0]]
    } else {
        items
    };
    let mut handoff_union = egui::Rect::NOTHING;
    for (mode, label, hover_tip) in iter_items {
        let is_active = !is_waiting && active_mode == mode;
        let mut resp = ui.add(
            egui::Button::new(muted_selectable_text(label, is_active, palette))
                .selected(is_active)
                .min_size(egui::vec2(target_px, target_px.max(26.0))),
        );
        if let Some(tip) = hover_tip {
            resp = resp.on_hover_text(tip);
        }
        if resp.clicked() && !is_active {
            result
                .actions
                .push(ChromeRenderAction::RequestControlMode(mode));
        }
        handoff_union = handoff_union.union(resp.rect);
    }
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        handoff_union,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::HandoffSwitch,
        handoff_union,
    );
}
