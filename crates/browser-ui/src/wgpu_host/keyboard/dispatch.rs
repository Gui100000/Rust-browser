//! Escape dismissal priority chain, [`InputOutcome`] -> [`ChromeRenderAction`] dispatch, and
//! shell drawer shortcut classification.

use crate::input::{
    InputEvent, InputOutcome, ShellActionCommand, ShortcutAction, UiCommand,
    VIEWPORT_ZOOM_STEP_FACTOR,
};
use crate::safety_prompt::PreAuthDecisionCommand;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

use super::focus::url_bar_egui_id;

pub(super) fn handle_escape_dismissal(
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) -> bool {
    // Priority 1: Blocking modal safety prompt always takes precedence.
    if shell.active_safety_prompt().is_some() {
        let outcome = shell.handle_input_command(InputEvent::DismissOverlay);
        if outcome == InputOutcome::Command(UiCommand::DismissSafetyPrompt) {
            result.actions.push(ChromeRenderAction::DismissSafetyPrompt);
            return true;
        }
        return outcome != InputOutcome::Unhandled;
    }

    // Priority 1b: Floating Find-in-Page bar closes on Escape below blocking safety prompts.
    if shell.find_in_page().is_open {
        shell.close_find_in_page();
        return true;
    }

    // Priority 2: Host-owned right-hand panels (Settings, Media Editor, Metadata Inspector).
    if drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
    {
        drawer_state.settings_open = false;
        drawer_state.media_editor_open = false;
        drawer_state.metadata_inspector_open = false;
        if let Some(prev) = drawer_state.previous_focus.take() {
            shell.set_focus(prev);
        }
        return true;
    }

    // Priority 3: Shell-owned drawers / Tab Context / overlays.
    let outcome = shell.handle_input_command(InputEvent::DismissOverlay);
    outcome != InputOutcome::Unhandled
}

pub(super) fn route_input_outcome(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    outcome: InputOutcome,
    pre_auth: Option<PreAuthDecisionCommand>,
    result: &mut ChromeRenderResult,
) {
    if let InputOutcome::Command(cmd) = outcome {
        match cmd {
            UiCommand::EmergencyStop => {
                result.actions.push(ChromeRenderAction::EmergencyStop);
            }
            UiCommand::RequestControlMode { mode } => {
                result
                    .actions
                    .push(ChromeRenderAction::RequestControlMode(mode));
            }
            UiCommand::FocusUrlBar => {
                ctx.memory_mut(|m| m.request_focus(url_bar_egui_id()));
            }
            UiCommand::DismissSafetyPrompt => {
                result.actions.push(ChromeRenderAction::DismissSafetyPrompt);
            }
            UiCommand::SelectTab { tab_id } => {
                result.actions.push(ChromeRenderAction::SelectTab(tab_id));
            }
            UiCommand::ResolveSafetyPrompt { action } => {
                result
                    .actions
                    .push(ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth });
            }
            UiCommand::ZoomIn => {
                result.actions.push(ChromeRenderAction::ZoomViewport {
                    delta: VIEWPORT_ZOOM_STEP_FACTOR,
                });
            }
            UiCommand::ZoomOut => {
                result.actions.push(ChromeRenderAction::ZoomViewport {
                    delta: 1.0 / VIEWPORT_ZOOM_STEP_FACTOR,
                });
            }
            UiCommand::ResetZoom => {
                result.actions.push(ChromeRenderAction::ResetViewportZoom);
            }
            other => {
                shell.push_shell_command(ShellActionCommand::Core(other));
            }
        }
    }
}

pub(super) const fn is_shell_drawer_shortcut(action: ShortcutAction) -> bool {
    matches!(
        action,
        ShortcutAction::ToggleBookmarksDrawer
            | ShortcutAction::ToggleHistoryDrawer
            | ShortcutAction::ToggleDownloadsDrawer
            | ShortcutAction::ToggleAiInspector
            | ShortcutAction::ToggleActionLog
            | ShortcutAction::ToggleTabContextPanel
    )
}
