//! Input event routing for [`HeadlessUiShell`].
//!
//! Dispatches incoming [`InputEvent`] values across cohesive handler submodules:
//! - [`pointer`]: Z-layered pointer click, touch tap, tab-sidebar hit-testing, and swipe routing.
//! - [`shortcuts`]: Keyboard shortcut resolution and overlay dismissal cascade.
//! - [`focus`]: Keyboard focus cycling (safety prompt, viewport subtree, chrome landmarks),
//!   boundary exits, and arrow-key navigation.
//! - [`activation`]: Focused-target activation, safety-prompt human-message updates, and
//!   handoff control-mode toggling.

mod activation;
mod focus;
mod pointer;
mod shortcuts;

use crate::accessibility::FocusVisibleMode;
use crate::input::{InputEvent, InputOutcome, PointerButton, UiCommand};

use super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Processes an [`InputEvent`] and returns a typed [`InputOutcome`].
    pub fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        let before_focus = self.focus_state.clone();
        let before_publishes = self.bridge_publish_count;

        let outcome = match event {
            InputEvent::EmergencyStopHotkey => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            InputEvent::KeyboardShortcut { combo } => self.handle_shortcut(&combo),
            InputEvent::FocusNext => self.cycle_focus(true),
            InputEvent::FocusPrevious => self.cycle_focus(false),
            InputEvent::FocusBoundaryExit { direction } => {
                self.handle_focus_boundary_exit(direction)
            }
            InputEvent::AccessibilityAction {
                target_node_id,
                action,
            } => self.handle_accessibility_action(target_node_id, action),
            InputEvent::ArrowMove { direction } => self.handle_arrow_move(direction),
            InputEvent::ActivateFocused => self.handle_activate_focused(),
            InputEvent::DismissOverlay => self.handle_dismiss_overlay(),
            InputEvent::SetSafetyPromptHumanMessage { message } => {
                self.handle_set_safety_prompt_human_message(message)
            }
            InputEvent::PointerClick { x, y, button } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                if button == PointerButton::Primary {
                    self.handle_point_activation(x, y)
                } else {
                    InputOutcome::Unhandled
                }
            }
            InputEvent::TouchTap { x, y, .. } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                self.handle_point_activation(x, y)
            }
            InputEvent::TouchSwipe {
                direction,
                distance_px,
            } => {
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                self.handle_touch_swipe(direction, distance_px)
            }
        };

        if self.focus_state != before_focus && self.bridge_publish_count == before_publishes {
            self.publish_accessibility_snapshot();
        }

        outcome
    }
}
