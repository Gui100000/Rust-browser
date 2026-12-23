//! Pointer click, touch tap, tab-sidebar hit-testing, and directional touch swipe routing.

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::input::{InputOutcome, ShellActionCommand, SwipeDirection, UiCommand};

use super::super::{HeadlessUiShell, SWIPE_GESTURE_THRESHOLD_PX};

impl HeadlessUiShell {
    /// Routes a primary pointer click or touch tap through the shell's z-layered regions:
    /// modal safety prompt, slide-over drawers, chrome bar controls, and docked tab sidebar.
    pub(super) fn handle_point_activation(&mut self, x: f32, y: f32) -> InputOutcome {
        if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
            return InputOutcome::Unhandled;
        }

        // Z-layer 1 (topmost): Active modal safety prompt captures all taps/clicks.
        if let Some(prompt) = self.active_safety_prompt.as_ref() {
            let geom = prompt.compute_layout(&self.layout);
            if let Some(action_idx) = geom
                .action_rects
                .iter()
                .position(|rect| rect.contains(x, y))
                && let Some(action_entry) = prompt.actions.get(action_idx)
            {
                let action = action_entry.kind;
                let pre_auth = action_entry.pre_auth_decision;
                let has_draft = !prompt.human_message_draft.is_empty();
                let pre_auth_with_msg = if let Some(decision) = pre_auth {
                    if has_draft {
                        match prompt.build_pre_auth_decision_with_message(decision) {
                            Ok(payload) => Some(payload),
                            Err(_) => return InputOutcome::Unhandled,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                if let Some(payload) = pre_auth_with_msg {
                    self.pending_shell_commands
                        .push(ShellActionCommand::PreAuthDecisionWithMessage(payload));
                } else if let Some(decision) = pre_auth {
                    self.pending_shell_commands
                        .push(ShellActionCommand::PreAuthDecision(decision));
                }
                return InputOutcome::Command(UiCommand::ResolveSafetyPrompt { action });
            }
            if !geom.dialog_rect.contains(x, y) {
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
            }
            return InputOutcome::Unhandled;
        }

        // Z-layer 2: Open phone slide-over tab drawer or browsing/inspector drawer overlays web content.
        if !self.layout.show_tab_sidebar && self.active_drawer.is_some() {
            if !self.layout.drawer_panel_rect.contains(x, y)
                && !self.layout.chrome_bar_rect.contains(x, y)
            {
                self.close_drawer();
                self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                return InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                };
            }
            if self.layout.drawer_panel_rect.contains(x, y) {
                let target = self
                    .active_drawer
                    .map_or(ChromeFocusTarget::WebViewport, Self::drawer_focus_target);
                self.focus_state.move_to(target, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged { target };
            }
        }
        if !self.layout.show_tab_sidebar && self.tab_drawer_open {
            if self.layout.tab_sidebar_rect.contains(x, y) {
                return self.handle_tab_sidebar_hit(x, y);
            }
            if !self.layout.chrome_bar_rect.contains(x, y) {
                self.set_tab_drawer_open(false);
                self.focus_state
                    .move_to(ChromeFocusTarget::WebViewport, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::WebViewport,
                };
            }
        }

        // Z-layer 3: Primary navigation chrome bar controls.
        if self.layout.back_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::BackButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.navigate_back();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::BackButton,
            };
        }
        if self.layout.forward_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::ForwardButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.navigate_forward();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ForwardButton,
            };
        }
        if self.layout.reload_stop_button_rect.contains(x, y) {
            self.focus_state.move_to(
                ChromeFocusTarget::ReloadStopButton,
                FocusVisibleMode::Pointer,
            );
            self.url_bar.is_focused = false;
            let _ = self.reload_or_stop();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ReloadStopButton,
            };
        }
        if self.layout.new_tab_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::NewTabButton, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            let _ = self.new_tab();
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::NewTabButton,
            };
        }
        if self.layout.address_bar_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::UrlBar, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = true;
            return InputOutcome::Command(UiCommand::FocusUrlBar);
        }
        if self.layout.emergency_stop_rect.contains(x, y) {
            self.emergency_stop_triggered = true;
            self.focus_state.move_to(
                ChromeFocusTarget::EmergencyStopButton,
                FocusVisibleMode::Pointer,
            );
            self.url_bar.is_focused = false;
            return InputOutcome::Command(UiCommand::EmergencyStop);
        }
        if self.layout.handoff_switch_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::HandoffSwitch, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::HandoffSwitch,
            };
        }
        if self.layout.settings_button_rect.contains(x, y) {
            self.focus_state
                .move_to(ChromeFocusTarget::SettingsPanel, FocusVisibleMode::Pointer);
            self.url_bar.is_focused = false;
            return InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SettingsPanel,
            };
        }
        if self.layout.tab_drawer_toggle_rect.contains(x, y) {
            if self.layout.show_tab_sidebar {
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                };
            }
            let next_open = !self.tab_drawer_open;
            self.set_tab_drawer_open(next_open);
            if next_open {
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                self.url_bar.is_focused = false;
                return InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                };
            }
            self.focus_state.focus_visible = FocusVisibleMode::Pointer;
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }

        // Z-layer 4: Docked desktop/tablet vertical tab sidebar.
        if self.layout.show_tab_sidebar && self.layout.tab_sidebar_rect.contains(x, y) {
            return self.handle_tab_sidebar_hit(x, y);
        }

        InputOutcome::Unhandled
    }

    /// Hit-tests a point within the tab sidebar or slide-over tab drawer against visible tab rows.
    fn handle_tab_sidebar_hit(&mut self, x: f32, y: f32) -> InputOutcome {
        let visible_len = self.tab_tree.visible_nodes().len();
        for idx in 0..visible_len {
            let Some(row_rect) = self.tab_row_rect(idx) else {
                break;
            };
            if row_rect.contains(x, y) {
                let (tab_id, has_children, expanded) = {
                    let visible = self.tab_tree.visible_nodes();
                    let node = visible[idx];
                    (node.tab_id, node.has_children, node.expanded)
                };
                self.focus_state.move_to(
                    ChromeFocusTarget::TabItem(tab_id),
                    FocusVisibleMode::Pointer,
                );
                self.url_bar.is_focused = false;

                if has_children
                    && self
                        .tab_expand_toggle_rect(idx)
                        .is_some_and(|toggle| toggle.contains(x, y))
                {
                    return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                        tab_id,
                        expanded: !expanded,
                    });
                }
                return InputOutcome::Command(UiCommand::SelectTab { tab_id });
            }
        }

        self.focus_state
            .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
        self.url_bar.is_focused = false;
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree,
        }
    }

    /// Handles directional touch swipe gestures (safety-prompt dismissal and mobile tab drawer).
    pub(super) fn handle_touch_swipe(
        &mut self,
        direction: SwipeDirection,
        distance_px: f32,
    ) -> InputOutcome {
        if !distance_px.is_finite() || distance_px < SWIPE_GESTURE_THRESHOLD_PX {
            return InputOutcome::Unhandled;
        }

        if self.active_safety_prompt.is_some() {
            if direction == SwipeDirection::Down {
                self.dismiss_safety_prompt_with_focus_visible(FocusVisibleMode::Pointer);
                return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
            }
            return InputOutcome::Unhandled;
        }

        if !self.layout.show_tab_sidebar {
            match direction {
                SwipeDirection::Right if !self.tab_drawer_open => {
                    self.set_tab_drawer_open(true);
                    self.focus_state
                        .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Pointer);
                    self.url_bar.is_focused = false;
                    return InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::TabTree,
                    };
                }
                SwipeDirection::Left if self.tab_drawer_open => {
                    self.set_tab_drawer_open(false);
                    self.focus_state.focus_visible = FocusVisibleMode::Pointer;
                    return InputOutcome::FocusChanged {
                        target: self.focus_state.active_target,
                    };
                }
                _ => {}
            }
        }

        InputOutcome::Unhandled
    }
}
