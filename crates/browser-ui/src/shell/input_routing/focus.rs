//! Keyboard focus cycling, viewport focus boundary exits, and arrow-key navigation.

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::input::{ArrowDirection, FocusExitDirection, InputOutcome, UiCommand};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Cycles keyboard focus forward or backward across modal safety-prompt controls,
    /// mounted viewport accessibility subtrees, or top-level chrome landmarks.
    pub(super) fn cycle_focus(&mut self, forward: bool) -> InputOutcome {
        if let Some(prompt) = self.active_safety_prompt.as_mut() {
            let action_count = prompt.actions.len();
            let target = if action_count == 0 {
                ChromeFocusTarget::SafetyPromptMessageInput
            } else {
                match self.focus_state.active_target {
                    ChromeFocusTarget::SafetyPromptMessageInput => {
                        prompt.focused_action_index = if forward { 0 } else { action_count - 1 };
                        ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index)
                    }
                    ChromeFocusTarget::SafetyPromptAction(idx) => {
                        let clamped = idx.min(action_count - 1);
                        if forward {
                            if clamped + 1 < action_count {
                                prompt.focused_action_index = clamped + 1;
                                ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index)
                            } else {
                                ChromeFocusTarget::SafetyPromptMessageInput
                            }
                        } else if clamped == 0 {
                            ChromeFocusTarget::SafetyPromptMessageInput
                        } else {
                            prompt.focused_action_index = clamped - 1;
                            ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index)
                        }
                    }
                    _ => {
                        if forward {
                            prompt.focused_action_index = 0;
                            ChromeFocusTarget::SafetyPromptAction(0)
                        } else {
                            ChromeFocusTarget::SafetyPromptMessageInput
                        }
                    }
                }
            };
            self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
            return InputOutcome::FocusChanged { target };
        }

        let landmarks = self.layout.focus_landmarks();

        // Handle traversal inside a mounted viewport accessibility subtree without focus traps
        // (WCAG 2.2 SC 2.1.2 & SC 2.4.3).
        if let Some(subtree) = self.viewport_subtree.as_ref() {
            match self.focus_state.active_target {
                ChromeFocusTarget::ViewportNode(current_id) => {
                    let next_in_viewport = if forward {
                        subtree.next_focusable(current_id)
                    } else {
                        subtree.previous_focusable(current_id)
                    };
                    if let Some(next_id) = next_in_viewport {
                        let target = ChromeFocusTarget::ViewportNode(next_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        self.sync_focus_derived_state();
                        return InputOutcome::FocusChanged { target };
                    }
                    // Boundary reached: exit cleanly to the adjacent chrome landmark.
                    let exit_dir = if forward {
                        FocusExitDirection::Forward
                    } else {
                        FocusExitDirection::Backward
                    };
                    return self.handle_focus_boundary_exit(exit_dir);
                }
                ChromeFocusTarget::WebViewport if forward => {
                    if let Some(first_id) = subtree.first_focusable() {
                        let target = ChromeFocusTarget::ViewportNode(first_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        self.sync_focus_derived_state();
                        return InputOutcome::FocusChanged { target };
                    }
                }
                _ => {}
            }
        }

        let current_landmark = match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(_) => ChromeFocusTarget::TabTree,
            ChromeFocusTarget::ViewportNode(_) | ChromeFocusTarget::FindInPageInput => {
                ChromeFocusTarget::WebViewport
            }
            ChromeFocusTarget::BookmarksDrawer
            | ChromeFocusTarget::HistoryDrawer
            | ChromeFocusTarget::DownloadsDrawer
            | ChromeFocusTarget::AiInspectorPanel
            | ChromeFocusTarget::ActionLogPanel
            | ChromeFocusTarget::TabContextPanel
            | ChromeFocusTarget::MediaEditorPanel
            | ChromeFocusTarget::MetadataInspectorPanel
            | ChromeFocusTarget::TranslationOverrideSection
            | ChromeFocusTarget::TranslationOverrideLanguageInput => {
                ChromeFocusTarget::SettingsPanel
            }
            other => other,
        };
        let current_idx = landmarks
            .iter()
            .position(|landmark| *landmark == current_landmark)
            .unwrap_or(0);
        let next_idx = if forward {
            (current_idx + 1) % landmarks.len()
        } else if current_idx == 0 {
            landmarks.len() - 1
        } else {
            current_idx - 1
        };

        let mut target = landmarks[next_idx];
        if target == ChromeFocusTarget::WebViewport
            && let Some(subtree) = self.viewport_subtree.as_ref()
        {
            let entry_node = if forward {
                subtree.first_focusable()
            } else {
                subtree.last_focusable()
            };
            if let Some(node_id) = entry_node {
                target = ChromeFocusTarget::ViewportNode(node_id);
            }
        }
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        InputOutcome::FocusChanged { target }
    }

    /// Moves focus out of the web viewport landmark to the adjacent chrome landmark.
    pub(super) fn handle_focus_boundary_exit(
        &mut self,
        direction: FocusExitDirection,
    ) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            return InputOutcome::Unhandled;
        }
        let landmarks = self.layout.focus_landmarks();
        let viewport_idx = landmarks
            .iter()
            .position(|landmark| *landmark == ChromeFocusTarget::WebViewport)
            .unwrap_or(0);
        let target_idx = match direction {
            FocusExitDirection::Forward => (viewport_idx + 1) % landmarks.len(),
            FocusExitDirection::Backward => {
                if viewport_idx == 0 {
                    landmarks.len() - 1
                } else {
                    viewport_idx - 1
                }
            }
        };
        let target = landmarks[target_idx];
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        InputOutcome::FocusChanged { target }
    }

    /// Handles directional arrow-key movement inside modal safety prompts and the tab tree.
    pub(super) fn handle_arrow_move(&mut self, direction: ArrowDirection) -> InputOutcome {
        if let Some(prompt) = self.active_safety_prompt.as_mut() {
            if self.focus_state.active_target == ChromeFocusTarget::SafetyPromptMessageInput {
                return InputOutcome::Unhandled;
            }
            match direction {
                ArrowDirection::Left | ArrowDirection::Up => prompt.focus_previous_action(),
                ArrowDirection::Right | ArrowDirection::Down => prompt.focus_next_action(),
            }
            let target = ChromeFocusTarget::SafetyPromptAction(prompt.focused_action_index);
            self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
            return InputOutcome::FocusChanged { target };
        }

        match self.focus_state.active_target {
            ChromeFocusTarget::TabTree => {
                let visible = self.tab_tree.visible_nodes();
                let next_tab = match direction {
                    ArrowDirection::Down | ArrowDirection::Right => {
                        visible.first().map(|node| node.tab_id)
                    }
                    ArrowDirection::Up | ArrowDirection::Left => {
                        visible.last().map(|node| node.tab_id)
                    }
                };
                if let Some(tab_id) = next_tab {
                    let target = ChromeFocusTarget::TabItem(tab_id);
                    self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                    self.url_bar.is_focused = false;
                    return InputOutcome::FocusChanged { target };
                }
                InputOutcome::Unhandled
            }
            ChromeFocusTarget::TabItem(tab_id) => match direction {
                ArrowDirection::Down => {
                    if let Some(next_id) = self.tab_tree.next_visible_tab(tab_id) {
                        let target = ChromeFocusTarget::TabItem(next_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Up => {
                    if let Some(prev_id) = self.tab_tree.previous_visible_tab(tab_id) {
                        let target = ChromeFocusTarget::TabItem(prev_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Right => {
                    let Some(node) = self.tab_tree.node(tab_id) else {
                        return InputOutcome::Unhandled;
                    };
                    if node.has_children && !node.expanded {
                        return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                            tab_id,
                            expanded: true,
                        });
                    }
                    if let Some(child_id) = self.tab_tree.first_visible_child(tab_id) {
                        let target = ChromeFocusTarget::TabItem(child_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
                ArrowDirection::Left => {
                    let Some(node) = self.tab_tree.node(tab_id) else {
                        return InputOutcome::Unhandled;
                    };
                    if node.has_children && node.expanded {
                        return InputOutcome::Command(UiCommand::ToggleTabExpanded {
                            tab_id,
                            expanded: false,
                        });
                    }
                    if let Some(parent_id) = node.parent_id {
                        let target = ChromeFocusTarget::TabItem(parent_id);
                        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                        return InputOutcome::FocusChanged { target };
                    }
                    InputOutcome::Unhandled
                }
            },
            _ => InputOutcome::Unhandled,
        }
    }
}
