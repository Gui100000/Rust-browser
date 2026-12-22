use browser_core::ControlMode;

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::browsing::BrowserDrawerKind;
use crate::input::{
    ArrowDirection, FocusExitDirection, InputEvent, InputOutcome, PointerButton,
    ShellActionCommand, ShortcutAction, SwipeDirection, UiCommand,
};

use super::{HeadlessUiShell, SWIPE_GESTURE_THRESHOLD_PX};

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

    fn handle_point_activation(&mut self, x: f32, y: f32) -> InputOutcome {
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

    fn handle_touch_swipe(&mut self, direction: SwipeDirection, distance_px: f32) -> InputOutcome {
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

    fn handle_shortcut(&mut self, combo: &str) -> InputOutcome {
        match self.settings.shortcuts.resolve_combo(combo) {
            Some(ShortcutAction::EmergencyStop) => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            Some(ShortcutAction::FocusUrlBar) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.focus_state
                    .move_to(ChromeFocusTarget::UrlBar, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = true;
                InputOutcome::Command(UiCommand::FocusUrlBar)
            }
            Some(ShortcutAction::DismissOverlay) => self.handle_dismiss_overlay(),
            Some(ShortcutAction::ToggleTabSidebar) => {
                if self.active_safety_prompt.is_some() || !self.layout.show_tab_sidebar {
                    return InputOutcome::Unhandled;
                }
                self.focus_state
                    .move_to(ChromeFocusTarget::TabTree, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::TabTree,
                }
            }
            Some(ShortcutAction::NavigateBack) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.navigate_back();
                self.focus_state
                    .move_to(ChromeFocusTarget::BackButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::BackButton,
                }
            }
            Some(ShortcutAction::NavigateForward) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.navigate_forward();
                self.focus_state
                    .move_to(ChromeFocusTarget::ForwardButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ForwardButton,
                }
            }
            Some(ShortcutAction::ReloadPage) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.reload_page();
                self.focus_state.move_to(
                    ChromeFocusTarget::ReloadStopButton,
                    FocusVisibleMode::Keyboard,
                );
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            Some(ShortcutAction::StopLoading) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.stop_loading();
                self.focus_state.move_to(
                    ChromeFocusTarget::ReloadStopButton,
                    FocusVisibleMode::Keyboard,
                );
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            Some(ShortcutAction::NewTab) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                let _ = self.new_tab();
                self.focus_state
                    .move_to(ChromeFocusTarget::NewTabButton, FocusVisibleMode::Keyboard);
                self.url_bar.is_focused = false;
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::NewTabButton,
                }
            }
            Some(ShortcutAction::CloseTab) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                if let Some(active_id) = self.tab_tree.active_tab_id {
                    let _ = self.close_tab(active_id);
                    InputOutcome::FocusChanged {
                        target: self.focus_state.active_target,
                    }
                } else {
                    InputOutcome::Unhandled
                }
            }
            Some(ShortcutAction::ToggleBookmarksDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::Bookmarks);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleHistoryDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::History);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleDownloadsDrawer) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::Downloads);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleAiInspector) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::AiInspector);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleActionLog) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_drawer(BrowserDrawerKind::ActionLog);
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ToggleTabContextPanel) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.toggle_tab_context_panel();
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::FindInPage) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                self.open_find_in_page();
                InputOutcome::FocusChanged {
                    target: self.focus_state.active_target,
                }
            }
            Some(ShortcutAction::ZoomIn) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                InputOutcome::Command(UiCommand::ZoomIn)
            }
            Some(ShortcutAction::ZoomOut) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                InputOutcome::Command(UiCommand::ZoomOut)
            }
            Some(ShortcutAction::ResetZoom) => {
                if self.active_safety_prompt.is_some() {
                    return InputOutcome::Unhandled;
                }
                InputOutcome::Command(UiCommand::ResetZoom)
            }
            None => InputOutcome::Unhandled,
        }
    }

    fn handle_dismiss_overlay(&mut self) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            self.dismiss_safety_prompt();
            return InputOutcome::Command(UiCommand::DismissSafetyPrompt);
        }
        if self.find_in_page.is_open {
            self.close_find_in_page();
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        if self.active_drawer.is_some() {
            self.close_drawer();
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        if self.tab_context_panel_open {
            self.close_tab_context_panel();
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        if self.tab_drawer_open {
            self.set_tab_drawer_open(false);
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        if self.focus_state.overlay_active {
            self.focus_state.dismiss_overlay();
            self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
            return InputOutcome::FocusChanged {
                target: self.focus_state.active_target,
            };
        }
        InputOutcome::Unhandled
    }

    fn cycle_focus(&mut self, forward: bool) -> InputOutcome {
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

    fn handle_focus_boundary_exit(&mut self, direction: FocusExitDirection) -> InputOutcome {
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

    fn handle_arrow_move(&mut self, direction: ArrowDirection) -> InputOutcome {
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

    pub(super) fn handle_set_safety_prompt_human_message(
        &mut self,
        message: String,
    ) -> InputOutcome {
        let Some(prompt) = self.active_safety_prompt.as_mut() else {
            return InputOutcome::Unhandled;
        };
        prompt.update_human_message_draft_unvalidated(message);
        let char_count = prompt.human_message_char_count();
        let remaining_chars = prompt.human_message_remaining_chars();
        let valid = !prompt.is_human_message_over_limit();
        self.publish_accessibility_snapshot();
        InputOutcome::SafetyPromptMessageUpdated {
            char_count,
            remaining_chars,
            valid,
        }
    }

    pub(super) fn handle_activate_focused(&mut self) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            let ChromeFocusTarget::SafetyPromptAction(action_idx) = self.focus_state.active_target
            else {
                return InputOutcome::Unhandled;
            };
            let Some((action_kind, pre_auth, has_draft)) =
                self.active_safety_prompt.as_ref().and_then(|prompt| {
                    prompt.actions.get(action_idx).map(|a| {
                        (
                            a.kind,
                            a.pre_auth_decision,
                            !prompt.human_message_draft.is_empty(),
                        )
                    })
                })
            else {
                return InputOutcome::Unhandled;
            };
            let pre_auth_with_msg = if let Some(decision) = pre_auth {
                if has_draft {
                    let Some(prompt) = self.active_safety_prompt.as_ref() else {
                        return InputOutcome::Unhandled;
                    };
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
            self.dismiss_safety_prompt();
            if let Some(payload) = pre_auth_with_msg {
                self.pending_shell_commands
                    .push(ShellActionCommand::PreAuthDecisionWithMessage(payload));
            } else if let Some(decision) = pre_auth {
                self.pending_shell_commands
                    .push(ShellActionCommand::PreAuthDecision(decision));
            }
            return InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: action_kind,
            });
        }

        match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(tab_id) => {
                InputOutcome::Command(UiCommand::SelectTab { tab_id })
            }
            ChromeFocusTarget::HandoffSwitch => self.toggle_handoff_control_mode_command(),
            ChromeFocusTarget::EmergencyStopButton => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            ChromeFocusTarget::ViewportNode(node_id) => {
                InputOutcome::Command(UiCommand::ActivateViewportNode { node_id })
            }
            ChromeFocusTarget::UrlBar => {
                if self.submit_url_bar().is_some() {
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::UrlBar,
                    }
                } else {
                    InputOutcome::Unhandled
                }
            }
            ChromeFocusTarget::BackButton => {
                let _ = self.navigate_back();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::BackButton,
                }
            }
            ChromeFocusTarget::ForwardButton => {
                let _ = self.navigate_forward();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ForwardButton,
                }
            }
            ChromeFocusTarget::ReloadStopButton => {
                let _ = self.reload_or_stop();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            ChromeFocusTarget::NewTabButton => {
                let _ = self.new_tab();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::NewTabButton,
                }
            }
            _ => InputOutcome::Unhandled,
        }
    }

    pub(super) fn toggle_handoff_control_mode_command(&self) -> InputOutcome {
        let next_mode = if self.handoff_switch.waiting_for_human {
            ControlMode::HumanGui
        } else {
            match self.handoff_switch.active_mode {
                ControlMode::HumanGui => ControlMode::AutonomousAgent,
                ControlMode::AutonomousAgent
                | ControlMode::Collaborative
                | ControlMode::HeadlessGrounding => ControlMode::HumanGui,
            }
        };
        InputOutcome::Command(UiCommand::RequestControlMode { mode: next_mode })
    }
}
