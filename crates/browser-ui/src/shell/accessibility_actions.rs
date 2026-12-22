//! Accessibility action dispatch across chrome controls (`NodeId 1..=32`),
//! tab tree items (`TAB_NODE_BASE..`), modal safety prompts (`SAFETY_PROMPT_ACTION_BASE..`),
//! and projected web viewport nodes (`VIEWPORT_NODE_ID_BASE..`).

use browser_core::TabId;

use crate::accessibility::node_ids;
use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::browsing::BrowserDrawerKind;
use crate::input::{AccessibilityActionKind, InputOutcome, UiCommand};

use super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Routes an incoming assistive-technology [`AccessibilityActionKind`] to the matching
    /// safety-prompt, chrome, tab-tree, or viewport node.
    ///
    /// When a modal safety prompt is active, this enforces fail-closed modal containment:
    /// only the safety prompt dialog, its human-message input, and its action buttons can
    /// receive actions; all background chrome, tab, and viewport actions return
    /// [`InputOutcome::Unhandled`].
    pub(super) fn handle_accessibility_action(
        &mut self,
        target_node_id: u64,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            return self.handle_safety_prompt_accessibility_action(target_node_id, action);
        }

        // 1. Projected web viewport node namespace (`VIEWPORT_NODE_ID_BASE..`).
        if target_node_id >= node_ids::VIEWPORT_NODE_ID_BASE {
            let local_id = target_node_id - node_ids::VIEWPORT_NODE_ID_BASE;
            return self.handle_viewport_accessibility_action(local_id, action);
        }

        // 2. Tab tree items (`TAB_NODE_BASE..VIEWPORT_NODE_ID_BASE`).
        if let Some(tab_id) = node_ids::extract_tab_id(target_node_id) {
            return self.handle_tab_accessibility_action(tab_id, action);
        }

        // 3. Static chrome controls and landmarks (`1..=32`).
        let chrome_outcome =
            self.handle_chrome_accessibility_action(target_node_id, action.clone());
        if chrome_outcome != InputOutcome::Unhandled {
            return chrome_outcome;
        }

        // 4. Legacy fallback: raw local viewport node IDs when a viewport subtree is mounted.
        if self
            .viewport_subtree
            .as_ref()
            .is_some_and(|subtree| subtree.nodes.contains_key(&target_node_id))
        {
            return self.handle_viewport_accessibility_action(target_node_id, action);
        }

        InputOutcome::Unhandled
    }

    fn handle_safety_prompt_accessibility_action(
        &mut self,
        target_node_id: u64,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        if target_node_id == node_ids::SAFETY_PROMPT {
            return match action {
                AccessibilityActionKind::Focus => {
                    let idx = self
                        .active_safety_prompt
                        .as_ref()
                        .map_or(0, |p| p.focused_action_index);
                    let target = ChromeFocusTarget::SafetyPromptAction(idx);
                    self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                    InputOutcome::FocusChanged { target }
                }
                _ => InputOutcome::Unhandled,
            };
        }

        if target_node_id == node_ids::SAFETY_PROMPT_HUMAN_MESSAGE {
            return match action {
                AccessibilityActionKind::Focus | AccessibilityActionKind::Click => {
                    let target = ChromeFocusTarget::SafetyPromptMessageInput;
                    self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                    InputOutcome::FocusChanged { target }
                }
                AccessibilityActionKind::SetValue { value } => {
                    self.focus_state.move_to(
                        ChromeFocusTarget::SafetyPromptMessageInput,
                        FocusVisibleMode::Keyboard,
                    );
                    self.handle_set_safety_prompt_human_message(value)
                }
                AccessibilityActionKind::ScrollIntoView => InputOutcome::Unhandled,
            };
        }

        if let Some(action_index) = node_ids::extract_safety_prompt_action_index(target_node_id) {
            let valid_index = self
                .active_safety_prompt
                .as_ref()
                .is_some_and(|p| action_index < p.actions.len());
            if !valid_index {
                return InputOutcome::Unhandled;
            }
            if let Some(prompt) = self.active_safety_prompt.as_mut() {
                prompt.focused_action_index = action_index;
            }
            let target = ChromeFocusTarget::SafetyPromptAction(action_index);
            self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
            return match action {
                AccessibilityActionKind::Focus => InputOutcome::FocusChanged { target },
                AccessibilityActionKind::Click => self.handle_activate_focused(),
                _ => InputOutcome::Unhandled,
            };
        }

        // Fail-closed modal containment: ignore background chrome/tab/viewport actions.
        InputOutcome::Unhandled
    }

    fn handle_tab_accessibility_action(
        &mut self,
        tab_id: TabId,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        if self.tab_tree.node(tab_id).is_none() {
            return InputOutcome::Unhandled;
        }
        let target = ChromeFocusTarget::TabItem(tab_id);
        match action {
            AccessibilityActionKind::Focus => {
                self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                self.sync_focus_derived_state();
                InputOutcome::FocusChanged { target }
            }
            AccessibilityActionKind::Click => {
                self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                self.sync_focus_derived_state();
                InputOutcome::Command(UiCommand::SelectTab { tab_id })
            }
            _ => InputOutcome::Unhandled,
        }
    }

    fn handle_chrome_accessibility_action(
        &mut self,
        target_node_id: u64,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        match target_node_id {
            node_ids::URL_BAR => match action {
                AccessibilityActionKind::Focus | AccessibilityActionKind::Click => {
                    self.focus_chrome_target(ChromeFocusTarget::UrlBar)
                }
                AccessibilityActionKind::SetValue { value } => {
                    self.focus_state
                        .move_to(ChromeFocusTarget::UrlBar, FocusVisibleMode::Keyboard);
                    self.sync_focus_derived_state();
                    self.set_url_bar_draft(value);
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::UrlBar,
                    }
                }
                AccessibilityActionKind::ScrollIntoView => InputOutcome::Unhandled,
            },
            node_ids::TAB_TREE => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::TabTree)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::HANDOFF_SWITCH => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::HandoffSwitch)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state
                        .move_to(ChromeFocusTarget::HandoffSwitch, FocusVisibleMode::Keyboard);
                    self.sync_focus_derived_state();
                    self.toggle_handoff_control_mode_command()
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::EMERGENCY_STOP => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::EmergencyStopButton)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state.move_to(
                        ChromeFocusTarget::EmergencyStopButton,
                        FocusVisibleMode::Keyboard,
                    );
                    self.sync_focus_derived_state();
                    self.emergency_stop_triggered = true;
                    InputOutcome::Command(UiCommand::EmergencyStop)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::SETTINGS_PANEL => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::SettingsPanel)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::WEB_VIEWPORT => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::WebViewport)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::BACK_BUTTON => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::BackButton)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state
                        .move_to(ChromeFocusTarget::BackButton, FocusVisibleMode::Keyboard);
                    self.sync_focus_derived_state();
                    let _ = self.navigate_back();
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::BackButton,
                    }
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::FORWARD_BUTTON => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::ForwardButton)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state
                        .move_to(ChromeFocusTarget::ForwardButton, FocusVisibleMode::Keyboard);
                    self.sync_focus_derived_state();
                    let _ = self.navigate_forward();
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::ForwardButton,
                    }
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::RELOAD_STOP_BUTTON => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::ReloadStopButton)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state.move_to(
                        ChromeFocusTarget::ReloadStopButton,
                        FocusVisibleMode::Keyboard,
                    );
                    self.sync_focus_derived_state();
                    let _ = self.reload_or_stop();
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::ReloadStopButton,
                    }
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::NEW_TAB_BUTTON => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::NewTabButton)
                }
                AccessibilityActionKind::Click => {
                    self.focus_state
                        .move_to(ChromeFocusTarget::NewTabButton, FocusVisibleMode::Keyboard);
                    self.sync_focus_derived_state();
                    let _ = self.new_tab();
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::NewTabButton,
                    }
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::BOOKMARKS_DRAWER => self.handle_drawer_focus_action(
                BrowserDrawerKind::Bookmarks,
                ChromeFocusTarget::BookmarksDrawer,
                action,
            ),
            node_ids::HISTORY_DRAWER => self.handle_drawer_focus_action(
                BrowserDrawerKind::History,
                ChromeFocusTarget::HistoryDrawer,
                action,
            ),
            node_ids::DOWNLOADS_DRAWER => self.handle_drawer_focus_action(
                BrowserDrawerKind::Downloads,
                ChromeFocusTarget::DownloadsDrawer,
                action,
            ),
            node_ids::AI_INSPECTOR_PANEL => self.handle_drawer_focus_action(
                BrowserDrawerKind::AiInspector,
                ChromeFocusTarget::AiInspectorPanel,
                action,
            ),
            node_ids::ACTION_LOG_PANEL => self.handle_drawer_focus_action(
                BrowserDrawerKind::ActionLog,
                ChromeFocusTarget::ActionLogPanel,
                action,
            ),
            node_ids::TAB_CONTEXT_PANEL => match action {
                AccessibilityActionKind::Focus if self.tab_context_panel_open => {
                    self.focus_chrome_target(ChromeFocusTarget::TabContextPanel)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::TRANSLATION_OVERRIDE_SECTION => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::TranslationOverrideSection)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::TRANSLATION_OVERRIDE_LANGUAGE_INPUT => match action {
                AccessibilityActionKind::Focus | AccessibilityActionKind::Click => {
                    self.focus_chrome_target(ChromeFocusTarget::TranslationOverrideLanguageInput)
                }
                AccessibilityActionKind::SetValue { value } => {
                    self.focus_state.move_to(
                        ChromeFocusTarget::TranslationOverrideLanguageInput,
                        FocusVisibleMode::Keyboard,
                    );
                    self.sync_focus_derived_state();
                    self.translation_override.set_custom_language_draft(value);
                    self.publish_accessibility_snapshot();
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::TranslationOverrideLanguageInput,
                    }
                }
                AccessibilityActionKind::ScrollIntoView => InputOutcome::Unhandled,
            },
            node_ids::MEDIA_EDITOR_SECTION => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::MediaEditorPanel)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::METADATA_INSPECTOR_SECTION => match action {
                AccessibilityActionKind::Focus => {
                    self.focus_chrome_target(ChromeFocusTarget::MetadataInspectorPanel)
                }
                _ => InputOutcome::Unhandled,
            },
            node_ids::FIND_IN_PAGE_INPUT => match action {
                AccessibilityActionKind::Focus | AccessibilityActionKind::Click => {
                    if self.find_in_page.is_open {
                        self.focus_chrome_target(ChromeFocusTarget::FindInPageInput)
                    } else {
                        InputOutcome::Unhandled
                    }
                }
                AccessibilityActionKind::SetValue { value } => {
                    if self.find_in_page.is_open {
                        let case_sensitive = self.find_in_page.case_sensitive;
                        self.update_find_query(value, case_sensitive);
                        self.focus_chrome_target(ChromeFocusTarget::FindInPageInput)
                    } else {
                        InputOutcome::Unhandled
                    }
                }
                AccessibilityActionKind::ScrollIntoView => InputOutcome::Unhandled,
            },
            _ => InputOutcome::Unhandled,
        }
    }

    fn handle_drawer_focus_action(
        &mut self,
        drawer: BrowserDrawerKind,
        target: ChromeFocusTarget,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        if self.active_drawer != Some(drawer) {
            return InputOutcome::Unhandled;
        }
        match action {
            AccessibilityActionKind::Focus => self.focus_chrome_target(target),
            _ => InputOutcome::Unhandled,
        }
    }

    fn focus_chrome_target(&mut self, target: ChromeFocusTarget) -> InputOutcome {
        self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
        self.sync_focus_derived_state();
        InputOutcome::FocusChanged { target }
    }

    fn handle_viewport_accessibility_action(
        &mut self,
        local_id: u64,
        action: AccessibilityActionKind,
    ) -> InputOutcome {
        let Some(node) = self
            .viewport_subtree
            .as_ref()
            .and_then(|subtree| subtree.nodes.get(&local_id))
        else {
            return InputOutcome::Unhandled;
        };
        if node.disabled || node.hidden {
            return InputOutcome::Unhandled;
        }

        match action {
            AccessibilityActionKind::Focus => {
                if !node.can_receive_focus() {
                    return InputOutcome::Unhandled;
                }
                let target = ChromeFocusTarget::ViewportNode(local_id);
                self.focus_state.move_to(target, FocusVisibleMode::Keyboard);
                self.sync_focus_derived_state();
                InputOutcome::FocusChanged { target }
            }
            AccessibilityActionKind::Click => {
                if node.can_receive_focus() {
                    self.focus_state.move_to(
                        ChromeFocusTarget::ViewportNode(local_id),
                        FocusVisibleMode::Keyboard,
                    );
                    self.sync_focus_derived_state();
                }
                InputOutcome::Command(UiCommand::ActivateViewportNode { node_id: local_id })
            }
            AccessibilityActionKind::ScrollIntoView | AccessibilityActionKind::SetValue { .. } => {
                InputOutcome::Command(UiCommand::PerformViewportAccessibilityAction {
                    node_id: local_id,
                    action,
                })
            }
        }
    }
}
