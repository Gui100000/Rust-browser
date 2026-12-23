//! Keyboard shortcut resolution and overlay dismissal cascade for [`HeadlessUiShell`].

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode};
use crate::browsing::BrowserDrawerKind;
use crate::input::{InputOutcome, ShortcutAction, UiCommand};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Resolves a normalized keyboard shortcut combo against user settings and dispatches
    /// the corresponding shell action, respecting modal safety-prompt containment.
    pub(super) fn handle_shortcut(&mut self, combo: &str) -> InputOutcome {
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

    /// Dismisses the highest-priority active overlay (safety prompt, find-in-page, drawer,
    /// tab context panel, mobile tab drawer, or generic focus overlay).
    pub(super) fn handle_dismiss_overlay(&mut self) -> InputOutcome {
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
}
