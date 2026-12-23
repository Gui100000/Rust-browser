//! Input command handling, viewport zoom, shell command draining, and emergency stop reset
//! for [`BrowserApp`].

use browser_core::{ControlMode, ExecutionMode, HandoffState, TabManager, TabState, TrustLevel};
#[cfg(doc)]
use browser_ui::HeadlessUiShell;
use browser_ui::{
    InputEvent, InputOutcome, PreAuthDecisionCommand, SafetyPromptActionKind, SafetyPromptModel,
    ShellActionCommand, UiCommand, UiShell,
};

use crate::BrowserApp;

impl BrowserApp {
    /// Forwards a UI [`InputEvent`] to [`HeadlessUiShell`], applies any returned
    /// [`UiCommand`] to [`browser_core::InMemoryTabManager`] and
    /// [`agent_mcp::SharedStateOrchestrator`], re-synchronizes UI tab and handoff state, and
    /// returns the typed [`InputOutcome`].
    ///
    /// - [`UiCommand::SelectTab`]: activates the tab in [`browser_core::InMemoryTabManager`] and
    ///   sets it active in [`agent_mcp::SharedStateOrchestrator`] if registered, then re-syncs the
    ///   UI tab tree and URL bar.
    /// - [`UiCommand::ToggleTabExpanded`]: updates the tab's expanded state in
    ///   [`browser_core::InMemoryTabManager`] and re-syncs the UI tab tree.
    /// - [`UiCommand::EmergencyStop`][]: triggers
    ///   [`agent_mcp::SharedStateOrchestrator::emergency_stop`], marks the active tab
    ///   [`TabState::WaitingForHuman`], and re-syncs handoff and tab state.
    /// - [`UiCommand::ResolveSafetyPrompt`] / [`UiCommand::DismissSafetyPrompt`]: applies
    ///   explicit operator handoff choices (`TakeManualControl` / `ResumeAgent`) while keeping
    ///   taint-firewall approval gates fail-closed, then re-syncs handoff and tab state.
    pub fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        let outcome = self.ui.handle_input_command(event);
        if let InputOutcome::Command(ref command) = outcome {
            match command {
                UiCommand::EmergencyStop => {
                    self.orchestrator.emergency_stop();
                    if let Some(active_tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                        let _ = self
                            .tabs
                            .set_tab_state(active_tab_id, TabState::WaitingForHuman);
                    }
                    let handoff_state = self.orchestrator.handoff().state();
                    self.ui.sync_handoff(handoff_state);
                    if let HandoffState::WaitingForHuman { reason, .. } = handoff_state {
                        self.ui
                            .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                    }
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                    self.sync_active_tab_navigation_state();
                }
                UiCommand::RequestControlMode { mode } => {
                    if let HandoffState::WaitingForHuman { reason, .. } =
                        self.orchestrator.handoff().state()
                    {
                        if *mode == ControlMode::HumanGui {
                            self.ui
                                .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                        }
                    } else {
                        self.orchestrator.switch_control_mode(*mode);
                    }
                    let handoff_state = self.orchestrator.handoff().state();
                    self.ui.sync_handoff(handoff_state);
                }
                UiCommand::SelectTab { tab_id } => {
                    let tab_id = *tab_id;
                    if self.tabs.activate_tab(tab_id).is_ok() {
                        let _ = self.orchestrator.set_active_tab(tab_id);
                        self.ui.sync_tabs(&self.tabs.list_tabs());
                        self.sync_active_tab_navigation_state();
                        self.sync_active_tab_context_panel();
                    }
                }
                UiCommand::ToggleTabExpanded { tab_id, expanded } => {
                    if self.tabs.set_tab_expanded(*tab_id, *expanded).is_ok() {
                        self.ui.sync_tabs(&self.tabs.list_tabs());
                    }
                }
                UiCommand::ResolveSafetyPrompt { action } => {
                    match *action {
                        SafetyPromptActionKind::TakeManualControl => {
                            if matches!(
                                self.orchestrator.handoff().state(),
                                HandoffState::WaitingForHuman { .. }
                            ) {
                                let _ = self
                                    .orchestrator
                                    .resume_from_human(Some(ControlMode::HumanGui));
                            } else {
                                self.orchestrator.switch_control_mode(ControlMode::HumanGui);
                            }
                            self.config.execution_mode = ExecutionMode::Gui;
                            let _ = self.host_bridge.request_mode_transition(
                                ExecutionMode::Gui,
                                self.ui.layout().viewport,
                            );
                            if let Some(active_tab) = self.tabs.active_tab()
                                && active_tab.state == TabState::WaitingForHuman
                            {
                                let active_id = active_tab.id;
                                let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
                            }
                            self.ui.reset_emergency_stop();
                        }
                        SafetyPromptActionKind::ResumeAgent => {
                            if matches!(
                                self.orchestrator.handoff().state(),
                                HandoffState::WaitingForHuman { .. }
                            ) {
                                let _ = self.orchestrator.resume_from_human(None);
                            }
                            if let Some(active_tab) = self.tabs.active_tab()
                                && active_tab.state == TabState::WaitingForHuman
                            {
                                let active_id = active_tab.id;
                                let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
                            }
                            self.ui.reset_emergency_stop();
                        }
                        SafetyPromptActionKind::Approve
                        | SafetyPromptActionKind::Deny
                        | SafetyPromptActionKind::Dismiss => {
                            // Keep taint-firewall and HITL gates fail-closed; host callers inspect
                            // the returned command to decide whether to retry a gated action.
                        }
                    }
                    self.ui.sync_handoff(self.orchestrator.handoff().state());
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                }
                UiCommand::DismissSafetyPrompt => {
                    self.pending_pre_auth = None;
                    self.ui.sync_handoff(self.orchestrator.handoff().state());
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                }
                UiCommand::ActivateViewportNode { node_id } => {
                    let _ = self.execute_viewport_node_activation(*node_id);
                }
                UiCommand::PerformViewportAccessibilityAction { node_id, action } => {
                    let _ = self.execute_viewport_accessibility_action(*node_id, action.clone());
                }
                UiCommand::FocusUrlBar => {}
                UiCommand::ZoomIn => {
                    let _ = self.zoom_viewport_by(browser_ui::VIEWPORT_ZOOM_STEP_FACTOR);
                }
                UiCommand::ZoomOut => {
                    let _ = self.zoom_viewport_by(1.0 / browser_ui::VIEWPORT_ZOOM_STEP_FACTOR);
                }
                UiCommand::ResetZoom => {
                    let _ = self.reset_viewport_zoom();
                }
            }
        }
        self.drain_and_apply_shell_commands();
        outcome
    }

    /// Multiplies the active web viewport zoom factor by `delta` (clamped to `[0.5, 4.0]`),
    /// synchronizes [`HeadlessUiShell::viewport_zoom`], and updates viewport accessibility bounds
    /// via [`Self::sync_viewport_accessibility`] when zoom changed.
    ///
    /// Non-finite or non-positive deltas are ignored and return `false`.
    pub fn zoom_viewport_by(&mut self, delta: f32) -> bool {
        if !delta.is_finite() || delta <= 0.0 {
            return false;
        }
        let before = self.web_engine().viewport_zoom();
        let raw_next = before * delta;
        let target = if (raw_next - 1.0).abs() < 1e-4 {
            1.0
        } else {
            raw_next
        };
        let after = self
            .orchestrator_mut()
            .engine_mut()
            .set_viewport_zoom(target);
        self.ui.set_viewport_zoom(after);
        if (after - before).abs() > f32::EPSILON {
            self.sync_viewport_accessibility();
            true
        } else {
            false
        }
    }

    /// Resets the active web viewport zoom factor to `1.0` (100%), synchronizes
    /// [`HeadlessUiShell::viewport_zoom`], and updates viewport accessibility bounds via
    /// [`Self::sync_viewport_accessibility`] when zoom changed.
    pub fn reset_viewport_zoom(&mut self) -> bool {
        let before = self.web_engine().viewport_zoom();
        let after = self.orchestrator_mut().engine_mut().set_viewport_zoom(1.0);
        self.ui.set_viewport_zoom(after);
        if (after - before).abs() > f32::EPSILON {
            self.sync_viewport_accessibility();
            true
        } else {
            false
        }
    }

    /// Drains and applies queued [`ShellActionCommand::BrowserControl`],
    /// [`ShellActionCommand::TabContext`], [`ShellActionCommand::PreAuthDecisionWithMessage`],
    /// [`ShellActionCommand::TranslationOverride`], [`ShellActionCommand::MultiAgentChatModeration`],
    /// [`ShellActionCommand::PostCaptureMediaEdit`], and
    /// [`ShellActionCommand::FileMetadataInspect`] commands emitted by [`HeadlessUiShell`],
    /// while preserving all other queued commands (`PreAuthDecision`, `AiInspector`, `ActionLog`)
    /// in FIFO order.
    pub fn drain_and_apply_shell_commands(&mut self) {
        self.drain_and_apply_browser_control_commands();
        let queued = self.ui.drain_shell_commands();
        for cmd in queued {
            match cmd {
                ShellActionCommand::TabContext(tab_ctx_cmd) => {
                    let _ = self.handle_tab_context_command(tab_ctx_cmd, TrustLevel::UserDirect);
                }
                ShellActionCommand::PreAuthDecisionWithMessage(payload) => {
                    let default_rationale = match payload.decision {
                        PreAuthDecisionCommand::Deny => "Denied via safety prompt",
                        _ => "Approved via safety prompt",
                    };
                    let rationale = payload
                        .human_message
                        .as_deref()
                        .filter(|msg| !msg.trim().is_empty())
                        .unwrap_or(default_rationale)
                        .to_owned();
                    let _ = self.handle_pre_auth_decision_with_message(
                        payload,
                        TrustLevel::UserDirect,
                        &rationale,
                    );
                }
                ShellActionCommand::TranslationOverride(translation_cmd) => {
                    let _ = self.handle_translation_override_command(
                        translation_cmd,
                        TrustLevel::UserDirect,
                    );
                }
                ShellActionCommand::MultiAgentChatModeration(moderation_cmd) => {
                    let _ =
                        self.handle_chat_moderation_command(moderation_cmd, TrustLevel::UserDirect);
                }
                ShellActionCommand::PostCaptureMediaEdit(media_cmd) => {
                    let _ = self.handle_media_editor_command(media_cmd, TrustLevel::UserDirect);
                }
                ShellActionCommand::FileMetadataInspect(metadata_cmd) => {
                    let _ = self
                        .handle_metadata_inspector_command(metadata_cmd, TrustLevel::UserDirect);
                }
                other => {
                    self.ui.push_shell_command(other);
                }
            }
        }
    }

    /// Forwards a UI [`InputEvent`] to [`Self::handle_input_command`] and returns `true`
    /// if the event was consumed by chrome navigation, touch/pointer routing, or a [`UiCommand`].
    pub fn handle_input(&mut self, event: InputEvent) -> bool {
        !matches!(self.handle_input_command(event), InputOutcome::Unhandled)
    }

    /// Resets the latched emergency-stop flag on the UI shell.
    pub fn reset_emergency_stop(&mut self) {
        self.ui.reset_emergency_stop();
    }
}
