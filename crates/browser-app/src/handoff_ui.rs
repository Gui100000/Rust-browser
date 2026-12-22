//! UI shell, input command routing, host bridge lifecycle, Headless <-> GUI hot-swap,
//! DRM compatibility notices, and viewport/engine metric synchronization for [`BrowserApp`].

use browser_core::{
    AccessibilityConfig, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ControlMode,
    CoreError, DefaultTaintFirewall, DeviceFormFactor, ExecutionMode, HandoffState, TabManager,
    TabState, ThemePreference, TrustLevel, ViewportSize,
};
use browser_ui::{
    CompatibilityNotice, GranularSettingsModel, HeadlessUiShell, HostBridgeState, InputEvent,
    InputOutcome, PreAuthDecisionCommand, ResponsiveLayout, SafeAreaInsets, SafetyPromptActionKind,
    SafetyPromptModel, ShellActionCommand, SurfaceAttachmentState, UiCommand, UiHostCommand,
    UiHostEvent, UiShell,
};
use web_engine::dom::{CssSafeAreaInsets, ViewportEnvironment};
use web_engine::{
    LayoutViewport, MediaQueryContext, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion, PureRustWebEngine, WebEngineBackend, WebFeatureCategory,
};

use crate::{AppStatusSummary, BrowserApp, DRM_NON_CIRCUMVENTION_DISCLOSURE};

impl BrowserApp {
    /// Returns the active UI [`GranularSettingsModel`].
    #[must_use]
    pub fn settings(&self) -> &GranularSettingsModel {
        self.ui.settings()
    }

    /// Returns a cloned handle to the lock-free [`web_engine::SharedPrivacySignals`] shared across
    /// the live HTTP fetcher and web engine JavaScript runtime.
    #[must_use]
    pub fn privacy_signals(&self) -> web_engine::SharedPrivacySignals {
        self.privacy_signals.clone()
    }

    /// Atomically persists the active [`browser_core::BrowserConfig`] to the configured
    /// `config.toml` path (if attached via [`Self::with_config_path`]), safely creating any
    /// missing parent directory without following symlinks.
    ///
    /// Returns `Ok(())` without touching disk when no `config.toml` path is attached.
    ///
    /// # Errors
    /// Returns [`CoreError`] if config validation, parent-directory validation/creation,
    /// TOML serialization, or atomic file write fails.
    pub fn persist_config(&self) -> Result<(), CoreError> {
        if let Some(ref path) = self.config_path {
            self.config.save_to_file(path)?;
        }
        Ok(())
    }

    /// Updates UI settings, validates fail-closed [`browser_core::BrowserConfig`] invariants
    /// before mutating state, synchronizes them back onto [`browser_core::BrowserConfig`],
    /// [`HeadlessUiShell`], and [`PureRustWebEngine`] (including live `adblock_enabled` toggling),
    /// and atomically persists `config.toml` when a config path is attached via
    /// [`Self::with_config_path`].
    ///
    /// Changing `font_scale` immediately recomputes [`Self::layout`] (`LayoutScaleMetrics`) and
    /// forwards the sanitized zoom factor to [`PureRustWebEngine::set_viewport_metrics`] without
    /// requiring a separate [`Self::handle_viewport_resize`] call. Changing `high_contrast_mode` or
    /// `prefers_reduced_motion` immediately propagates [`PreferredContrast`] and
    /// [`PreferredReducedMotion`] (preserving the current [`PreferredColorScheme`]) to
    /// [`PureRustWebEngine::set_media_preferences`] so active `@media` rules recascade.
    ///
    /// # Errors
    /// Returns [`CoreError`] if candidate [`browser_core::BrowserConfig::validate`] fails (leaving
    /// in-memory state untouched) or if persisting `config.toml` fails after applying the validated
    /// in-memory settings update.
    pub fn update_settings(&mut self, settings: GranularSettingsModel) -> Result<(), CoreError> {
        let mut candidate = self.config.clone();
        settings.apply_to_config(&mut candidate);
        candidate.validate()?;

        let prev_gpc = self.config.privacy.global_privacy_control;
        let prev_dnt = self.config.privacy.send_do_not_track;
        self.config = candidate;
        self.privacy_signals.update(
            self.config.privacy.global_privacy_control,
            self.config.privacy.send_do_not_track,
        );
        if prev_gpc != self.config.privacy.global_privacy_control
            || prev_dnt != self.config.privacy.send_do_not_track
        {
            self.orchestrator.audit_sink().record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!(
                    "updated privacy signals (global_privacy_control={}, send_do_not_track={})",
                    self.config.privacy.global_privacy_control,
                    self.config.privacy.send_do_not_track,
                ),
            ));
        }
        self.orchestrator
            .set_taint_firewall(DefaultTaintFirewall::new(
                self.config.privacy.strict_taint_firewall,
            ));
        self.byok_vault.set_firewall(DefaultTaintFirewall::new(
            self.config.privacy.strict_taint_firewall,
        ));
        self.orchestrator
            .engine_mut()
            .set_adblock_enabled(self.config.privacy.adblock_enabled);
        #[cfg(not(feature = "adblock"))]
        {
            self.ui.set_adblock_available(false);
            if self.config.privacy.adblock_enabled {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::Navigation,
                    AuditOutcome::Denied {
                        reason: "Ad & Tracker Blocker is unavailable in this build because the optional adblock engine is not included.".to_owned(),
                    },
                    "Ad & Tracker Blocker was requested in settings, but this build omits the optional adblock engine",
                ));
            }
        }
        self.ui.update_settings(settings);
        self.orchestrator
            .set_device_form_factor(self.ui.layout().form_factor);
        self.orchestrator
            .set_sandbox_policy(self.sandbox_execution_policy());
        self.sync_web_engine_viewport_metrics();
        self.sync_web_engine_accessibility_media_preferences();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
        self.persist_config()
    }

    /// Alias for [`Self::update_settings`] retained for callers that explicitly emphasize atomic
    /// `config.toml` persistence.
    ///
    /// # Errors
    /// Returns [`CoreError`] if config validation fails or if persisting `config.toml` fails.
    pub fn update_settings_persisted(
        &mut self,
        settings: GranularSettingsModel,
    ) -> Result<(), CoreError> {
        self.update_settings(settings)
    }

    /// Updates [`AccessibilityConfig`] directly, synchronizing [`HeadlessUiShell`], viewport font
    /// scaling, and [`PureRustWebEngine::set_media_preferences`] (`prefers-contrast` and
    /// `prefers-reduced-motion`, preserving the active [`PreferredColorScheme`]).
    pub fn set_accessibility_config(&mut self, mut accessibility: AccessibilityConfig) {
        accessibility.font_scale = accessibility.clamped_font_scale();
        self.config.accessibility = accessibility;
        let updated_settings = GranularSettingsModel::from_config(&self.config);
        self.ui.update_settings(updated_settings);
        self.sync_web_engine_viewport_metrics();
        self.sync_web_engine_accessibility_media_preferences();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

    /// Returns the active [`MediaQueryContext`] synchronized with the live [`PureRustWebEngine`].
    #[must_use]
    pub fn media_query_context(&self) -> MediaQueryContext {
        self.orchestrator.engine().media_query_context()
    }

    /// Updates the active [`PreferredColorScheme`] (`prefers-color-scheme`) on the live
    /// [`PureRustWebEngine`] while preserving the current [`PreferredContrast`] and
    /// [`PreferredReducedMotion`] preferences, immediately recascading active `@media` rules.
    pub fn set_color_scheme(&mut self, scheme: PreferredColorScheme) {
        let current = self.orchestrator.engine().media_query_context();
        self.orchestrator.engine_mut().set_media_preferences(
            scheme,
            current.prefers_contrast,
            current.prefers_reduced_motion,
        );
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

    /// Records the host OS dark-mode preference on [`HeadlessUiShell`] and propagates the
    /// resolved [`PreferredColorScheme`] (honoring [`ThemePreference`] overrides) to the live
    /// [`PureRustWebEngine`], immediately recascading active `@media (prefers-color-scheme)` rules.
    pub fn set_system_color_scheme(&mut self, prefers_dark: bool) {
        self.ui.set_system_prefers_dark(Some(prefers_dark));
        let resolved = if self
            .config
            .accessibility
            .theme_preference
            .resolves_to_dark(Some(prefers_dark))
        {
            PreferredColorScheme::Dark
        } else {
            PreferredColorScheme::Light
        };
        self.set_color_scheme(resolved);
    }

    /// Updates all three WCAG 2.2 user media preferences (`prefers-color-scheme`,
    /// `prefers-contrast`, and `prefers-reduced-motion`) on the live [`PureRustWebEngine`] and
    /// keeps [`browser_core::BrowserConfig::accessibility`] and [`HeadlessUiShell`] synchronized
    /// for `high_contrast_mode` and `prefers_reduced_motion`.
    pub fn set_media_preferences(
        &mut self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) {
        self.orchestrator.engine_mut().set_media_preferences(
            color_scheme,
            contrast,
            reduced_motion,
        );
        let high_contrast_mode = matches!(contrast, PreferredContrast::More);
        let prefers_reduced_motion = matches!(reduced_motion, PreferredReducedMotion::Reduce);
        if self.config.accessibility.high_contrast_mode != high_contrast_mode
            || self.config.accessibility.prefers_reduced_motion != prefers_reduced_motion
        {
            self.config.accessibility.high_contrast_mode = high_contrast_mode;
            self.config.accessibility.prefers_reduced_motion = prefers_reduced_motion;
            let updated_settings = GranularSettingsModel::from_config(&self.config);
            self.ui.update_settings(updated_settings);
        }
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
    }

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

    /// Returns the full computed [`ResponsiveLayout`] snapshot, including deterministic
    /// chrome and content [`browser_ui::Rect`] bounds.
    #[must_use]
    pub fn layout(&self) -> ResponsiveLayout {
        self.ui.layout()
    }

    /// Returns a shared reference to the [`HeadlessUiShell`].
    #[must_use]
    pub const fn ui(&self) -> &HeadlessUiShell {
        &self.ui
    }

    /// Returns a mutable reference to the [`HeadlessUiShell`] for host shell integration
    /// (such as presenting modal [`browser_ui::SafetyPromptModel`] dialogs).
    pub fn ui_mut(&mut self) -> &mut HeadlessUiShell {
        &mut self.ui
    }

    /// Returns a shared reference to the thread-safe [`HostBridgeState`] bridging
    /// [`BrowserApp`] to the main-thread [`browser_ui::UiHost`].
    #[must_use]
    pub const fn host_bridge(&self) -> &HostBridgeState {
        &self.host_bridge
    }

    /// Drains all pending [`UiHostCommand`]s queued for the main-thread [`browser_ui::UiHost`]
    /// in FIFO order.
    pub fn drain_host_commands(&mut self) -> Vec<UiHostCommand> {
        self.host_bridge.drain_commands()
    }

    /// Applies an incoming [`UiHostEvent`] lifecycle callback emitted by the main-thread
    /// [`browser_ui::UiHost`], synchronizing [`SurfaceAttachmentState`] and transition counters.
    pub fn process_host_event(&mut self, event: UiHostEvent) {
        self.host_bridge.apply_event(event);
    }

    /// Returns the current [`SurfaceAttachmentState`] tracked by [`HostBridgeState`].
    #[must_use]
    pub const fn surface_attachment_state(&self) -> SurfaceAttachmentState {
        self.host_bridge.attachment_state()
    }

    /// Projects unsupported proprietary DRM diagnostics from the active engine into
    /// engine-agnostic [`CompatibilityNotice`] values with a non-circumvention disclosure
    /// and synchronizes them into [`HeadlessUiShell`].
    pub fn sync_compatibility_notices(&mut self) {
        let notices: Vec<CompatibilityNotice> = self
            .orchestrator
            .diagnostics()
            .into_iter()
            .filter(|diag| diag.category == WebFeatureCategory::ProprietaryDrm)
            .map(|diag| {
                CompatibilityNotice::new(
                    diag.feature,
                    diag.message,
                    DRM_NON_CIRCUMVENTION_DISCLOSURE,
                )
            })
            .collect();
        self.ui.sync_compatibility_notices(notices);
    }

    /// Hot-swaps between [`ExecutionMode::Headless`] and [`ExecutionMode::Gui`] without losing tabs
    /// or [`web_engine::SemanticGraph`] state.
    ///
    /// - Switching to [`ExecutionMode::Gui`] enqueues [`UiHostCommand::AttachSurface`] in
    ///   [`HostBridgeState`] with the current viewport geometry and DPI, attaches the OS
    ///   accessibility adapter, mounts the active viewport subtree under the shell's viewport host
    ///   node, sets predictable initial keyboard focus (`layout.focus_landmarks()[0]`), and emits a
    ///   live-region announcement for [`browser_ui::HandoffSwitchState`] (WCAG 2.2 SC 4.1.3).
    /// - Switching to [`ExecutionMode::Headless`] updates handoff state, detaches the OS
    ///   accessibility adapter, and enqueues [`UiHostCommand::DetachSurface`] in
    ///   [`HostBridgeState`] while preserving open tabs and the web engine's
    ///   [`web_engine::SemanticGraph`].
    pub fn hot_swap_mode(&mut self, next_mode: ExecutionMode) {
        self.config.execution_mode = next_mode;
        let target_control_mode = match next_mode {
            ExecutionMode::Headless => ControlMode::HeadlessGrounding,
            ExecutionMode::Gui => ControlMode::HumanGui,
        };
        self.orchestrator.switch_control_mode(target_control_mode);
        let current_viewport = self.ui.layout().viewport;
        match next_mode {
            ExecutionMode::Gui => {
                let _ = self
                    .host_bridge
                    .request_mode_transition(ExecutionMode::Gui, current_viewport);
                self.ui.attach_accessibility_adapter();
                let graph = self.orchestrator.engine().extract_semantic_graph();
                if self.ui.viewport_accessibility().is_none()
                    || (!graph.nodes.is_empty() && graph.url != "about:blank")
                {
                    self.mount_semantic_graph_accessibility(&graph);
                }
                let initial_focus = self.ui.layout().focus_landmarks()[0];
                self.ui.set_focus(initial_focus);
                self.ui.sync_handoff(self.orchestrator.handoff().state());
            }
            ExecutionMode::Headless => {
                self.ui.sync_handoff(self.orchestrator.handoff().state());
                self.ui.detach_accessibility_adapter();
                self.clear_viewport_accessibility_fingerprint();
                let _ = self
                    .host_bridge
                    .request_mode_transition(ExecutionMode::Headless, current_viewport);
            }
        }
    }

    /// Returns a shared reference to the synchronized [`PureRustWebEngine`].
    #[must_use]
    pub const fn web_engine(&self) -> &PureRustWebEngine {
        self.orchestrator.engine()
    }

    /// Returns a mutable reference to the synchronized [`PureRustWebEngine`].
    pub fn web_engine_mut(&mut self) -> &mut PureRustWebEngine {
        self.orchestrator.engine_mut()
    }

    /// Returns the active [`LayoutViewport`] metrics (logical viewport size, display DPI
    /// `scale_factor`, and accessibility `font_scale`) synchronized onto the web engine.
    #[must_use]
    pub const fn engine_viewport_metrics(&self) -> LayoutViewport {
        self.orchestrator.engine().viewport_metrics()
    }

    /// Forwards this application's current logical viewport dimensions, display `scale_factor`,
    /// accessibility `font_scale`, interaction capabilities derived from [`DeviceFormFactor`],
    /// and [`SafeAreaInsets`] to an external [`PureRustWebEngine`] via
    /// [`PureRustWebEngine::set_viewport_metrics_with_environment`].
    pub fn sync_web_engine_metrics(&self, engine: &mut PureRustWebEngine) {
        let layout = self.ui.layout();
        engine.set_viewport_metrics_with_environment(
            LayoutViewport::new(
                layout.viewport.width,
                layout.viewport.height,
                layout.scale_metrics.scale_factor,
                layout.scale_metrics.font_scale,
            ),
            viewport_environment_for_layout(&layout),
        );
    }

    pub(crate) fn sync_web_engine_viewport_metrics(&mut self) {
        let layout = self.ui.layout();
        self.orchestrator
            .engine_mut()
            .set_viewport_metrics_with_environment(
                LayoutViewport::new(
                    layout.viewport.width,
                    layout.viewport.height,
                    layout.scale_metrics.scale_factor,
                    layout.scale_metrics.font_scale,
                ),
                viewport_environment_for_layout(&layout),
            );
    }

    pub(crate) fn sync_web_engine_accessibility_media_preferences(&mut self) {
        let current_scheme = self
            .orchestrator
            .engine()
            .media_query_context()
            .prefers_color_scheme;
        let color_scheme = match self.config.accessibility.theme_preference {
            ThemePreference::Light => PreferredColorScheme::Light,
            ThemePreference::Dark => PreferredColorScheme::Dark,
            ThemePreference::System => match self.ui.system_prefers_dark() {
                Some(true) => PreferredColorScheme::Dark,
                Some(false) => PreferredColorScheme::Light,
                None => current_scheme,
            },
        };
        let contrast = if self.config.accessibility.high_contrast_mode {
            PreferredContrast::More
        } else {
            PreferredContrast::NoPreference
        };
        let reduced_motion = if self.config.accessibility.prefers_reduced_motion {
            PreferredReducedMotion::Reduce
        } else {
            PreferredReducedMotion::NoPreference
        };
        self.orchestrator.engine_mut().set_media_preferences(
            color_scheme,
            contrast,
            reduced_motion,
        );
    }

    /// Updates viewport dimensions and safe-area insets (e.g., window resize or mobile orientation
    /// change), forwarding the updated logical dimensions, `scale_factor`, and active `font_scale`
    /// to [`HeadlessUiShell`], [`agent_mcp::SharedStateOrchestrator`], [`PureRustWebEngine`], and
    /// (when in [`ExecutionMode::Gui`]) queuing [`UiHostCommand::UpdateViewport`] in
    /// [`HostBridgeState`].
    pub fn handle_viewport_resize(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.ui.update_viewport(viewport, safe_area);
        let updated_layout = self.ui.layout();
        self.orchestrator
            .set_device_form_factor(updated_layout.form_factor);
        self.orchestrator
            .set_sandbox_policy(self.sandbox_execution_policy());
        self.sync_web_engine_viewport_metrics();
        self.sync_viewport_accessibility_after_layout_or_media_change();
        self.notify_async_runtime_settings();
        if self.config.execution_mode == ExecutionMode::Gui {
            let _ = self
                .host_bridge
                .enqueue_command(UiHostCommand::UpdateViewport {
                    viewport: updated_layout.viewport,
                });
        }
    }

    fn sync_viewport_accessibility_after_layout_or_media_change(&mut self) {
        let engine_url = self.orchestrator.engine().current_url();
        if let Some(mounted) = self.ui.viewport_accessibility()
            && engine_url == "about:blank"
            && mounted.url != "about:blank"
        {
            return;
        }
        self.sync_viewport_accessibility_if_needed();
    }

    pub(crate) fn runtime_settings_sync_snapshot(
        &self,
    ) -> agent_mcp::async_orchestrator::RuntimeSettingsSync {
        let layout = self.ui.layout();
        let media = self.orchestrator.engine().media_query_context();
        agent_mcp::async_orchestrator::RuntimeSettingsSync {
            strict_taint_firewall: self.config.privacy.strict_taint_firewall,
            device_form_factor: layout.form_factor,
            sandbox_policy: *self.orchestrator.sandbox_policy(),
            adblock_enabled: self.config.privacy.adblock_enabled,
            viewport_width: layout.viewport.width,
            viewport_height: layout.viewport.height,
            scale_factor: layout.scale_metrics.scale_factor,
            font_scale: layout.scale_metrics.font_scale,
            color_scheme: media.prefers_color_scheme,
            contrast: media.prefers_contrast,
            reduced_motion: media.prefers_reduced_motion,
        }
    }

    pub(crate) fn notify_async_runtime_settings(&self) {
        let snapshot = self.runtime_settings_sync_snapshot();
        self.orchestrator.notify_runtime_settings_sync(&snapshot);
    }

    /// Returns a structured status summary of the active browser instance.
    #[must_use]
    pub fn status_summary(&self) -> AppStatusSummary {
        let adblock_available = cfg!(feature = "adblock");
        AppStatusSummary {
            host_target: self.host_target,
            execution_mode: self.config.execution_mode,
            layout_mode: self.ui.layout().mode,
            active_tab_count: self.tabs.list_tabs().len(),
            desktop_profiles_enabled: browser_migrator::DESKTOP_PROFILES_ENABLED,
            handoff_badge: self.ui.handoff_switch().status_badge.clone(),
            unsupported_drm_notice_count: self.ui.compatibility_notices().len(),
            tls_provider_profile: self.tls_provider_profile,
            adblock_available,
            adblock_enabled: adblock_available && self.config.privacy.adblock_enabled,
        }
    }
}

#[must_use]
fn viewport_environment_for_layout(layout: &ResponsiveLayout) -> ViewportEnvironment {
    let base = match layout.form_factor {
        DeviceFormFactor::Desktop => ViewportEnvironment::desktop(),
        DeviceFormFactor::Tablet => ViewportEnvironment::tablet(),
        DeviceFormFactor::Phone => ViewportEnvironment::phone(),
    };
    base.with_safe_area_insets(CssSafeAreaInsets::new(
        layout.safe_area.top as f32,
        layout.safe_area.right as f32,
        layout.safe_area.bottom as f32,
        layout.safe_area.left as f32,
    ))
}
