//! Unified library entrypoint for `Gui100000/Rust-browser`.
//!
//! Exposes [`BrowserApp`] as a clean library boundary so desktop binaries (`src/main.rs`)
//! and mobile host shells (Android/iOS) can embed the same Headless + GUI hybrid runtime.
//!
//! # Example
//!
//! ```rust
//! use browser_app::{AppHostTarget, BrowserApp};
//! use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
//! use browser_ui::{LayoutMode, SafeAreaInsets};
//!
//! let config = BrowserConfig {
//!     execution_mode: ExecutionMode::Headless,
//!     ..BrowserConfig::default()
//! };
//! let mut app = BrowserApp::new(
//!     AppHostTarget::Desktop,
//!     config,
//!     ViewportSize::new(1440, 900, 1.0),
//! );
//! assert_eq!(app.status_summary().execution_mode, ExecutionMode::Headless);
//! assert_eq!(app.status_summary().active_tab_count, 1);
//!
//! // Open a validated tab and hot-swap to GUI mode without losing tab state.
//! app.open_tab("https://www.rust-lang.org")
//!     .expect("public https URL should open");
//! app.hot_swap_mode(ExecutionMode::Gui);
//!
//! // Adapt viewport to a compact phone layout.
//! app.handle_viewport_resize(
//!     ViewportSize::new(390, 844, 3.0),
//!     SafeAreaInsets::default(),
//! );
//!
//! let summary = app.status_summary();
//! assert_eq!(summary.execution_mode, ExecutionMode::Gui);
//! assert_eq!(summary.layout_mode, LayoutMode::PhoneCompactSinglePane);
//! assert_eq!(summary.active_tab_count, 2);
//! assert_eq!(summary.handoff_badge, "Human Mode");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "desktop-profiles")]
use std::path::Path;

use agent_mcp::SharedStateOrchestrator;
use browser_core::{
    ActionSensitivity, BrowserConfig, ControlMode, CoreError, DefaultTaintFirewall, ExecutionMode,
    HandoffState, HookDecision, InMemoryHookBus, InMemorySkillRegistry, InMemoryTabManager,
    LifecycleEvent, LifecycleHook, SkillManifest, SkillRegistry, TabId, TabManager, TabState,
    TaintDecision, TaintFirewall, TrustLevel, ViewportSize,
};
use browser_migrator::{
    ExportSelection, JsonPortableMigrator, PortableMigrationBundle, PortableMigrator,
};
use browser_ui::{
    CompatibilityNotice, GranularSettingsModel, HeadlessUiShell, InputEvent, InputOutcome,
    LayoutMode, ResponsiveLayout, SafeAreaInsets, SafetyPromptActionKind, UiCommand, UiShell,
};
use file_normalizer::{DocumentNormalizer, NormalizationInput, NormalizedBundle, PlainTextNormalizer};
use media_describer::{MediaDescriber, MediaMetadata, MetadataFallbackDescriber};
use serde::{Deserialize, Serialize};
use web_engine::{LayoutViewport, MockWebEngine, PureRustWebEngine, WebFeatureCategory};

/// Explicit non-circumvention disclosure attached to unsupported DRM compatibility notices.
pub const DRM_NON_CIRCUMVENTION_DISCLOSURE: &str =
    "This Pure-Rust browser does not bundle proprietary DRM/CDM modules and will not attempt to bypass or circumvent DRM protections.";

/// Host embedding target for [`BrowserApp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppHostTarget {
    /// Native desktop host (Linux, macOS, or Windows).
    Desktop,
    /// Mobile Android host shell embedding `browser-app` as a library.
    Android,
    /// Mobile iOS host shell embedding `browser-app` as a library.
    Ios,
}

/// Summary snapshot of the running [`BrowserApp`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStatusSummary {
    /// Target host platform embedding this browser instance.
    pub host_target: AppHostTarget,
    /// Current runtime execution mode (`Headless` or `Gui`).
    pub execution_mode: ExecutionMode,
    /// Active responsive layout mode computed for the current viewport.
    pub layout_mode: LayoutMode,
    /// Total number of open tabs in the shared session manager.
    pub active_tab_count: usize,
    /// Whether optional desktop profile migration support is compiled in.
    pub desktop_profiles_enabled: bool,
    /// Human-readable status badge reflecting the current handoff/control mode.
    pub handoff_badge: String,
    /// Number of active unsupported proprietary DRM compatibility notices for the current page.
    pub unsupported_drm_notice_count: usize,
}

/// Unified hybrid browser application supporting Headless <-> GUI hot-swap and cross-device embedding.
pub struct BrowserApp {
    host_target: AppHostTarget,
    config: BrowserConfig,
    tabs: InMemoryTabManager,
    orchestrator: SharedStateOrchestrator<MockWebEngine>,
    web_engine: PureRustWebEngine,
    ui: HeadlessUiShell,
    taint_firewall: DefaultTaintFirewall,
    normalizer: PlainTextNormalizer,
    migrator: JsonPortableMigrator,
    media_describer: MetadataFallbackDescriber,
}

impl BrowserApp {
    /// Instantiates a new [`BrowserApp`] for the specified host target, config, and initial viewport.
    #[must_use]
    pub fn new(host_target: AppHostTarget, config: BrowserConfig, viewport: ViewportSize) -> Self {
        let initial_control_mode = match config.execution_mode {
            ExecutionMode::Headless => ControlMode::HeadlessGrounding,
            ExecutionMode::Gui => ControlMode::HumanGui,
        };
        let initial_url = match config.navigation.validate_url(&config.default_homepage) {
            Ok(validated) => validated.into_inner(),
            Err(_) => "about:blank".to_owned(),
        };
        let mut tabs = InMemoryTabManager::new("default-session")
            .with_navigation_policy(config.navigation.clone());
        let initial_tab_id = tabs
            .create_tab(initial_url)
            .expect("validated initial homepage or about:blank should open");

        let taint_firewall = DefaultTaintFirewall::new(config.privacy.strict_taint_firewall);
        let hook_bus = InMemoryHookBus::with_enabled(config.agent.hooks_enabled);
        let mut orchestrator = SharedStateOrchestrator::with_policies_and_config(
            MockWebEngine::new(),
            initial_control_mode,
            taint_firewall,
            config.navigation.clone(),
            config.agent.clone(),
        )
        .with_hook_bus(hook_bus)
        .with_skills_enabled(config.agent.skills_enabled);
        orchestrator.register_tab(initial_tab_id);
        let _ = orchestrator.set_active_tab(initial_tab_id);

        #[cfg(feature = "desktop-profiles")]
        if config.agent.skills_enabled {
            for dir in &config.agent.skill_directories {
                let path = Path::new(dir);
                if path.is_dir() {
                    let _ = load_skills_from_dir_into(
                        orchestrator.skill_registry_mut(),
                        path,
                        TrustLevel::TrustedSystem,
                    );
                }
            }
        }

        let mut ui = HeadlessUiShell::from_config(viewport, orchestrator.handoff().state(), &config);
        ui.sync_tabs(&tabs.list_tabs());

        let initial_layout = ui.layout();
        let mut web_engine = PureRustWebEngine::new();
        web_engine.set_viewport_metrics(
            initial_layout.viewport.width,
            initial_layout.viewport.height,
            initial_layout.scale_metrics.scale_factor,
            config.accessibility.clamped_font_scale(),
        );

        Self {
            host_target,
            config,
            tabs,
            orchestrator,
            web_engine,
            ui,
            taint_firewall,
            normalizer: PlainTextNormalizer,
            migrator: JsonPortableMigrator,
            media_describer: MetadataFallbackDescriber,
        }
    }

    /// Returns a shared reference to the active [`BrowserConfig`].
    #[must_use]
    pub const fn config(&self) -> &BrowserConfig {
        &self.config
    }

    /// Returns the active UI [`GranularSettingsModel`].
    #[must_use]
    pub fn settings(&self) -> &GranularSettingsModel {
        self.ui.settings()
    }

    /// Updates UI settings and synchronizes them back onto [`BrowserConfig`], [`HeadlessUiShell`],
    /// and [`PureRustWebEngine`].
    ///
    /// Changing `font_scale` immediately recomputes [`Self::layout`] (`LayoutScaleMetrics`) and
    /// forwards the sanitized zoom factor to [`PureRustWebEngine::set_viewport_metrics`] without
    /// requiring a separate [`Self::handle_viewport_resize`] call.
    pub fn update_settings(&mut self, settings: GranularSettingsModel) {
        settings.apply_to_config(&mut self.config);
        self.taint_firewall = DefaultTaintFirewall::new(self.config.privacy.strict_taint_firewall);
        self.orchestrator
            .set_taint_firewall(DefaultTaintFirewall::new(
                self.config.privacy.strict_taint_firewall,
            ));
        self.ui.update_settings(settings);
        self.sync_web_engine_viewport_metrics();
    }

    /// Forwards a UI [`InputEvent`] to [`HeadlessUiShell`], applies any returned
    /// [`UiCommand`] to [`InMemoryTabManager`] and [`SharedStateOrchestrator`], re-synchronizes
    /// UI tab and handoff state, and returns the typed [`InputOutcome`].
    ///
    /// - [`UiCommand::SelectTab`]: activates the tab in [`InMemoryTabManager`] and sets it active
    ///   in [`SharedStateOrchestrator`] if registered, then re-syncs the UI tab tree and URL bar.
    /// - [`UiCommand::ToggleTabExpanded`]: updates the tab's expanded state in
    ///   [`InMemoryTabManager`] and re-syncs the UI tab tree.
    /// - [`UiCommand::EmergencyStop`]: triggers [`SharedStateOrchestrator::emergency_stop`],
    ///   marks the active tab [`TabState::WaitingForHuman`], and re-syncs handoff and tab state.
    /// - [`UiCommand::ResolveSafetyPrompt`] / [`UiCommand::DismissSafetyPrompt`]: applies
    ///   explicit operator handoff choices (`TakeManualControl` / `ResumeAgent`) while keeping
    ///   taint-firewall approval gates fail-closed, then re-syncs handoff and tab state.
    pub fn handle_input_command(&mut self, event: InputEvent) -> InputOutcome {
        let outcome = self.ui.handle_input_command(event);
        if let InputOutcome::Command(ref command) = outcome {
            match *command {
                UiCommand::EmergencyStop => {
                    self.orchestrator.emergency_stop();
                    if let Some(active_tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
                        let _ = self
                            .tabs
                            .set_tab_state(active_tab_id, TabState::WaitingForHuman);
                    }
                    self.ui.sync_handoff(self.orchestrator.handoff().state());
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                }
                UiCommand::SelectTab { tab_id } => {
                    if self.tabs.activate_tab(tab_id).is_ok() {
                        let _ = self.orchestrator.set_active_tab(tab_id);
                        self.ui.sync_tabs(&self.tabs.list_tabs());
                    }
                }
                UiCommand::ToggleTabExpanded { tab_id, expanded } => {
                    if self.tabs.set_tab_expanded(tab_id, expanded).is_ok() {
                        self.ui.sync_tabs(&self.tabs.list_tabs());
                    }
                }
                UiCommand::ResolveSafetyPrompt { action } => {
                    match action {
                        SafetyPromptActionKind::TakeManualControl => {
                            if matches!(
                                self.orchestrator.handoff().state(),
                                HandoffState::WaitingForHuman { .. }
                            ) {
                                let _ = self
                                    .orchestrator
                                    .resume_from_human(Some(ControlMode::HumanGui));
                            } else {
                                self.orchestrator
                                    .switch_control_mode(ControlMode::HumanGui);
                            }
                            self.config.execution_mode = ExecutionMode::Gui;
                            if let Some(active_tab) = self.tabs.active_tab() {
                                if active_tab.state == TabState::WaitingForHuman {
                                    let active_id = active_tab.id;
                                    let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
                                }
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
                            if let Some(active_tab) = self.tabs.active_tab() {
                                if active_tab.state == TabState::WaitingForHuman {
                                    let active_id = active_tab.id;
                                    let _ = self.tabs.set_tab_state(active_id, TabState::Ready);
                                }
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
                    self.ui.sync_handoff(self.orchestrator.handoff().state());
                    self.ui.sync_tabs(&self.tabs.list_tabs());
                }
                UiCommand::FocusUrlBar => {}
            }
        }
        outcome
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

    /// Returns a shared reference to the wired [`SharedStateOrchestrator`].
    #[must_use]
    pub const fn orchestrator(&self) -> &SharedStateOrchestrator<MockWebEngine> {
        &self.orchestrator
    }

    /// Returns a mutable reference to the wired [`SharedStateOrchestrator`].
    pub fn orchestrator_mut(&mut self) -> &mut SharedStateOrchestrator<MockWebEngine> {
        &mut self.orchestrator
    }

    /// Returns a shared reference to the [`InMemoryTabManager`].
    #[must_use]
    pub const fn tabs(&self) -> &InMemoryTabManager {
        &self.tabs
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

    /// Hot-swaps between [`ExecutionMode::Headless`] and [`ExecutionMode::Gui`] without losing tabs or session state.
    pub fn hot_swap_mode(&mut self, next_mode: ExecutionMode) {
        self.config.execution_mode = next_mode;
        let target_control_mode = match next_mode {
            ExecutionMode::Headless => ControlMode::HeadlessGrounding,
            ExecutionMode::Gui => ControlMode::HumanGui,
        };
        self.orchestrator.switch_control_mode(target_control_mode);
        self.ui.sync_handoff(self.orchestrator.handoff().state());
    }

    /// Returns a shared reference to the synchronized [`PureRustWebEngine`].
    #[must_use]
    pub const fn web_engine(&self) -> &PureRustWebEngine {
        &self.web_engine
    }

    /// Returns a mutable reference to the synchronized [`PureRustWebEngine`].
    pub fn web_engine_mut(&mut self) -> &mut PureRustWebEngine {
        &mut self.web_engine
    }

    /// Returns the active [`LayoutViewport`] metrics (logical viewport size, display DPI
    /// `scale_factor`, and accessibility `font_scale`) synchronized onto the web engine.
    #[must_use]
    pub const fn engine_viewport_metrics(&self) -> LayoutViewport {
        self.web_engine.viewport_metrics()
    }

    /// Forwards this application's current logical viewport dimensions, display `scale_factor`,
    /// and accessibility `font_scale` to an external [`PureRustWebEngine`] via
    /// [`PureRustWebEngine::set_viewport_metrics`].
    pub fn sync_web_engine_metrics(&self, engine: &mut PureRustWebEngine) {
        let layout = self.ui.layout();
        engine.set_viewport_metrics(
            layout.viewport.width,
            layout.viewport.height,
            layout.scale_metrics.scale_factor,
            layout.scale_metrics.font_scale,
        );
    }

    fn sync_web_engine_viewport_metrics(&mut self) {
        let layout = self.ui.layout();
        self.web_engine.set_viewport_metrics(
            layout.viewport.width,
            layout.viewport.height,
            layout.scale_metrics.scale_factor,
            layout.scale_metrics.font_scale,
        );
    }

    /// Updates viewport dimensions and safe-area insets (e.g., window resize or mobile orientation
    /// change), forwarding the updated logical dimensions, `scale_factor`, and active `font_scale`
    /// to both [`HeadlessUiShell`] and [`PureRustWebEngine`].
    pub fn handle_viewport_resize(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.ui.update_viewport(viewport, safe_area);
        self.sync_web_engine_viewport_metrics();
    }

    /// Opens a new tab in the shared session manager after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`], registering its isolated runtime context
    /// in [`SharedStateOrchestrator`] and synchronizing the UI tab tree and URL bar.
    pub fn open_tab(&mut self, url: impl Into<String>) -> Result<TabId, CoreError> {
        let tab_id = self.tabs.create_tab(url)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(tab_id)
    }

    /// Opens a new child tab parented under `parent_id` after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`], registering its isolated runtime context
    /// in [`SharedStateOrchestrator`] and synchronizing the UI tab tree and URL bar.
    pub fn open_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        let tab_id = self.tabs.create_child_tab(parent_id, url)?;
        self.orchestrator.register_tab(tab_id);
        let _ = self.orchestrator.set_active_tab(tab_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(tab_id)
    }

    /// Activates an existing tab by ID in both [`InMemoryTabManager`] and
    /// [`SharedStateOrchestrator`], then synchronizes the UI tab tree and URL bar.
    pub fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.activate_tab(id)?;
        let _ = self.orchestrator.set_active_tab(id);
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(())
    }

    /// Sets whether child tabs under `id` are expanded in the hierarchical tab tree
    /// and synchronizes the UI tab tree.
    pub fn set_tab_expanded(&mut self, id: TabId, expanded: bool) -> Result<(), CoreError> {
        self.tabs.set_tab_expanded(id, expanded)?;
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(())
    }

    /// Closes a tab by ID, tears down its isolated runtime context in [`SharedStateOrchestrator`],
    /// and synchronizes the UI tab tree and URL bar.
    pub fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.close_tab(id)?;
        let _ = self.orchestrator.close_tab(id);
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            let _ = self.orchestrator.set_active_tab(active_id);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        Ok(())
    }

    /// Normalizes a text/Markdown document through the workspace `file-normalizer` boundary
    /// and emits [`LifecycleEvent::On4ChannelNormalized`] on the lifecycle hook bus.
    pub fn normalize_document(
        &self,
        input: &NormalizationInput,
    ) -> Result<NormalizedBundle, file_normalizer::NormalizerError> {
        let bundle = self.normalizer.normalize(input)?;
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::On4ChannelNormalized {
                source_uri: bundle.raw.source_uri.clone(),
                mime_type: bundle.raw.mime_type.clone(),
                markdown_len: bundle.markdown.len(),
                code_block_count: bundle.code_blocks.len(),
            });
        Ok(bundle)
    }

    /// Evaluates a sensitive action against both [`DefaultTaintFirewall`] and registered
    /// [`LifecycleEvent::OnSensitiveAction`] hooks.
    ///
    /// Hook decisions can escalate a policy decision (e.g., `Allow` -> `RequireHumanApproval`
    /// or `Deny`) but can never weaken or bypass a [`TaintDecision::Deny`] from the taint firewall.
    #[must_use]
    pub fn evaluate_sensitive_action(
        &self,
        action: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        provenance: &str,
    ) -> TaintDecision {
        let taint_decision = self.taint_firewall.evaluate(trust, sensitivity);
        let hook_decision =
            self.orchestrator
                .hook_bus()
                .dispatch(&LifecycleEvent::OnSensitiveAction {
                    action: action.to_owned(),
                    sensitivity,
                    trust,
                    provenance: provenance.to_owned(),
                });

        match taint_decision {
            TaintDecision::Deny { reason } => TaintDecision::Deny { reason },
            TaintDecision::RequireHumanApproval { reason } => match hook_decision {
                HookDecision::Block { reason } => TaintDecision::Deny { reason },
                HookDecision::Continue | HookDecision::RequireHumanApproval { .. } => {
                    TaintDecision::RequireHumanApproval { reason }
                }
            },
            TaintDecision::Allow => match hook_decision {
                HookDecision::Continue => TaintDecision::Allow,
                HookDecision::RequireHumanApproval { reason } => {
                    TaintDecision::RequireHumanApproval { reason }
                }
                HookDecision::Block { reason } => TaintDecision::Deny { reason },
            },
        }
    }

    /// Returns a shared reference to the lifecycle hook bus.
    #[must_use]
    pub const fn hook_bus(&self) -> &InMemoryHookBus {
        self.orchestrator.hook_bus()
    }

    /// Returns a mutable reference to the lifecycle hook bus.
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        self.orchestrator.hook_bus_mut()
    }

    /// Registers a [`LifecycleHook`] on the browser's lifecycle hook bus.
    pub fn register_hook<H: LifecycleHook + 'static>(&mut self, hook: H) {
        self.orchestrator.register_hook(hook);
    }

    /// Returns a shared reference to the `SKILL.md` registry.
    #[must_use]
    pub const fn skill_registry(&self) -> &InMemorySkillRegistry {
        self.orchestrator.skill_registry()
    }

    /// Returns a mutable reference to the `SKILL.md` registry.
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        self.orchestrator.skill_registry_mut()
    }

    /// Parses and registers a UTF-8 `SKILL.md` workflow in the in-memory skill registry.
    pub fn register_skill_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, CoreError> {
        self.orchestrator
            .skill_registry_mut()
            .register_markdown(markdown, trust)
    }

    /// Scans a desktop filesystem directory for `SKILL.md` or `*.md` skill definitions
    /// and registers them with [`TrustLevel::TrustedSystem`] provenance.
    ///
    /// Gated behind the `desktop-profiles` feature so Android and iOS builds stay
    /// free of desktop filesystem assumptions.
    #[cfg(feature = "desktop-profiles")]
    pub fn load_skills_from_directory(&mut self, dir: &Path) -> Result<usize, CoreError> {
        load_skills_from_dir_into(
            self.orchestrator.skill_registry_mut(),
            dir,
            TrustLevel::TrustedSystem,
        )
    }

    /// Exports a portable migration bundle safe for all targets (Desktop, Android, iOS).
    pub fn export_portable_bundle(
        &self,
        bundle: &PortableMigrationBundle,
    ) -> Result<String, browser_migrator::MigrationError> {
        self.migrator.export_bundle(bundle)
    }

    /// Exports an Argon2id + XChaCha20Poly1305 encrypted portable migration bundle with
    /// selective category filtering safe for all targets (Desktop, Android, iOS).
    pub fn export_encrypted_bundle(
        &self,
        bundle: &PortableMigrationBundle,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<String, browser_migrator::MigrationError> {
        self.migrator
            .export_encrypted_bundle(bundle, passphrase, selection)
    }

    /// Decrypts and validates an encrypted portable migration bundle safe for all targets
    /// (Desktop, Android, iOS).
    pub fn import_encrypted_bundle(
        &self,
        encoded: &str,
        passphrase: &str,
    ) -> Result<PortableMigrationBundle, browser_migrator::MigrationError> {
        self.migrator.import_encrypted_bundle(encoded, passphrase)
    }

    /// Exposes the taint firewall for policy evaluation.
    #[must_use]
    pub const fn taint_firewall(&self) -> &DefaultTaintFirewall {
        &self.taint_firewall
    }

    /// Exposes the async [`MediaDescriber`] boundary.
    #[must_use]
    pub fn media_describer(&self) -> &dyn MediaDescriber {
        &self.media_describer
    }

    /// Returns a diagnostic future for a media asset using the configured [`MediaDescriber`].
    pub fn describe_media<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> media_describer::BoxFuture<'a, Result<media_describer::MediaDescription, media_describer::MediaError>> {
        self.media_describer.describe(metadata)
    }

    /// Returns a structured status summary of the active browser instance.
    #[must_use]
    pub fn status_summary(&self) -> AppStatusSummary {
        AppStatusSummary {
            host_target: self.host_target,
            execution_mode: self.config.execution_mode,
            layout_mode: self.ui.layout().mode,
            active_tab_count: self.tabs.list_tabs().len(),
            desktop_profiles_enabled: browser_migrator::DESKTOP_PROFILES_ENABLED,
            handoff_badge: self.ui.handoff_switch().status_badge.clone(),
            unsupported_drm_notice_count: self.ui.compatibility_notices().len(),
        }
    }
}

#[cfg(feature = "desktop-profiles")]
fn load_skills_from_dir_into(
    registry: &mut InMemorySkillRegistry,
    dir: &Path,
    trust: TrustLevel,
) -> Result<usize, CoreError> {
    let entries = std::fs::read_dir(dir).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to read skill directory `{}`: {err}",
            dir.display()
        ))
    })?;

    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect entry in `{}`: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.is_file() {
            let is_skill_file = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("SKILL.md") || name.ends_with(".md"));
            if is_skill_file {
                paths.push(path);
            }
        } else if path.is_dir() {
            let nested = path.join("SKILL.md");
            if nested.is_file() {
                paths.push(nested);
            }
        }
    }
    paths.sort();

    let mut loaded = 0usize;
    for path in paths {
        let content = std::fs::read_to_string(&path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to read skill file `{}`: {err}",
                path.display()
            ))
        })?;
        registry.register_markdown(&content, trust)?;
        loaded += 1;
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{ActionSensitivity, TaintDecision, TaintFirewall, TaintedValue, TrustLevel};

    #[test]
    fn workspace_integration_hot_swap_and_cross_device_embedding() {
        let cfg = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1440, 900, 1.0),
        );
        let initial = app.status_summary();
        assert_eq!(initial.execution_mode, ExecutionMode::Headless);
        assert_eq!(initial.layout_mode, LayoutMode::DesktopMultiPane);
        assert_eq!(initial.active_tab_count, 1);

        // Hot-swap Headless -> GUI without dropping tab state
        app.open_tab("https://rust-lang.org")
            .expect("public https URL should open");
        app.hot_swap_mode(ExecutionMode::Gui);
        let after_gui = app.status_summary();
        assert_eq!(after_gui.execution_mode, ExecutionMode::Gui);
        assert_eq!(after_gui.handoff_badge, "Human Mode");
        assert_eq!(after_gui.active_tab_count, 2);

        // Mobile viewport adaptation
        app.handle_viewport_resize(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(
            app.status_summary().layout_mode,
            LayoutMode::PhoneCompactSinglePane
        );

        // Taint firewall integration
        assert!(app.taint_firewall().is_strict());
        let tainted_url = TaintedValue::new(
            "https://untrusted.example/phish",
            TrustLevel::UntrustedWebContent,
            "dom:a#cta",
        );
        assert_eq!(tainted_url.value(), &"https://untrusted.example/phish");
        assert_eq!(tainted_url.provenance(), "dom:a#cta");
        assert!(matches!(
            app.taint_firewall()
                .evaluate(tainted_url.trust(), ActionSensitivity::CredentialAccess),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            app.taint_firewall()
                .evaluate(tainted_url.trust(), ActionSensitivity::Navigation),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            app.taint_firewall()
                .evaluate(tainted_url.trust(), ActionSensitivity::LocalFileUpload),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert_eq!(tainted_url.into_value(), "https://untrusted.example/phish");

        // Portable migration bundle integration
        let encoded = app
            .export_portable_bundle(&PortableMigrationBundle::default())
            .expect("portable bundle export should work across all host targets");
        assert!(encoded.contains("\"schema_version\": 1"));
    }

    #[test]
    fn browser_app_taint_firewall_fails_closed_even_when_non_strict() {
        let mut cfg = BrowserConfig::default();
        cfg.privacy.strict_taint_firewall = false;

        let app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1280, 800, 1.0),
        );
        assert!(!app.taint_firewall().is_strict());

        for sensitivity in [
            ActionSensitivity::Navigation,
            ActionSensitivity::FormSubmission,
            ActionSensitivity::LocalFileUpload,
        ] {
            assert!(matches!(
                app.taint_firewall()
                    .evaluate(TrustLevel::UntrustedWebContent, sensitivity),
                TaintDecision::RequireHumanApproval { .. }
            ));
            assert!(matches!(
                app.taint_firewall()
                    .evaluate(TrustLevel::ExternalToolOutput, sensitivity),
                TaintDecision::RequireHumanApproval { .. }
            ));
        }

        assert_eq!(
            app.taint_firewall()
                .evaluate(TrustLevel::UntrustedWebContent, ActionSensitivity::ReadOnly),
            TaintDecision::Allow
        );
        assert_eq!(
            app.taint_firewall()
                .evaluate(TrustLevel::UserDirect, ActionSensitivity::LocalFileUpload),
            TaintDecision::Allow
        );
    }

    #[test]
    fn browser_app_new_falls_back_to_about_blank_for_unsafe_homepage() {
        for unsafe_homepage in [
            "file:///etc/passwd",
            "  JavaScript:alert(1)  ",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
        ] {
            let cfg = BrowserConfig {
                default_homepage: unsafe_homepage.to_owned(),
                ..BrowserConfig::default()
            };
            let app = BrowserApp::new(
                AppHostTarget::Desktop,
                cfg,
                ViewportSize::new(1280, 800, 1.0),
            );
            let tabs = app.tabs.list_tabs();
            assert_eq!(tabs.len(), 1);
            assert_eq!(
                tabs[0].url, "about:blank",
                "expected '{unsafe_homepage}' to fall back to about:blank"
            );
        }

        let safe_cfg = BrowserConfig {
            default_homepage: "  https://www.rust-lang.org  ".to_owned(),
            ..BrowserConfig::default()
        };
        let app = BrowserApp::new(
            AppHostTarget::Desktop,
            safe_cfg,
            ViewportSize::new(1280, 800, 1.0),
        );
        let tabs = app.tabs.list_tabs();
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].url, "https://www.rust-lang.org");
    }

    #[test]
    fn hot_swap_mode_updates_handoff_badge_and_preserves_hitl_gate() {
        use agent_mcp::{AgentError, GroundingEndpoint, GroundingRequest, McpServerInterface};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );
        assert_eq!(app.status_summary().handoff_badge, "Headless Grounding");
        assert!(app.orchestrator.handoff().can_emit_agent_updates());

        app.hot_swap_mode(ExecutionMode::Gui);
        let after = app.status_summary();
        assert_eq!(after.execution_mode, ExecutionMode::Gui);
        assert_eq!(after.handoff_badge, "Human Mode");
        assert!(!app.orchestrator.handoff().can_emit_agent_updates());

        // Switching back to Headless re-enables agent emissions and updates badge
        app.hot_swap_mode(ExecutionMode::Headless);
        let back_to_headless = app.status_summary();
        assert_eq!(back_to_headless.execution_mode, ExecutionMode::Headless);
        assert_eq!(back_to_headless.handoff_badge, "Headless Grounding");
        assert!(app.orchestrator.handoff().can_emit_agent_updates());

        // Untrusted grounding request triggers HITL gate on the wired orchestrator
        let err = app
            .orchestrator
            .ground(GroundingRequest {
                url: "https://untrusted.invalid".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1440,
                viewport_height: 900,
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
            })
            .expect_err("wired orchestrator must gate untrusted navigation");
        assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
        assert!(app.orchestrator.pending_elicitation().is_some());

        // Hot-swapping mode while WaitingForHuman must not bypass the HITL gate
        app.hot_swap_mode(ExecutionMode::Headless);
        assert!(!app.orchestrator.handoff().can_emit_agent_updates());
        assert_eq!(
            app.status_summary().handoff_badge,
            "Waiting for Human (Zero-Token Sleep)"
        );
    }

    #[test]
    fn open_tab_rejects_ssrf_and_dangerous_schemes_without_adding_tabs() {
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        assert_eq!(app.status_summary().active_tab_count, 1);

        for bad_url in [
            "http://169.254.169.254/ssrf-marker",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "file:///tmp/ssrf-marker",
            "javascript:void(0)",
            "data:text/html,test",
        ] {
            assert!(
                matches!(app.open_tab(bad_url), Err(CoreError::NavigationBlocked(_))),
                "BrowserApp::open_tab must reject '{bad_url}'"
            );
        }

        assert_eq!(app.status_summary().active_tab_count, 1);
    }

    #[test]
    fn normalize_document_emits_on_4channel_normalized_hook() {
        use std::sync::{Arc, Mutex};

        struct RecordingHook {
            events: Arc<Mutex<Vec<LifecycleEvent>>>,
        }

        impl LifecycleHook for RecordingHook {
            fn name(&self) -> &str {
                "norm-recorder"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                self.events
                    .lock()
                    .expect("mutex should not be poisoned")
                    .push(event.clone());
                HookDecision::Continue
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        app.register_hook(RecordingHook {
            events: Arc::clone(&events),
        });

        let input = NormalizationInput {
            source_uri: "https://example.org/guide.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: "# Guide\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n".to_owned(),
        };
        let bundle = app
            .normalize_document(&input)
            .expect("markdown normalization should succeed");
        assert_eq!(bundle.code_blocks.len(), 1);

        let recorded = events.lock().expect("mutex");
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0],
            LifecycleEvent::On4ChannelNormalized {
                source_uri: "https://example.org/guide.md".to_owned(),
                mime_type: "text/markdown".to_owned(),
                markdown_len: bundle.markdown.len(),
                code_block_count: 1,
            }
        );
    }

    #[test]
    fn evaluate_sensitive_action_emits_hook_and_never_bypasses_taint_deny() {
        use std::sync::{Arc, Mutex};

        struct PolicyAuditHook {
            events: Arc<Mutex<Vec<LifecycleEvent>>>,
            block_delete: bool,
        }

        impl LifecycleHook for PolicyAuditHook {
            fn name(&self) -> &str {
                "sensitive-audit"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                self.events
                    .lock()
                    .expect("mutex should not be poisoned")
                    .push(event.clone());
                if let LifecycleEvent::OnSensitiveAction { action, .. } = event {
                    if self.block_delete && action == "delete_account" {
                        return HookDecision::Block {
                            reason: "account deletion blocked by hook".to_owned(),
                        };
                    }
                }
                HookDecision::Continue
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut app = BrowserApp::new(
            AppHostTarget::Android,
            BrowserConfig::default(),
            ViewportSize::new(390, 844, 3.0),
        );
        app.register_hook(PolicyAuditHook {
            events: Arc::clone(&events),
            block_delete: true,
        });

        // 1. UntrustedWebContent + PaymentOrDestructive -> TaintDecision::Deny (cannot be bypassed by hook returning Continue)
        let denied = app.evaluate_sensitive_action(
            "submit_payment",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UntrustedWebContent,
            "dom:button#pay",
        );
        assert!(matches!(denied, TaintDecision::Deny { .. }));

        // 2. UserDirect + delete_account -> TaintFirewall allows, but hook escalates to Deny
        let hook_blocked = app.evaluate_sensitive_action(
            "delete_account",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            "user:cli",
        );
        assert_eq!(
            hook_blocked,
            TaintDecision::Deny {
                reason: "account deletion blocked by hook".to_owned()
            }
        );

        // 3. UserDirect + read -> both allow
        let allowed = app.evaluate_sensitive_action(
            "read_dom",
            ActionSensitivity::ReadOnly,
            TrustLevel::UserDirect,
            "user:cli",
        );
        assert_eq!(allowed, TaintDecision::Allow);

        let recorded = events.lock().expect("mutex");
        assert_eq!(recorded.len(), 3);
        assert!(recorded
            .iter()
            .all(|e| e.kind_name() == "on_sensitive_action"));
    }

    #[cfg(feature = "desktop-profiles")]
    #[test]
    fn desktop_profiles_loads_skills_from_directory() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rust_browser_skills_test_{}",
            std::process::id()
        ));
        let nested_dir = temp_dir.join("nested-skill");
        std::fs::create_dir_all(&nested_dir).expect("create temp skill dir");
        std::fs::write(
            nested_dir.join("SKILL.md"),
            "---\nname: desktop-loaded\ndescription: Loaded from filesystem\n---\nInstructions",
        )
        .expect("write SKILL.md");

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1440, 900, 1.0),
        );
        let count = app
            .load_skills_from_directory(&temp_dir)
            .expect("loading skills from desktop directory should succeed");
        assert_eq!(count, 1);
        let loaded = app
            .skill_registry()
            .get("desktop-loaded")
            .expect("loaded skill should be registered");
        assert_eq!(loaded.description, "Loaded from filesystem");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn browser_app_syncs_accessibility_and_autonomy_settings_across_startup_and_save() {
        use browser_core::AgentAutonomyLevel;

        let mut initial_cfg = BrowserConfig::default();
        initial_cfg.accessibility.high_contrast_mode = true;
        initial_cfg.accessibility.font_scale = 2.0;
        initial_cfg.agent.autonomy_level = AgentAutonomyLevel::ReadOnly;

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            initial_cfg,
            ViewportSize::new(1440, 900, 1.0),
        );

        // Startup propagates BrowserConfig into the UI shell settings
        assert!(app.settings().high_contrast_mode);
        assert!((app.settings().font_scale - 2.0).abs() < f32::EPSILON);
        assert_eq!(app.settings().autonomy_level, AgentAutonomyLevel::ReadOnly);

        // Updating settings through BrowserApp updates both UI shell and BrowserConfig
        let mut updated = app.settings().clone();
        updated.high_contrast_mode = false;
        updated.font_scale = 4.5; // should clamp to 3.0
        updated.autonomy_level = AgentAutonomyLevel::Autonomous;
        app.update_settings(updated);

        assert!(!app.settings().high_contrast_mode);
        assert!((app.settings().font_scale - 3.0).abs() < f32::EPSILON);
        assert_eq!(app.settings().autonomy_level, AgentAutonomyLevel::Autonomous);
        assert!(!app.config().accessibility.high_contrast_mode);
        assert!((app.config().accessibility.font_scale - 3.0).abs() < f32::EPSILON);
        assert_eq!(
            app.config().agent.autonomy_level,
            AgentAutonomyLevel::Autonomous
        );

        // TOML round-trip reload into a new BrowserApp preserves updated settings
        let saved_toml = app.config().to_toml().expect("config should serialize");
        let reloaded_cfg =
            BrowserConfig::from_toml(&saved_toml).expect("saved config should deserialize");
        let reloaded_app = BrowserApp::new(
            AppHostTarget::Desktop,
            reloaded_cfg,
            ViewportSize::new(1440, 900, 1.0),
        );
        assert!(!reloaded_app.settings().high_contrast_mode);
        assert!((reloaded_app.settings().font_scale - 3.0).abs() < f32::EPSILON);
        assert_eq!(
            reloaded_app.settings().autonomy_level,
            AgentAutonomyLevel::Autonomous
        );
    }

    #[test]
    fn handle_input_emergency_stop_triggers_zero_token_sleep_and_updates_badge() {
        use agent_mcp::{AgentError, McpServerInterface, McpToolCall};
        use browser_core::{HandoffReason, HandoffState};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );
        assert!(app.orchestrator().handoff().can_emit_agent_updates());

        let handled = app.handle_input(InputEvent::EmergencyStopHotkey);
        assert!(handled);
        assert!(app.ui().emergency_stop_triggered());
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::HeadlessGrounding,
                token_emissions_suspended: true,
            }
        );
        assert_eq!(
            app.status_summary().handoff_badge,
            "Waiting for Human (Zero-Token Sleep)"
        );

        let blocked = app
            .orchestrator_mut()
            .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
            .expect_err("agent calls must be blocked after emergency stop");
        assert_eq!(blocked, AgentError::ZeroTokenSleepActive);

        app.reset_emergency_stop();
        assert!(!app.ui().emergency_stop_triggered());
    }

    #[test]
    fn open_and_close_tab_isolates_orchestrator_contexts_and_partitions() {
        use agent_mcp::{AgentError, GroundingEndpoint, GroundingRequest, McpServerInterface, McpToolCall};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );
        let tab1 = app.tabs().active_tab().expect("initial tab exists").id;
        let tab2 = app
            .open_tab("https://untrusted.example")
            .expect("second tab opens");

        let p1 = &app.tabs().get_tab(tab1).expect("tab1").storage_partition;
        let p2 = &app.tabs().get_tab(tab2).expect("tab2").storage_partition;
        assert_ne!(p1, p2);

        let bank_resp = app
            .orchestrator_mut()
            .handle_tool_call(
                McpToolCall::navigate("https://bank.example", TrustLevel::UserDirect)
                    .with_tab_id(tab1),
            )
            .expect("tab1 bank navigation should succeed");
        let bank_root_hash = bank_resp.payload["root_hash"].as_u64().unwrap();

        let grounding_resp = app
            .orchestrator_mut()
            .ground(GroundingRequest {
                url: "https://untrusted.example".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(tab2),
            })
            .expect("tab2 grounding should succeed");
        assert_ne!(
            grounding_resp.semantic_diff.previous_root_hash,
            bank_root_hash
        );
        assert!(!grounding_resp.semantic_diff.added.is_empty());
        assert!(grounding_resp.normalized_bundle.is_some());

        app.close_tab(tab2).expect("tab2 closes cleanly");
        let err = app
            .orchestrator_mut()
            .ground(GroundingRequest {
                url: "https://untrusted.example".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: Some(tab2),
            })
            .expect_err("closed tab must be rejected");
        assert_eq!(err, AgentError::Core(CoreError::TabNotFound(tab2)));
    }

    #[test]
    fn sync_compatibility_notices_projects_only_drm_diagnostics_with_non_circumvention_disclosure() {
        use web_engine::{CompatibilityDiagnostic, CompatibilitySeverity};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1440, 900, 1.0),
        );
        assert_eq!(app.status_summary().unsupported_drm_notice_count, 0);
        assert!(app.ui().compatibility_notices().is_empty());

        // Inject both a DRM diagnostic and a non-DRM diagnostic into the orchestrator's engine.
        let mut engine = MockWebEngine::new();
        engine.push_diagnostic(CompatibilityDiagnostic {
            category: WebFeatureCategory::NonStandardCss,
            severity: CompatibilitySeverity::Warning,
            feature: "-webkit-box".to_owned(),
            message: "Legacy -webkit-box flexbox syntax detected.".to_owned(),
        });
        engine.push_diagnostic(CompatibilityDiagnostic {
            category: WebFeatureCategory::ProprietaryDrm,
            severity: CompatibilitySeverity::Unsupported,
            feature: "com.widevine.alpha".to_owned(),
            message: "Proprietary Widevine DRM key system is unsupported.".to_owned(),
        });
        app.orchestrator = SharedStateOrchestrator::new(engine, ControlMode::HumanGui);

        let seq_before = app.ui().announcement_sequence();
        let focus_before = app.ui().focus_state().active_target;
        app.sync_compatibility_notices();

        assert_eq!(app.status_summary().unsupported_drm_notice_count, 1);
        assert_eq!(app.ui().compatibility_notices().len(), 1);
        let notice = &app.ui().compatibility_notices()[0];
        assert_eq!(notice.feature, "com.widevine.alpha");
        assert_eq!(
            notice.non_circumvention_disclosure,
            DRM_NON_CIRCUMVENTION_DISCLOSURE
        );
        assert!(notice
            .non_circumvention_disclosure
            .to_ascii_lowercase()
            .contains("circumvent"));
        assert_eq!(app.ui().focus_state().active_target, focus_before);
        let seq_after = app.ui().announcement_sequence();
        assert_eq!(seq_after, seq_before + 1);

        // Re-syncing unchanged diagnostics does not bump announcement_sequence.
        app.sync_compatibility_notices();
        assert_eq!(app.ui().announcement_sequence(), seq_after);

        // Replacing engine with a clean non-DRM page clears stale notices.
        app.orchestrator =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        app.sync_compatibility_notices();
        assert_eq!(app.status_summary().unsupported_drm_notice_count, 0);
        assert!(app.ui().compatibility_notices().is_empty());
        assert_eq!(app.ui().announcement_sequence(), seq_after + 1);
    }

    #[test]
    fn browser_app_encrypted_portable_bundle_round_trip_and_filtering() {
        use browser_migrator::{MigrationError, PortableBookmark, PortableHistoryEntry};

        let app = BrowserApp::new(
            AppHostTarget::Android,
            BrowserConfig::default(),
            ViewportSize::new(390, 844, 3.0),
        );

        let mut bundle = PortableMigrationBundle::default();
        bundle.bookmarks.push(PortableBookmark {
            title: "Rust".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Dev".to_owned()),
        });
        bundle.history.push(PortableHistoryEntry {
            url: "https://docs.rs".to_owned(),
            title: "Docs.rs".to_owned(),
            visit_count: 2,
        });

        let selection = ExportSelection {
            include_bookmarks: true,
            include_history: false,
            include_settings: true,
        };
        let encoded = app
            .export_encrypted_bundle(&bundle, "mobile-sync-passphrase", selection)
            .expect("encrypted export via BrowserApp should succeed");
        assert!(!encoded.contains("rust-lang.org"));

        let decoded = app
            .import_encrypted_bundle(&encoded, "mobile-sync-passphrase")
            .expect("encrypted import via BrowserApp should succeed");
        assert_eq!(decoded.bookmarks, bundle.bookmarks);
        assert!(decoded.history.is_empty());

        assert!(matches!(
            app.import_encrypted_bundle(&encoded, "wrong-passphrase"),
            Err(MigrationError::Decryption(_))
        ));
    }

    #[test]
    fn form_factor_override_is_honored_across_new_resize_and_update_settings() {
        use browser_core::DeviceFormFactor;
        use browser_ui::{ChromeFocusTarget, ChromePlacement};

        let cfg = BrowserConfig {
            form_factor_override: Some(DeviceFormFactor::Phone),
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1440, 900, 1.0),
        );

        let initial_layout = app.layout();
        assert_eq!(initial_layout.form_factor, DeviceFormFactor::Phone);
        assert_eq!(initial_layout.mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(
            initial_layout.chrome_placement,
            ChromePlacement::BottomReachableBar
        );
        assert!(!initial_layout.show_tab_sidebar);
        assert_eq!(initial_layout.min_touch_target_px, 48);
        assert!(!initial_layout.chrome_bar_rect.is_empty());
        assert!(!initial_layout.address_bar_rect.is_empty());
        assert!(!initial_layout.web_viewport_rect.is_empty());
        assert!(!initial_layout
            .focus_landmarks()
            .contains(&ChromeFocusTarget::TabTree));
        assert_eq!(
            app.status_summary().layout_mode,
            LayoutMode::PhoneCompactSinglePane
        );

        // Resizing to another desktop-sized viewport must keep the Phone override and clamp safe area.
        app.handle_viewport_resize(
            ViewportSize::new(1600, 1000, 1.0),
            SafeAreaInsets {
                top: 24,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        let resized_layout = app.layout();
        assert_eq!(resized_layout.form_factor, DeviceFormFactor::Phone);
        assert_eq!(resized_layout.mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(resized_layout.safe_area.top, 24);
        assert_eq!(resized_layout.safe_area.bottom, 34);
        assert!(resized_layout
            .safe_area_rect
            .contains_rect(&resized_layout.chrome_bar_rect));
        assert!(resized_layout
            .safe_area_rect
            .contains_rect(&resized_layout.web_viewport_rect));

        // Updating settings must preserve form_factor_override on both config and UI shell.
        let mut settings = app.settings().clone();
        settings.high_contrast_mode = true;
        app.update_settings(settings);
        assert_eq!(
            app.config().form_factor_override,
            Some(DeviceFormFactor::Phone)
        );
        assert_eq!(app.layout().mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(
            app.ui().form_factor_override(),
            Some(DeviceFormFactor::Phone)
        );
    }

    #[test]
    fn tab_mutations_keep_ui_tab_tree_and_url_bar_synchronized() {
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                default_homepage: "https://home.example".to_owned(),
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );

        let home_id = app.tabs().active_tab().expect("initial tab").id;
        assert_eq!(app.ui().tab_tree().nodes.len(), 1);
        assert_eq!(app.ui().tab_tree().active_tab_id, Some(home_id));
        assert_eq!(app.ui().url_bar().value, "https://home.example");

        let docs_id = app
            .open_tab("https://docs.rs")
            .expect("docs tab should open");
        assert_eq!(app.ui().tab_tree().nodes.len(), 2);
        assert_eq!(app.ui().tab_tree().active_tab_id, Some(docs_id));
        assert_eq!(app.ui().url_bar().value, "https://docs.rs");

        let child_id = app
            .open_child_tab(docs_id, "https://docs.rs/serde")
            .expect("child tab should open");
        assert_eq!(app.ui().tab_tree().nodes.len(), 3);
        assert_eq!(app.ui().tab_tree().active_tab_id, Some(child_id));
        assert_eq!(app.ui().url_bar().value, "https://docs.rs/serde");
        assert_eq!(app.ui().tab_tree().node(child_id).expect("child").depth, 1);

        // Collapsing parent hides child in visible_nodes.
        app.set_tab_expanded(docs_id, false)
            .expect("collapse parent should succeed");
        assert!(!app.ui().tab_tree().node(docs_id).expect("docs").expanded);
        assert!(!app.ui().tab_tree().node(child_id).expect("child").visible);

        // Re-expanding and activating home tab updates both orchestrator and url_bar.
        app.set_tab_expanded(docs_id, true)
            .expect("expand parent should succeed");
        assert!(app.ui().tab_tree().node(child_id).expect("child").visible);

        app.activate_tab(home_id)
            .expect("activating home tab should succeed");
        assert_eq!(app.orchestrator().active_tab_id(), home_id);
        assert_eq!(app.ui().tab_tree().active_tab_id, Some(home_id));
        assert_eq!(app.ui().url_bar().value, "https://home.example");

        // Closing docs_id reparents child_id and keeps tab_tree + url_bar synchronized.
        app.close_tab(docs_id).expect("closing docs tab should succeed");
        assert_eq!(app.ui().tab_tree().nodes.len(), 2);
        assert!(app.ui().tab_tree().node(docs_id).is_none());
        assert_eq!(app.ui().tab_tree().node(child_id).expect("child").depth, 0);
        assert_eq!(app.ui().url_bar().value, "https://home.example");
    }

    #[test]
    fn handle_input_command_routes_keyboard_tab_navigation_and_safety_prompts() {
        use browser_core::HandoffReason;
        use browser_ui::{ArrowDirection, ChromeFocusTarget, SafetyPromptModel};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                default_homepage: "https://one.example".to_owned(),
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );
        let tab1 = app.tabs().active_tab().expect("tab1").id;
        let tab2 = app
            .open_child_tab(tab1, "https://two.example")
            .expect("tab2");
        assert_eq!(app.tabs().active_tab().expect("active").id, tab2);

        // Initial desktop focus is UrlBar; FocusNext moves to TabTree.
        assert_eq!(
            app.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabTree,
            }
        );
        // ArrowDown enters TabItem(tab1).
        assert_eq!(
            app.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Down,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::TabItem(tab1),
            }
        );
        // ActivateFocused emits SelectTab(tab1) and activates tab1 in tabs, orchestrator, and url_bar.
        assert_eq!(
            app.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::SelectTab { tab_id: tab1 })
        );
        assert_eq!(app.tabs().active_tab().expect("active").id, tab1);
        assert_eq!(app.orchestrator().active_tab_id(), tab1);
        assert_eq!(app.ui().url_bar().value, "https://one.example");

        // ArrowLeft on expanded parent tab1 collapses its child subtree.
        assert_eq!(
            app.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Left,
            }),
            InputOutcome::Command(UiCommand::ToggleTabExpanded {
                tab_id: tab1,
                expanded: false,
            })
        );
        assert!(!app.tabs().get_tab(tab1).expect("tab1").expanded);
        assert!(!app.ui().tab_tree().node(tab2).expect("tab2").visible);

        // ArrowRight re-expands tab1.
        assert_eq!(
            app.handle_input_command(InputEvent::ArrowMove {
                direction: ArrowDirection::Right,
            }),
            InputOutcome::Command(UiCommand::ToggleTabExpanded {
                tab_id: tab1,
                expanded: true,
            })
        );
        assert!(app.tabs().get_tab(tab1).expect("tab1").expanded);
        assert!(app.ui().tab_tree().node(tab2).expect("tab2").visible);

        // Emergency stop + handoff safety prompt resolution via keyboard.
        assert_eq!(
            app.handle_input_command(InputEvent::EmergencyStopHotkey),
            InputOutcome::Command(UiCommand::EmergencyStop)
        );
        assert_eq!(
            app.tabs().get_tab(tab1).expect("tab1").state,
            TabState::WaitingForHuman
        );
        app.ui_mut()
            .open_safety_prompt(SafetyPromptModel::from_handoff_reason(
                HandoffReason::ManualEmergencyStop,
            ));
        // Default safe action (index 0) is TakeManualControl.
        assert_eq!(
            app.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl,
            })
        );
        assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
        assert_eq!(app.status_summary().handoff_badge, "Human Mode");
        assert_eq!(
            app.tabs().get_tab(tab1).expect("tab1").state,
            TabState::Ready
        );
        assert!(!app.ui().emergency_stop_triggered());
    }

    #[test]
    fn update_settings_font_scale_immediately_updates_layout_and_web_engine_metrics() {
        use web_engine::WebEngineBackend;

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1440, 900, 2.0),
        );

        let initial_layout = app.layout();
        assert!((initial_layout.scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
        assert!((initial_layout.scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
        assert_eq!(initial_layout.min_touch_target_px, 32);
        assert_eq!(initial_layout.scale_metrics.min_touch_target_physical_px, 64);

        let initial_engine = app.engine_viewport_metrics();
        assert_eq!(initial_engine, LayoutViewport::new(1440, 900, 2.0, 1.0));

        // Load HTML into the synchronized web engine to verify live layout & Set-of-Mark scaling.
        app.web_engine_mut().load_html(
            "https://docs.rust-browser.dev/guide",
            r#"<html><body>
                <h1>Cross-Device Architecture</h1>
                <p>High-DPI scaling and 200% accessibility text zoom preserve readable line wrapping.</p>
                <button>Submit Feedback</button>
            </body></html>"#,
        );
        let som_1x = app.web_engine().capture_set_of_mark(1440, 900);
        assert_eq!(som_1x.items.len(), 1);
        let button_height_1x = som_1x.items[0].bounds.height;

        // Updating font_scale to 2.0 must immediately update UI scale metrics and web-engine layout
        // without calling handle_viewport_resize.
        let mut settings = app.settings().clone();
        settings.font_scale = 2.0;
        app.update_settings(settings);

        let zoomed_layout = app.layout();
        assert_eq!(zoomed_layout.mode, LayoutMode::DesktopMultiPane);
        assert!((zoomed_layout.scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
        assert!((zoomed_layout.scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
        assert!(
            zoomed_layout.scale_metrics.chrome_font_size_px
                > initial_layout.scale_metrics.chrome_font_size_px
        );
        assert!(
            zoomed_layout.scale_metrics.chrome_bar_height_px
                > initial_layout.scale_metrics.chrome_bar_height_px
        );
        assert_eq!(zoomed_layout.min_touch_target_px, 64);
        assert_eq!(
            zoomed_layout.scale_metrics.min_touch_target_physical_px,
            128
        );

        let zoomed_engine = app.engine_viewport_metrics();
        assert_eq!(zoomed_engine, LayoutViewport::new(1440, 900, 2.0, 2.0));

        let som_2x = app.web_engine().capture_set_of_mark(1440, 900);
        assert_eq!(som_2x.items.len(), 1);
        assert!(
            som_2x.items[0].bounds.height > button_height_1x,
            "200% font_scale must enlarge interactive button height ({} -> {})",
            button_height_1x,
            som_2x.items[0].bounds.height
        );
    }

    #[test]
    fn handle_viewport_resize_scales_physical_touch_targets_and_engine_across_profiles() {
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1440, 900, 1.0),
        );

        // Desktop at 1x, 2x, 3x
        assert_eq!(app.layout().mode, LayoutMode::DesktopMultiPane);
        assert_eq!(app.layout().min_touch_target_px, 32);
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 32);

        app.handle_viewport_resize(
            ViewportSize::new(1440, 900, 2.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(app.layout().mode, LayoutMode::DesktopMultiPane);
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 64);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(1440, 900, 2.0, 1.0)
        );

        app.handle_viewport_resize(
            ViewportSize::new(1440, 900, 3.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 96);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(1440, 900, 3.0, 1.0)
        );

        // Tablet at 2x and 3x
        app.handle_viewport_resize(
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(app.layout().mode, LayoutMode::TabletSplitView);
        assert_eq!(app.layout().min_touch_target_px, 44);
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 88);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(820, 1180, 2.0, 1.0)
        );

        app.handle_viewport_resize(
            ViewportSize::new(820, 1180, 3.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 132);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(820, 1180, 3.0, 1.0)
        );

        // Phone at 2x and 3x
        app.handle_viewport_resize(
            ViewportSize::new(390, 844, 2.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(app.layout().mode, LayoutMode::PhoneCompactSinglePane);
        assert_eq!(app.layout().min_touch_target_px, 48);
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 96);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(390, 844, 2.0, 1.0)
        );

        app.handle_viewport_resize(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 144);
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(390, 844, 3.0, 1.0)
        );

        // External PureRustWebEngine synchronization helper matches active metrics.
        let mut external_engine = PureRustWebEngine::new();
        app.sync_web_engine_metrics(&mut external_engine);
        assert_eq!(
            external_engine.viewport_metrics(),
            app.engine_viewport_metrics()
        );
    }
}
