//! Application construction, configuration builders, and read-only subsystem accessors for
//! [`BrowserApp`].

#[cfg(feature = "desktop-profiles")]
use std::path::Path;
use std::sync::Arc;

use agent_mcp::SharedStateOrchestrator;
use browser_core::authorization::ZeroizingOAuthCookieVault;
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, BookmarkStore,
    BrowserConfig, BrowsingHistoryStore, ControlMode, DefaultTaintFirewall,
    DisabledTerminalBackend, DownloadRegistry, ExecutionMode, InMemoryHookBus, InMemoryTabManager,
    RightsPolicyEvaluator, SandboxExecutionPolicy, TabManager, TaintFirewall, TaintGuardedVault,
    TerminalBackend, TrustLevel, VaultConfig, ViewportSize, WasiResourceLimits, WasiSandbox,
    ZeroizingMemoryVault, register_builtin_modern_web_guidance,
};
#[cfg(feature = "desktop-profiles")]
use browser_core::{
    CoreError, DeviceFormFactor, PolicyCheckingTerminalBackend, TabId, TerminalApprovalToken,
    TerminalCommandRequest, TerminalCommandResult,
};
use browser_migrator::JsonPortableMigrator;
use browser_ui::{GraphicsStackProfile, HeadlessUiShell, HostBridgeState, UiShell};
use file_normalizer::converter::BidirectionalFormatConverter;
use file_normalizer::{FileMetadataInspector, PostCaptureMediaEditor, UniversalNormalizer};
use media_describer::{MediaDescriber, MediaMetadata, MetadataFallbackDescriber};
use std::collections::{BTreeMap, BTreeSet};
use web_engine::translation::{AgentTranslationOverride, WebPageTranslationEngine};
use web_engine::{
    HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, PreferredColorScheme,
    PreferredContrast, PreferredReducedMotion, PureRustWebEngine,
};

struct ArcHttpFetcher(Arc<dyn HttpFetcher>);

impl HttpFetcher for ArcHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.0.fetch(request)
    }
}

#[cfg(feature = "desktop-profiles")]
use crate::privacy_migration::load_skills_from_dir_into;
#[cfg(feature = "desktop-profiles")]
use crate::terminal_runner::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
use crate::tls_policy::TlsProviderProfile;
use crate::{AppHostTarget, AppStatusSummary, BrowserApp};

/// Deterministic zero-I/O desktop reference [`TerminalBackend`] used by default on
/// [`AppHostTarget::Desktop`] when the `desktop-profiles` feature is enabled.
///
/// Always verifies the non-forgeable [`TerminalApprovalToken`] before returning a bounded
/// exit-0 result without spawning arbitrary host OS processes.
#[cfg(feature = "desktop-profiles")]
#[derive(Debug, Default, Clone, Copy)]
struct NoopDesktopTerminalBackend;

#[cfg(feature = "desktop-profiles")]
impl TerminalBackend for NoopDesktopTerminalBackend {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(tab_id, request)?;
        Ok(TerminalCommandResult::with_bounded_output(
            String::new(),
            String::new(),
            0,
            request.max_output_bytes,
        ))
    }
}

impl BrowserApp {
    /// Instantiates a new [`BrowserApp`] for the specified host target, config, and initial viewport.
    #[must_use]
    pub fn new(host_target: AppHostTarget, config: BrowserConfig, viewport: ViewportSize) -> Self {
        let initial_control_mode = match config.execution_mode {
            ExecutionMode::Headless => ControlMode::HeadlessGrounding,
            ExecutionMode::Gui => ControlMode::HumanGui,
        };
        let mut tabs = InMemoryTabManager::new("default-session")
            .with_navigation_policy(config.navigation.clone());
        let mut startup_audit: Option<AuditRecord> = None;
        let initial_tab_id = match config.navigation.validate_url(&config.default_homepage) {
            Ok(validated) => match tabs.create_tab(validated.into_inner()) {
                Ok(tab_id) => Some(tab_id),
                Err(err) => {
                    startup_audit = Some(AuditRecord::new(
                        ActorIdentity::Human,
                        TrustLevel::TrustedSystem,
                        AuditEventKind::Navigation,
                        AuditOutcome::Denied {
                            reason: err.to_string(),
                        },
                        "startup left without initial tab because initial homepage tab creation failed",
                    ));
                    None
                }
            },
            Err(homepage_err) => match tabs.create_tab("about:blank") {
                Ok(tab_id) => Some(tab_id),
                Err(fallback_err) => {
                    startup_audit = Some(AuditRecord::new(
                        ActorIdentity::Human,
                        TrustLevel::TrustedSystem,
                        AuditEventKind::Navigation,
                        AuditOutcome::Denied {
                            reason: format!(
                                "initial homepage rejected ({homepage_err}); about:blank fallback disabled by policy ({fallback_err})"
                            ),
                        },
                        "startup left without initial tab because homepage and about:blank fallback were rejected by navigation policy",
                    ));
                    None
                }
            },
        };

        let taint_firewall = DefaultTaintFirewall::new(config.privacy.strict_taint_firewall);
        let hook_bus = InMemoryHookBus::with_enabled(config.agent.hooks_enabled);
        let mut orchestrator = SharedStateOrchestrator::with_policies_and_config(
            PureRustWebEngine::new(),
            initial_control_mode,
            taint_firewall,
            config.navigation.clone(),
            config.agent.clone(),
        )
        .with_hook_bus(hook_bus)
        .with_skills_enabled(config.agent.skills_enabled)
        .with_normalizer(UniversalNormalizer::new());
        if let Some(tab_id) = initial_tab_id {
            orchestrator.register_tab(tab_id);
            let _ = orchestrator.set_active_tab(tab_id);
        }

        if config.agent.skills_enabled {
            let _ = register_builtin_modern_web_guidance(orchestrator.skill_registry_mut());

            #[cfg(feature = "desktop-profiles")]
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

        let mut ui =
            HeadlessUiShell::from_config(viewport, orchestrator.handoff().state(), &config);
        ui.sync_tabs(&tabs.list_tabs());

        if let Some(record) = startup_audit {
            orchestrator.audit_sink().record(record);
        }

        let bookmarks = BookmarkStore::new().with_navigation_policy(config.navigation.clone());
        let browsing_history =
            BrowsingHistoryStore::new().with_navigation_policy(config.navigation.clone());
        let downloads = DownloadRegistry::new().with_navigation_policy(config.navigation.clone());

        let initial_layout = ui.layout();
        orchestrator.engine_mut().set_viewport_metrics(
            initial_layout.viewport.width,
            initial_layout.viewport.height,
            initial_layout.scale_metrics.scale_factor,
            config.accessibility.clamped_font_scale(),
        );
        let initial_contrast = if config.accessibility.high_contrast_mode {
            PreferredContrast::More
        } else {
            PreferredContrast::NoPreference
        };
        let initial_reduced_motion = if config.accessibility.prefers_reduced_motion {
            PreferredReducedMotion::Reduce
        } else {
            PreferredReducedMotion::NoPreference
        };
        orchestrator.engine_mut().set_media_preferences(
            PreferredColorScheme::default(),
            initial_contrast,
            initial_reduced_motion,
        );

        let desktop_terminal_enabled =
            cfg!(feature = "desktop-profiles") && host_target == AppHostTarget::Desktop;
        let sandbox_policy = SandboxExecutionPolicy::new(config.privacy.strict_taint_firewall)
            .with_desktop_terminal(desktop_terminal_enabled);
        orchestrator.set_device_form_factor(initial_layout.form_factor);
        orchestrator.set_sandbox_policy(sandbox_policy);
        orchestrator.set_wasi_sandbox_boxed(agent_mcp::default_wasi_sandbox());

        #[cfg(feature = "desktop-profiles")]
        if host_target == AppHostTarget::Desktop {
            orchestrator.set_terminal_backend(PolicyCheckingTerminalBackend::new(
                DeviceFormFactor::Desktop,
                sandbox_policy,
                NoopDesktopTerminalBackend,
            ));
        } else {
            orchestrator.set_terminal_backend(DisabledTerminalBackend);
        }
        #[cfg(not(feature = "desktop-profiles"))]
        orchestrator.set_terminal_backend(DisabledTerminalBackend);

        let preferred_stack = match host_target {
            AppHostTarget::Desktop => GraphicsStackProfile::UnifiedWgpu30Egui,
            AppHostTarget::Android | AppHostTarget::Ios => GraphicsStackProfile::MobileNativeHost,
        };
        let mut host_bridge = HostBridgeState::new(preferred_stack);
        if config.execution_mode == ExecutionMode::Gui {
            let _ =
                host_bridge.request_mode_transition(ExecutionMode::Gui, initial_layout.viewport);
        }

        let byok_vault = Arc::new(TaintGuardedVault::new(
            ZeroizingMemoryVault::new(),
            DefaultTaintFirewall::new(config.privacy.strict_taint_firewall),
        ));

        let mut app = Self {
            host_target,
            config,
            tabs,
            bookmarks,
            browsing_history,
            downloads,
            orchestrator,
            ui,
            host_bridge,
            wasi_limits: WasiResourceLimits::default(),
            tls_provider_profile: TlsProviderProfile::PureRustOfflineDefault,
            migrator: JsonPortableMigrator,
            media_describer: MetadataFallbackDescriber,
            oauth_cookie_vault: ZeroizingOAuthCookieVault::new(),
            byok_vault,
            http_fetcher: None,
            pending_pre_auth: None,
            pending_terminal_approval: None,
            translation_engine: WebPageTranslationEngine::with_default_dictionary(),
            format_converter: BidirectionalFormatConverter::new(),
            post_capture_media_editor: PostCaptureMediaEditor::new(),
            file_metadata_inspector: FileMetadataInspector::new(),
            stored_media_captures: BTreeMap::new(),
            last_media_edit_result: None,
            inspectable_files: BTreeMap::new(),
            active_agent_translation_override: AgentTranslationOverride::DefaultEnglish,
            manually_banned_chat_participants: BTreeMap::new(),
            silenced_chat_participants: BTreeSet::new(),
            inspector_entry_seq: 0,
            capture_buffers: crate::media_and_metadata::CaptureBufferRegistry::default(),
        };
        app.sync_active_tab_navigation_state();
        app.sync_active_tab_context_panel();
        app
    }

    /// Attaches a custom or [`web_engine::PureRustHttpFetcher`] to the live
    /// [`PureRustWebEngine`] so network navigations fetch real HTTP/HTTPS documents instead of
    /// synthetic fallback shells, and emits a compliance [`AuditRecord`].
    pub fn with_http_fetcher(&mut self, fetcher: Arc<dyn HttpFetcher>) -> &mut Self {
        let boxed: Box<dyn HttpFetcher> = Box::new(ArcHttpFetcher(Arc::clone(&fetcher)));
        self.orchestrator.engine_mut().set_http_fetcher(Some(boxed));
        self.http_fetcher = Some(fetcher);
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "attached HttpFetcher transport to PureRustWebEngine",
        ));
        self
    }

    /// Detaches any configured [`HttpFetcher`] from [`PureRustWebEngine`], restoring offline
    /// fallback behavior, and emits a compliance [`AuditRecord`].
    pub fn clear_http_fetcher(&mut self) {
        self.orchestrator.engine_mut().set_http_fetcher(None);
        self.http_fetcher = None;
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "detached HttpFetcher transport from PureRustWebEngine (offline mode)",
        ));
    }

    /// Returns `true` when an [`HttpFetcher`] is currently attached to [`PureRustWebEngine`].
    #[must_use]
    pub fn has_http_fetcher(&self) -> bool {
        self.orchestrator.engine().has_http_fetcher()
    }

    /// Returns a cloned handle to the configured [`HttpFetcher`], if any.
    #[must_use]
    pub fn http_fetcher(&self) -> Option<Arc<dyn HttpFetcher>> {
        self.http_fetcher.as_ref().map(Arc::clone)
    }

    /// Configures a custom compliance [`AuditSink`] (for example, [`browser_core::InMemoryAuditSink`]
    /// with a custom capacity or `FileAuditSink` when the `desktop-profiles` feature is enabled).
    #[must_use]
    pub fn with_audit_sink(mut self, audit_sink: Box<dyn AuditSink>) -> Self {
        self.orchestrator.set_audit_sink_boxed(audit_sink);
        self
    }

    /// Configures a custom Pure-Rust [`WasiSandbox`] backend (defaulting to
    /// [`agent_mcp::default_wasi_sandbox`], which selects `WasmiWasiSandbox` when the
    /// `wasmi` feature is enabled or fail-closed [`agent_mcp::UnavailableWasiSandbox`]
    /// otherwise).
    #[must_use]
    pub fn with_wasi_sandbox(mut self, wasi_sandbox: Box<dyn WasiSandbox>) -> Self {
        self.orchestrator.set_wasi_sandbox_boxed(wasi_sandbox);
        self
    }

    /// Configures the [`WasiResourceLimits`] enforced for [`Self::run_wasi_tool`].
    #[must_use]
    pub fn with_wasi_limits(mut self, limits: WasiResourceLimits) -> Self {
        self.wasi_limits = limits;
        self
    }

    /// Configures a custom [`TerminalBackend`] implementation (defaulting to
    /// `PolicyCheckingTerminalBackend` on Desktop with `desktop-profiles` enabled, or
    /// [`DisabledTerminalBackend`] on Android/iOS and `--no-default-features` builds).
    ///
    /// Note that [`Self::run_terminal_command`] and [`Self::request_terminal_approval`] still
    /// unconditionally enforce host target, feature gate, form factor, taint, and human
    /// approval invariants before delegating to the backend.
    #[must_use]
    pub fn with_terminal_backend(mut self, terminal_backend: Box<dyn TerminalBackend>) -> Self {
        self.orchestrator
            .set_terminal_backend_boxed(terminal_backend);
        self
    }

    /// Attaches a concrete [`DesktopOsTerminalRunner`] configured with `runner_config` as the
    /// active [`TerminalBackend`] for a [`AppHostTarget::Desktop`] application.
    ///
    /// Existing headless/mock tests continue to use the zero-I/O desktop backend unless callers
    /// explicitly opt into real OS process execution via this helper. Non-desktop host targets
    /// ([`AppHostTarget::Android`] and [`AppHostTarget::Ios`]) fail closed with
    /// [`CoreError::TaintBlocked`].
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `self.host_target` is not
    /// [`AppHostTarget::Desktop`], or [`CoreError::ConfigError`] if `runner_config` fails
    /// validation.
    #[cfg(feature = "desktop-profiles")]
    pub fn with_desktop_os_terminal_runner(
        mut self,
        runner_config: DesktopTerminalRunnerConfig,
    ) -> Result<Self, CoreError> {
        if self.host_target != AppHostTarget::Desktop {
            return Err(CoreError::TaintBlocked(
                "DesktopOsTerminalRunner is only available on AppHostTarget::Desktop; use WasiSandbox instead"
                    .to_owned(),
            ));
        }
        let runner = DesktopOsTerminalRunner::new(runner_config)?;
        self.orchestrator
            .set_terminal_backend_boxed(Box::new(runner));
        Ok(self)
    }

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata on the unified
    /// [`SharedStateOrchestrator`].
    #[must_use]
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.orchestrator.set_vault_config(vault_config);
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime on the unified
    /// [`SharedStateOrchestrator`].
    pub fn set_vault_config(&mut self, vault_config: VaultConfig) {
        self.orchestrator.set_vault_config(vault_config);
    }

    /// Returns a shared reference to the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub const fn vault_config(&self) -> &VaultConfig {
        self.orchestrator.vault_config()
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] on the unified
    /// [`SharedStateOrchestrator`].
    #[must_use]
    pub fn with_rights_evaluator(mut self, evaluator: RightsPolicyEvaluator) -> Self {
        self.orchestrator.set_rights_evaluator(evaluator);
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime on the unified
    /// [`SharedStateOrchestrator`].
    pub fn set_rights_evaluator(&mut self, evaluator: RightsPolicyEvaluator) {
        self.orchestrator.set_rights_evaluator(evaluator);
    }

    /// Returns a shared reference to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub fn rights_evaluator(&self) -> &RightsPolicyEvaluator {
        self.orchestrator.rights_evaluator()
    }

    /// Overrides the reported [`TlsProviderProfile`] for policy inspection and testing
    /// (defaults to [`TlsProviderProfile::PureRustOfflineDefault`]).
    #[must_use]
    pub const fn with_tls_provider_profile(mut self, profile: TlsProviderProfile) -> Self {
        self.tls_provider_profile = profile;
        self
    }

    /// Returns the configured [`WasiResourceLimits`] applied to [`Self::run_wasi_tool`].
    #[must_use]
    pub const fn wasi_limits(&self) -> &WasiResourceLimits {
        &self.wasi_limits
    }

    /// Returns the active Pure-Rust [`TlsProviderProfile`] (defaults to
    /// [`TlsProviderProfile::PureRustOfflineDefault`]).
    #[must_use]
    pub const fn tls_provider_profile(&self) -> TlsProviderProfile {
        self.tls_provider_profile
    }

    /// Returns a human- and log-readable diagnostic describing the active TLS crypto provider
    /// policy, Pure-Rust compliance, post-quantum `X25519MLKEM768` support, and `deny.toml`
    /// ban alignment.
    #[must_use]
    pub fn tls_policy_diagnostic(&self) -> String {
        self.tls_provider_profile.diagnostic()
    }

    /// Returns the active [`SandboxExecutionPolicy`] derived from [`BrowserConfig`],
    /// [`AppHostTarget`], and the compile-time `desktop-profiles` feature flag.
    #[must_use]
    pub const fn sandbox_execution_policy(&self) -> SandboxExecutionPolicy {
        let desktop_terminal_enabled = cfg!(feature = "desktop-profiles")
            && matches!(self.host_target, AppHostTarget::Desktop);
        SandboxExecutionPolicy::new(self.config.privacy.strict_taint_firewall)
            .with_desktop_terminal(desktop_terminal_enabled)
    }

    /// Returns a shared reference to the configured compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.orchestrator.audit_sink()
    }

    /// Returns a shared reference to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> &dyn WasiSandbox {
        self.orchestrator.wasi_sandbox()
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.orchestrator.terminal_backend()
    }

    /// Returns a shared reference to the active [`BrowserConfig`].
    #[must_use]
    pub const fn config(&self) -> &BrowserConfig {
        &self.config
    }

    /// Returns a shared reference to the wired [`SharedStateOrchestrator`].
    #[must_use]
    pub const fn orchestrator(&self) -> &SharedStateOrchestrator<PureRustWebEngine> {
        &self.orchestrator
    }

    /// Returns a mutable reference to the wired [`SharedStateOrchestrator`].
    pub fn orchestrator_mut(&mut self) -> &mut SharedStateOrchestrator<PureRustWebEngine> {
        &mut self.orchestrator
    }

    /// Returns a shared reference to the [`InMemoryTabManager`].
    #[must_use]
    pub const fn tabs(&self) -> &InMemoryTabManager {
        &self.tabs
    }

    /// Exposes the taint firewall for policy evaluation.
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.orchestrator.taint_firewall()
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
    ) -> media_describer::BoxFuture<
        'a,
        Result<media_describer::MediaDescription, media_describer::MediaError>,
    > {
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
