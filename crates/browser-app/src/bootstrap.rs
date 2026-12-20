//! Application construction, configuration builders, and read-only subsystem accessors for
//! [`BrowserApp`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_mcp::SharedStateOrchestrator;
#[cfg(any(feature = "desktop-profiles", feature = "persistence"))]
use browser_core::CoreError;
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
    DeviceFormFactor, PolicyCheckingTerminalBackend, TabId, TerminalApprovalToken,
    TerminalCommandRequest, TerminalCommandResult,
};
use browser_migrator::JsonPortableMigrator;
use browser_ui::{
    GraphicsStackProfile, HeadlessUiShell, HostBridgeState, ResponsiveLayout, SafeAreaInsets,
    UiShell,
};
use file_normalizer::converter::BidirectionalFormatConverter;
use file_normalizer::{FileMetadataInspector, PostCaptureMediaEditor, UniversalNormalizer};
use media_describer::{MediaDescriber, MediaMetadata, MetadataFallbackDescriber};
use std::collections::BTreeMap;
use web_engine::{
    CookieJar, EngineNavigationPolicy, HttpFetcher, MediaQueryContext, PreferredColorScheme,
    PreferredContrast, PreferredReducedMotion, PureRustWebEngine,
};

/// Default startup homepage URL used for fresh online desktop launches when no explicit
/// `default_homepage` is configured in `config.toml` and `--offline` is not set.
pub const DEFAULT_DESKTOP_STARTUP_URL: &str = "https://www.google.com";

/// Translates a [`browser_core::NavigationPolicy`] into the decoupled
/// [`EngineNavigationPolicy`] enforced by [`PureRustWebEngine`] and
/// [`web_engine::PureRustHttpFetcher`].
#[must_use]
pub(crate) fn to_engine_navigation_policy(
    policy: &browser_core::NavigationPolicy,
) -> EngineNavigationPolicy {
    EngineNavigationPolicy {
        allowed_schemes: policy.allowed_schemes.clone(),
        allow_about_blank: policy.allow_about_blank,
        block_private_networks: policy.block_private_networks,
        block_https_downgrades: policy.block_https_downgrades,
        https_only: false,
        allowed_file_roots: policy.allowed_file_roots.clone(),
    }
}

/// Resolves the default desktop JS worker executable from `std::env::current_exe()` when
/// running as the `browser-app` binary, returning `None` inside non-worker library test harnesses
/// so [`web_engine::SubprocessJsRuntime::new_or_fallback`] cleanly selects the hardened in-process
/// fallback runtime.
#[cfg(feature = "js")]
fn resolve_default_desktop_js_worker_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    if stem.eq_ignore_ascii_case("browser-app") && exe.is_file() {
        Some(exe)
    } else {
        None
    }
}

/// Builds a configured [`PureRustWebEngine`] from the active [`AppHostTarget`], [`BrowserConfig`],
/// responsive layout metrics, [`MediaQueryContext`] user preferences, optional [`HttpFetcher`],
/// and optional desktop JS worker executable override.
///
/// Centralizing engine construction here keeps startup ([`BrowserApp::new`]), worker executable
/// overrides ([`BrowserApp::with_js_worker_executable`]), and browsing-data erasure
/// ([`BrowserApp::clear_browsing_data`]) aligned on adblock policy, [`EngineNavigationPolicy`],
/// desktop process-isolated JavaScript execution, viewport/font metrics, WCAG 2.2 media
/// preferences, and live network transport without emitting duplicate compliance audit records.
#[must_use]
pub(crate) fn build_web_engine(
    host_target: AppHostTarget,
    config: &BrowserConfig,
    layout: &ResponsiveLayout,
    media_preferences: &MediaQueryContext,
    http_fetcher: Option<&Arc<dyn HttpFetcher>>,
    js_worker_executable: Option<&Path>,
) -> PureRustWebEngine {
    let mut engine = PureRustWebEngine::new()
        .with_adblock(config.privacy.adblock_enabled)
        .with_navigation_policy(to_engine_navigation_policy(&config.navigation));

    #[cfg(feature = "adblock")]
    {
        engine = engine.with_content_blocker(Box::new(
            web_engine::AdblockContentBlocker::shared_baseline(),
        ));
    }

    #[cfg(feature = "js")]
    if host_target == AppHostTarget::Desktop {
        let worker_exe = js_worker_executable
            .map(Path::to_path_buf)
            .or_else(resolve_default_desktop_js_worker_executable);
        engine = engine.with_js_runtime(web_engine::SubprocessJsRuntime::new_or_fallback(
            worker_exe,
            web_engine::JsExecutionLimits::default(),
        ));
    }
    #[cfg(not(feature = "js"))]
    let _ = (host_target, js_worker_executable);

    engine.set_viewport_metrics(
        layout.viewport.width,
        layout.viewport.height,
        layout.scale_metrics.scale_factor,
        layout.scale_metrics.font_scale,
    );
    engine.set_media_preferences(
        media_preferences.prefers_color_scheme,
        media_preferences.prefers_contrast,
        media_preferences.prefers_reduced_motion,
    );
    if let Some(fetcher) = http_fetcher {
        let boxed: Box<dyn HttpFetcher> = Box::new(Arc::clone(fetcher));
        engine.set_http_fetcher(Some(boxed));
    }
    engine
}

#[cfg(feature = "desktop-profiles")]
use crate::privacy_migration::load_skills_from_dir_into;
use crate::tab_manager::BrowserTabManager;
#[cfg(feature = "desktop-profiles")]
use crate::terminal_runner::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
use crate::tls_policy::{
    ExperimentalTlsOptIn, TlsBuildChannel, TlsGuardError, TlsProviderProfile,
    evaluate_live_tls_guard,
};
use crate::vault::ByokVaultBackend;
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
        let initial_layout = ResponsiveLayout::from_viewport_and_font_scale(
            viewport,
            SafeAreaInsets::default(),
            config.form_factor_override,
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
        let initial_color_scheme = if config.accessibility.theme_preference.resolves_to_dark(None) {
            PreferredColorScheme::Dark
        } else {
            PreferredColorScheme::Light
        };
        let initial_media_preferences = MediaQueryContext {
            prefers_color_scheme: initial_color_scheme,
            prefers_contrast: initial_contrast,
            prefers_reduced_motion: initial_reduced_motion,
            ..MediaQueryContext::default()
        };
        let engine = build_web_engine(
            host_target,
            &config,
            &initial_layout,
            &initial_media_preferences,
            None,
            None,
        );
        let mut orchestrator = SharedStateOrchestrator::with_policies_and_config(
            engine,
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
                        TrustLevel::UserDirect,
                    );
                }
            }
        }

        let mut ui =
            HeadlessUiShell::from_config(viewport, orchestrator.handoff().state(), &config);
        ui.set_adblock_available(cfg!(feature = "adblock"));
        ui.sync_tabs(&tabs.list_tabs());

        if let Some(record) = startup_audit {
            orchestrator.audit_sink().record(record);
        }

        let bookmarks = BookmarkStore::new().with_navigation_policy(config.navigation.clone());
        let browsing_history =
            BrowsingHistoryStore::new().with_navigation_policy(config.navigation.clone());
        let downloads = DownloadRegistry::new().with_navigation_policy(config.navigation.clone());

        let initial_layout = ui.layout();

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
            ByokVaultBackend::InMemory(ZeroizingMemoryVault::new()),
            DefaultTaintFirewall::new(config.privacy.strict_taint_firewall),
        ));
        orchestrator.set_byok_vault(
            Arc::clone(&byok_vault) as Arc<dyn browser_core::ByokCredentialVerifier>
        );
        orchestrator.set_session_id(Some(tabs.session_id().0.clone()));
        let translation_engine = orchestrator.translation_engine();

        let mut app = Self {
            host_target,
            config,
            config_path: None,
            js_worker_executable: None,
            tabs: BrowserTabManager::InMemory(tabs),
            bookmarks,
            browsing_history,
            downloads,
            #[cfg(feature = "persistence")]
            profile_store: None,
            #[cfg(feature = "persistence")]
            oauth_vault_cipher: None,
            orchestrator,
            ui,
            host_bridge,
            wasi_limits: WasiResourceLimits::default(),
            tls_provider_profile: TlsProviderProfile::PureRustOfflineDefault,
            tls_build_channel: TlsBuildChannel::current(),
            migrator: JsonPortableMigrator,
            media_describer: MetadataFallbackDescriber,
            oauth_cookie_vault: ZeroizingOAuthCookieVault::new(),
            cookie_jar: Arc::new(CookieJar::new()),
            byok_vault,
            os_keyring_vault_active: false,
            http_fetcher: None,
            pending_pre_auth: None,
            pending_terminal_approval: None,
            translation_engine,
            format_converter: BidirectionalFormatConverter::new(),
            post_capture_media_editor: PostCaptureMediaEditor::new(),
            file_metadata_inspector: FileMetadataInspector::new(),
            stored_media_captures: BTreeMap::new(),
            last_media_edit_result: None,
            inspectable_files: BTreeMap::new(),
            inspector_entry_seq: 0,
            capture_buffers: crate::media_and_metadata::CaptureBufferRegistry::default(),
            viewport_accessibility_fingerprint: None,
        };
        app.sync_active_tab_navigation_state();
        app.sync_active_tab_context_panel();
        app
    }

    /// Attaches the resolved `config.toml` filesystem path so runtime settings updates can be
    /// persisted atomically to disk via [`BrowserConfig::save_to_file`].
    #[must_use]
    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Returns the configured `config.toml` persistence path, if any.
    #[must_use]
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Configures an explicit `browser-app` worker executable path used for process-isolated
    /// desktop JavaScript execution and rebuilds the active [`PureRustWebEngine`] on
    /// [`AppHostTarget::Desktop`] when the `js` feature is enabled.
    ///
    /// On [`AppHostTarget::Android`], [`AppHostTarget::Ios`], or builds without the `js` feature,
    /// subprocess workers are never spawned.
    #[must_use]
    pub fn with_js_worker_executable(mut self, path: impl Into<PathBuf>) -> Self {
        self.js_worker_executable = Some(path.into());
        #[cfg(feature = "js")]
        if self.host_target == AppHostTarget::Desktop {
            let media_preferences = self.orchestrator.engine().media_query_context();
            let replacement = build_web_engine(
                self.host_target,
                &self.config,
                &self.ui.layout(),
                &media_preferences,
                self.http_fetcher.as_ref(),
                self.js_worker_executable.as_deref(),
            );
            let _ = self.orchestrator.replace_engine(replacement);
        }
        self
    }

    /// Returns the explicitly configured JS worker executable path override, if any.
    #[must_use]
    pub fn js_worker_executable(&self) -> Option<&Path> {
        self.js_worker_executable.as_deref()
    }

    /// Re-attaches the stored [`HttpFetcher`] (if any) to the active [`PureRustWebEngine`]
    /// without recording a duplicate compliance [`AuditRecord`].
    pub(crate) fn reattach_http_fetcher(&mut self) {
        if let Some(fetcher) = self.http_fetcher.as_ref() {
            let boxed: Box<dyn HttpFetcher> = Box::new(Arc::clone(fetcher));
            self.orchestrator.engine_mut().set_http_fetcher(Some(boxed));
        }
    }

    /// Attaches a custom or [`web_engine::PureRustHttpFetcher`] to the live
    /// [`PureRustWebEngine`] so network navigations fetch real HTTP/HTTPS documents instead of
    /// synthetic fallback shells, and emits a compliance [`AuditRecord`].
    pub fn with_http_fetcher(&mut self, fetcher: Arc<dyn HttpFetcher>) -> &mut Self {
        self.http_fetcher = Some(fetcher);
        self.reattach_http_fetcher();
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "attached HttpFetcher transport to PureRustWebEngine",
        ));
        self
    }

    /// Builds the live Pure-Rust [`web_engine::PureRustHttpFetcher`] configured with the
    /// active [`BrowserConfig::navigation`] policy and the shared [`CookieJar`].
    #[cfg(feature = "net")]
    #[must_use]
    pub(crate) fn build_live_http_fetcher(&self) -> web_engine::PureRustHttpFetcher {
        web_engine::PureRustHttpFetcher::new()
            .with_navigation_policy(to_engine_navigation_policy(&self.config.navigation))
            .with_cookie_jar(Arc::clone(&self.cookie_jar))
    }

    /// Attempts to activate experimental Pure-Rust TLS (`rustls-rustcrypto`) and attach
    /// [`web_engine::PureRustHttpFetcher`] after enforcing the ADR 0005 fail-closed runtime guard.
    ///
    /// Always emits a structured compliance [`AuditRecord`] to [`AuditSink`] for both allowed and
    /// denied activation requests. On denial, leaves [`Self::tls_provider_profile`] at
    /// [`TlsProviderProfile::PureRustOfflineDefault`] and keeps [`Self::has_http_fetcher`] `false`.
    ///
    /// # Errors
    /// Returns [`TlsGuardError`] when the requested profile is offline, non-Pure-Rust, missing
    /// explicit non-production opt-in, disallowed in production releases by
    /// [`TlsProviderProfile::is_production_release_allowed`], or compiled without `feature = "net"`.
    pub fn try_enable_experimental_pure_rust_tls(
        &mut self,
        opt_in: ExperimentalTlsOptIn,
    ) -> Result<TlsProviderProfile, TlsGuardError> {
        match evaluate_live_tls_guard(self.tls_build_channel, opt_in) {
            Ok(profile) => {
                #[cfg(feature = "net")]
                {
                    let fetcher: Arc<dyn HttpFetcher> = Arc::new(self.build_live_http_fetcher());
                    self.http_fetcher = Some(fetcher);
                    self.reattach_http_fetcher();
                    self.tls_provider_profile = profile;
                    self.orchestrator.audit_sink().record(AuditRecord::new(
                        ActorIdentity::Human,
                        TrustLevel::TrustedSystem,
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Allowed,
                        format!(
                            "enabled experimental Pure-Rust TLS and attached PureRustHttpFetcher (profile={}, channel={}, explicit_opt_in={}, production_release_allowed={})",
                            profile.provider_name(),
                            self.tls_build_channel.as_str(),
                            opt_in.explicit_non_production_opt_in,
                            profile.is_production_release_allowed(),
                        ),
                    ));
                    Ok(profile)
                }
                #[cfg(not(feature = "net"))]
                {
                    let _ = profile;
                    let err = TlsGuardError::NetFeatureDisabled;
                    self.record_denied_tls_activation(opt_in, &err);
                    Err(err)
                }
            }
            Err(err) => {
                self.record_denied_tls_activation(opt_in, &err);
                Err(err)
            }
        }
    }

    fn record_denied_tls_activation(&self, opt_in: ExperimentalTlsOptIn, err: &TlsGuardError) {
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: err.to_string(),
            },
            format!(
                "denied experimental TLS activation (requested_profile={}, channel={}, explicit_opt_in={}, production_release_allowed={})",
                opt_in.requested_profile.provider_name(),
                self.tls_build_channel.as_str(),
                opt_in.explicit_non_production_opt_in,
                opt_in.requested_profile.is_production_release_allowed(),
            ),
        ));
    }

    /// Builder wrapper around [`Self::try_enable_experimental_pure_rust_tls`] that enforces the
    /// ADR 0005 fail-closed runtime TLS guard before attaching a live
    /// [`web_engine::PureRustHttpFetcher`].
    ///
    /// # Errors
    /// Returns [`TlsGuardError`] if the ADR 0005 runtime guard rejects activation.
    pub fn with_live_http_fetcher(
        mut self,
        opt_in: ExperimentalTlsOptIn,
    ) -> Result<Self, TlsGuardError> {
        self.try_enable_experimental_pure_rust_tls(opt_in)?;
        Ok(self)
    }

    /// Detaches any configured [`HttpFetcher`] from [`PureRustWebEngine`], restoring offline
    /// fallback behavior and [`TlsProviderProfile::PureRustOfflineDefault`], and emits a
    /// compliance [`AuditRecord`].
    pub fn clear_http_fetcher(&mut self) {
        self.orchestrator.engine_mut().set_http_fetcher(None);
        self.http_fetcher = None;
        self.tls_provider_profile = TlsProviderProfile::PureRustOfflineDefault;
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

    /// Returns a shared handle to the application's RFC 6265 [`CookieJar`].
    #[must_use]
    pub fn cookie_jar(&self) -> Arc<CookieJar> {
        Arc::clone(&self.cookie_jar)
    }

    /// Configures a custom compliance [`AuditSink`] (for example, [`browser_core::InMemoryAuditSink`]
    /// with a custom capacity, `FileAuditSink` when `desktop-profiles` is enabled, or
    /// `RedbAuditSink` when `persistence` is enabled).
    #[must_use]
    pub fn with_audit_sink(mut self, audit_sink: Box<dyn AuditSink>) -> Self {
        self.orchestrator.set_audit_sink_boxed(audit_sink);
        self
    }

    /// Attaches an already-opened durable ACID [`browser_core::RedbTabManager`] to this
    /// application with the active [`browser_core::NavigationPolicy`], registers restored tabs in
    /// [`SharedStateOrchestrator`], closes any stale initial tabs (such as unpersisted `TabId(1)`)
    /// absent from the restored tab set, synchronizes the web engine to the restored active tab
    /// URL, and updates the UI shell.
    #[cfg(feature = "persistence")]
    #[must_use]
    pub fn with_attached_redb_tab_manager(mut self, manager: browser_core::RedbTabManager) -> Self {
        let manager = manager.with_navigation_policy(self.config.navigation.clone());
        let restored_tabs = manager.list_tabs();
        let active_tab = manager.active_tab().map(|tab| (tab.id, tab.url.clone()));
        let restored_ids: std::collections::BTreeSet<browser_core::TabId> =
            restored_tabs.iter().map(|tab| tab.id).collect();

        self.tabs = BrowserTabManager::Redb(manager);
        self.orchestrator
            .set_session_id(Some(self.tabs.session_id().0.clone()));
        for tab in &restored_tabs {
            self.orchestrator.register_tab(tab.id);
        }
        for existing in self.orchestrator.tab_targets_snapshot() {
            if !restored_ids.contains(&existing.tab_id) {
                let _ = self.orchestrator.close_tab(existing.tab_id);
            }
        }
        if let Some((active_id, active_url)) = active_tab {
            let _ = self.orchestrator.set_active_tab(active_id);
            if let Ok(final_url) = self.sync_engine_to_url_for_tab(Some(active_id), &active_url)
                && !final_url.is_empty()
                && final_url != active_url
            {
                let _ = self.tabs.update_tab_url(active_id, &final_url);
            }
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!(
                "attached durable RedbTabManager (restored_tabs={})",
                restored_tabs.len()
            ),
        ));
        self
    }

    /// Alias for [`Self::with_attached_redb_tab_manager`] that attaches an already-opened
    /// [`browser_core::RedbTabManager`] without dropping or reopening the database handle.
    #[cfg(feature = "persistence")]
    #[must_use]
    pub fn with_opened_redb_tab_manager(self, manager: browser_core::RedbTabManager) -> Self {
        self.with_attached_redb_tab_manager(manager)
    }

    /// Opens or creates a durable ACID [`browser_core::RedbTabManager`] at `path`, attaches it
    /// to this application with the active [`browser_core::NavigationPolicy`], registers any
    /// restored tabs in [`SharedStateOrchestrator`], closes stale initial tabs, and synchronizes
    /// the web engine and UI shell.
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening or validating the `redb` database path fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_tab_manager(
        self,
        path: impl AsRef<Path>,
        session_id: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let manager = browser_core::RedbTabManager::open(path, session_id)?;
        Ok(self.with_attached_redb_tab_manager(manager))
    }

    /// Opens or creates a durable ACID [`browser_core::RedbAuditSink`] at `path` and attaches it
    /// as the non-pausable compliance [`AuditSink`] on [`SharedStateOrchestrator`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening or validating the `redb` audit store path fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_audit_sink(mut self, path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let sink = browser_core::RedbAuditSink::open(path)?;
        self.orchestrator.set_audit_sink_boxed(Box::new(sink));
        Ok(self)
    }

    /// Attaches an already-opened durable ACID [`browser_core::RedbProfileStore`] (`profile.redb`),
    /// hydrating persisted bookmarks, browsing history, and downloads into the active stores and
    /// synchronizing UI drawers.
    ///
    /// # Errors
    /// Returns [`CoreError`] if reading the persisted profile snapshot fails.
    #[cfg(feature = "persistence")]
    pub fn with_attached_redb_profile_store(
        mut self,
        store: browser_core::RedbProfileStore,
    ) -> Result<Self, CoreError> {
        let store = Arc::new(store.with_navigation_policy(self.config.navigation.clone()));
        let snapshot = store.load_snapshot()?;
        self.bookmarks
            .hydrate_from_persisted(snapshot.bookmarks, snapshot.next_bookmark_id);
        self.browsing_history
            .hydrate_from_persisted(snapshot.history, snapshot.next_history_id);
        self.downloads
            .hydrate_from_persisted(snapshot.downloads, snapshot.next_download_id);
        crate::profile_vault::attach_governance_and_oauth_vault(&mut self, Arc::clone(&store))?;
        self.profile_store = Some(store);
        self.sync_browsing_drawers();
        Ok(self)
    }

    /// Opens or creates a durable ACID [`browser_core::RedbProfileStore`] (`profile.redb`) at
    /// `path`, hydrating persisted bookmarks, browsing history, and downloads.
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening, migrating, or reading `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_profile_store(self, path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let store = browser_core::RedbProfileStore::open(path)?;
        self.with_attached_redb_profile_store(store)
    }

    /// Bootstraps a [`BrowserApp`] backed by `profile_dir` (`config.toml`, `audit.redb`,
    /// `tabs.redb`, and `profile.redb`) using the shared target-agnostic profile bootstrap.
    ///
    /// # Errors
    /// Returns [`crate::ProfileBootstrapError`] if `profile_dir` fails validation, `config.toml`
    /// cannot be loaded or migrated, or a required persistent store fails to open, preserving any
    /// earlier pre-migration backups created before the failure.
    pub fn open_with_profile(
        host_target: AppHostTarget,
        profile_dir: impl AsRef<Path>,
        viewport: ViewportSize,
        options: &crate::ProfileBootstrapOptions,
    ) -> Result<(Self, crate::ProfileBootstrapReport), crate::ProfileBootstrapError> {
        crate::profile_init::open_with_profile(host_target, profile_dir.as_ref(), viewport, options)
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

    /// Configures the [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard
    /// (defaults to [`TlsBuildChannel::current`]).
    #[must_use]
    pub const fn with_tls_build_channel(mut self, channel: TlsBuildChannel) -> Self {
        self.tls_build_channel = channel;
        self
    }

    /// Updates the [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard.
    pub fn set_tls_build_channel(&mut self, channel: TlsBuildChannel) {
        self.tls_build_channel = channel;
    }

    /// Returns the active [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard.
    #[must_use]
    pub const fn tls_build_channel(&self) -> TlsBuildChannel {
        self.tls_build_channel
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

    /// Returns a shared reference to the [`BrowserTabManager`] (`InMemoryTabManager` by default,
    /// or `browser_core::RedbTabManager` when attached under `persistence`).
    #[must_use]
    pub const fn tabs(&self) -> &BrowserTabManager {
        &self.tabs
    }

    /// Returns a mutable reference to the [`BrowserTabManager`] (`InMemoryTabManager` by default,
    /// or `browser_core::RedbTabManager` when attached under `persistence`).
    pub fn tabs_mut(&mut self) -> &mut BrowserTabManager {
        &mut self.tabs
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
