//! Application construction, configuration builders, and read-only subsystem accessors for
//! [`BrowserApp`].

mod accessors;
mod engine;
mod persistence;
mod transport;

use std::collections::BTreeMap;
#[cfg(feature = "desktop-profiles")]
use std::path::Path;
use std::sync::Arc;

use agent_mcp::SharedStateOrchestrator;
use browser_core::authorization::ZeroizingOAuthCookieVault;
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, BookmarkStore, BrowserConfig,
    BrowsingHistoryStore, ControlMode, DefaultTaintFirewall, DisabledTerminalBackend,
    DownloadRegistry, ExecutionMode, InMemoryHookBus, InMemoryTabManager, SandboxExecutionPolicy,
    TabManager, TaintGuardedVault, TrustLevel, ViewportSize, WasiResourceLimits,
    ZeroizingMemoryVault, register_builtin_modern_web_guidance,
};
#[cfg(feature = "desktop-profiles")]
use browser_core::{
    CoreError, DeviceFormFactor, PolicyCheckingTerminalBackend, TabId, TerminalApprovalToken,
    TerminalBackend, TerminalCommandRequest, TerminalCommandResult,
};
use browser_migrator::JsonPortableMigrator;
use browser_ui::{
    GraphicsStackProfile, HeadlessUiShell, HostBridgeState, ResponsiveLayout, SafeAreaInsets,
    UiShell,
};
use file_normalizer::converter::BidirectionalFormatConverter;
use file_normalizer::{FileMetadataInspector, PostCaptureMediaEditor, UniversalNormalizer};
use media_describer::MetadataFallbackDescriber;
use web_engine::{
    CookieJar, MediaQueryContext, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    SharedPrivacySignals,
};

#[cfg(feature = "desktop-profiles")]
use crate::privacy_migration::load_skills_from_dir_into;
use crate::tab_manager::BrowserTabManager;
use crate::tls_policy::{TlsBuildChannel, TlsProviderProfile};
use crate::vault::ByokVaultBackend;
use crate::{AppHostTarget, BrowserApp};

pub(crate) use engine::{HttpRightsOriginFetcher, build_web_engine, to_engine_navigation_policy};

/// Default startup homepage URL for fresh online desktop launches without `--offline`.
pub const DEFAULT_DESKTOP_STARTUP_URL: &str = "https://www.google.com";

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
        let privacy_signals = SharedPrivacySignals::new(
            config.privacy.global_privacy_control,
            config.privacy.send_do_not_track,
        );
        let engine = build_web_engine(
            host_target,
            &config,
            &initial_layout,
            &initial_media_preferences,
            None,
            None,
            &privacy_signals,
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
            media_describer: Arc::new(MetadataFallbackDescriber),
            oauth_cookie_vault: ZeroizingOAuthCookieVault::new(),
            cookie_jar: Arc::new(CookieJar::new()),
            privacy_signals,
            byok_vault,
            find_in_page_state: crate::find_in_page::FindInPageSessionState::default(),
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
}
