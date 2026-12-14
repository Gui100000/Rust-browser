//! Unified library entrypoint for `Gui100000/Rust-browser`.
//!
//! Exposes [`BrowserApp`] as a clean library boundary so desktop binaries (`src/main.rs`)
//! and mobile host shells (Android/iOS) can embed the same Headless + GUI hybrid runtime.

use agent_mcp::SharedStateOrchestrator;
use browser_core::{
    BrowserConfig, ControlMode, CoreError, DefaultTaintFirewall, ExecutionMode,
    InMemoryTabManager, TabId, TabManager, ViewportSize,
};
use browser_migrator::{JsonPortableMigrator, PortableMigrationBundle, PortableMigrator};
use browser_ui::{HeadlessUiShell, LayoutMode, SafeAreaInsets, UiShell};
use file_normalizer::{DocumentNormalizer, NormalizationInput, NormalizedBundle, PlainTextNormalizer};
use media_describer::{MediaDescriber, MediaMetadata, MetadataFallbackDescriber};
use serde::{Deserialize, Serialize};
use web_engine::MockWebEngine;

/// Host embedding target for [`BrowserApp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppHostTarget {
    Desktop,
    Android,
    Ios,
}

/// Summary snapshot of the running [`BrowserApp`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStatusSummary {
    pub host_target: AppHostTarget,
    pub execution_mode: ExecutionMode,
    pub layout_mode: LayoutMode,
    pub active_tab_count: usize,
    pub desktop_profiles_enabled: bool,
    pub handoff_badge: String,
}

/// Unified hybrid browser application supporting Headless <-> GUI hot-swap and cross-device embedding.
pub struct BrowserApp {
    host_target: AppHostTarget,
    config: BrowserConfig,
    tabs: InMemoryTabManager,
    orchestrator: SharedStateOrchestrator<MockWebEngine>,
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
        tabs.create_tab(initial_url)
            .expect("validated initial homepage or about:blank should open");

        let taint_firewall = DefaultTaintFirewall::new(config.privacy.strict_taint_firewall);
        let orchestrator = SharedStateOrchestrator::with_policies(
            MockWebEngine::new(),
            initial_control_mode,
            taint_firewall,
            config.navigation.clone(),
        );
        let ui = HeadlessUiShell::new(viewport, orchestrator.handoff().state());

        Self {
            host_target,
            config,
            tabs,
            orchestrator,
            ui,
            taint_firewall,
            normalizer: PlainTextNormalizer,
            migrator: JsonPortableMigrator,
            media_describer: MetadataFallbackDescriber,
        }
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

    /// Updates viewport dimensions and safe-area insets (e.g., window resize or mobile orientation change).
    pub fn handle_viewport_resize(&mut self, viewport: ViewportSize, safe_area: SafeAreaInsets) {
        self.ui.update_viewport(viewport, safe_area);
    }

    /// Opens a new tab in the shared session manager after validating `url` against the
    /// configured [`browser_core::NavigationPolicy`].
    pub fn open_tab(&mut self, url: impl Into<String>) -> Result<TabId, CoreError> {
        self.tabs.create_tab(url)
    }

    /// Closes a tab by ID.
    pub fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.close_tab(id)
    }

    /// Normalizes a text/Markdown document through the workspace `file-normalizer` boundary.
    pub fn normalize_document(
        &self,
        input: &NormalizationInput,
    ) -> Result<NormalizedBundle, file_normalizer::NormalizerError> {
        self.normalizer.normalize(input)
    }

    /// Exports a portable migration bundle safe for all targets (Desktop, Android, iOS).
    pub fn export_portable_bundle(
        &self,
        bundle: &PortableMigrationBundle,
    ) -> Result<String, browser_migrator::MigrationError> {
        self.migrator.export_bundle(bundle)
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
        }
    }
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
}
