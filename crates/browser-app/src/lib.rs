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

mod accessibility_bridge;
mod action_log;
mod ai_inspector;
#[cfg(feature = "desktop-profiles")]
mod audit_file;
mod bootstrap;
mod browsing;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_background_nav;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
pub mod desktop_host;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_host_commands;
#[cfg(all(
    feature = "gui-wgpu",
    feature = "gpu-vello",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_host_gpu;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_host_sync;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_host_viewport;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
pub mod desktop_hotswap;
mod download_controls;
mod find_in_page;
mod handoff_ui;
mod handoff_workspace;
mod live_session;
mod live_session_reconcile;
mod live_transports;
mod mcp_stdio;
mod media_and_metadata;
mod media_describer_host;
mod media_editor;
mod metadata_inspector;
mod navigation;
mod omnibox_url;
mod pre_auth;
mod privacy_migration;
mod profile_init;
#[cfg(feature = "persistence")]
mod profile_vault;
mod sandbox_terminal;
mod subsystems;
mod tab_context;
mod tab_manager;
#[cfg(feature = "desktop-profiles")]
mod terminal_runner;
#[cfg(test)]
mod tests;
pub mod tls_policy;
mod ui_controls;
mod vault;
pub mod viewport_hit_test;
pub mod webauthn_host;
#[cfg(test)]
mod wiring_tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use agent_mcp::SharedStateOrchestrator;
use browser_core::authorization::ZeroizingOAuthCookieVault;
use browser_core::{
    BookmarkStore, BrowserConfig, BrowsingHistoryStore, DefaultTaintFirewall, DownloadRegistry,
    ExecutionMode, TaintGuardedVault, WasiResourceLimits,
};
use browser_migrator::JsonPortableMigrator;
use browser_ui::{HeadlessUiShell, HostBridgeState, LayoutMode};
use file_normalizer::converter::BidirectionalFormatConverter;
use file_normalizer::{FileMetadataInspector, PostCaptureMediaEditor};
use media_describer::MediaDescriber;
use pre_auth::PendingPreAuthRequest;
use sandbox_terminal::PendingTerminalApproval;
use serde::{Deserialize, Serialize};
use web_engine::translation::WebPageTranslationEngine;
use web_engine::{CookieJar, PureRustWebEngine};

pub use accessibility_bridge::{
    map_aria_role_to_viewport_role, project_semantic_graph_to_viewport_subtree,
    project_semantic_graph_to_viewport_subtree_with_scroll,
};
pub use action_log::ActionLogCommandOutcome;
pub use agent_mcp::{AgentError, TabContextInspection, decode_base64_bounded, encode_base64};
pub use ai_inspector::AiInspectorExecutionOutcome;
#[cfg(feature = "desktop-profiles")]
pub use audit_file::FileAuditSink;
pub use bootstrap::DEFAULT_DESKTOP_STARTUP_URL;
pub use browsing::normalize_cli_startup_url;
pub use file_normalizer::{
    ConversionRoute, CropRect, DeviceClass, FileMetadataReport, FocalAnchor, FpsAdjustment,
    MAX_CONVERSION_INPUT_BYTES, MediaEditRequest, MediaEditResult, MediaFormat, MediaMetadata,
    MediaProperties, MetadataInspectionConfig, ResampleFilter, ResizeMode, ResizeSpec,
    ZoomAdjustment,
};
pub use live_session::{BrowserAppSession, SessionWakeupReason};
pub use live_transports::{
    HeadlessWaitOutcome, LAUNCH_SECRET_ENV_VAR, LaunchSecretSource, LiveTransportError,
    LiveTransportHandles, ResolvedLaunchSecret, RuntimeLaunchSecretFile, ShutdownForwarderGuard,
    default_cdp_server_config, default_cdp_server_config_with_secret, default_mcp_http_config,
    default_mcp_http_config_with_secret, format_launch_secret_stderr_notice,
    format_loopback_auth_stderr_notice, parse_loopback_socket_addr, parse_remote_debugging_port,
    parse_transport_trust_ceiling, resolve_launch_secret, resolve_launch_secret_from_env_value,
    runtime_auth_file_path, write_runtime_launch_secret_file,
};
pub use mcp_stdio::{default_mcp_stdio_config, parse_mcp_framing};
pub use media_and_metadata::{
    CapturedMediaRecord, MAX_CACHED_CAPTURE_TOTAL_BYTES, MAX_CACHED_CAPTURES,
    project_metadata_report_to_ui_summary,
};
#[cfg(feature = "candle")]
pub use media_describer::CandleCaptioningSeam;
#[cfg(feature = "ocr")]
pub use media_describer::OcrsMediaDescriber;
pub use media_editor::{MAX_STORED_MEDIA_CAPTURES, MediaEditorCommandOutcome};
pub use metadata_inspector::{MAX_INSPECTABLE_FILES, MetadataInspectorCommandOutcome};
pub use navigation::build_navigation_error_html;
pub use pre_auth::{PreAuthRequest, PreAuthResolutionOutcome, PreAuthWithMessageResolutionOutcome};
pub use profile_init::{
    ProfileBootstrapError, ProfileBootstrapOptions, ProfileBootstrapReport, validate_profile_dir,
};
pub use subsystems::{map_form_factor_to_capture_profile, map_ui_orientation_to_capture};
pub use tab_manager::BrowserTabManager;
#[cfg(feature = "desktop-profiles")]
pub use terminal_runner::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
pub use tls_policy::{
    ExperimentalTlsOptIn, TlsBuildChannel, TlsGuardError, TlsProviderProfile,
    evaluate_live_tls_guard,
};
pub use ui_controls::{ChatModerationOutcome, TranslationOverrideOutcome};
pub use vault::ByokVaultBackend;
pub use web_engine::translation::{AgentTranslationOverride, TranslationTargetLanguage};
pub use web_engine::{
    EngineNavigationPolicy, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpRequest,
    HttpResponse, HttpResponseMetadata, MediaQueryContext, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion, PureRustHttpFetcher, SharedPrivacySignals, WebEngineBackend,
};
#[cfg(feature = "webauthn")]
pub use webauthn_host::open_persistent_webauthn_provider;
pub use webauthn_host::{BrowserWebAuthnHost, default_webauthn_provider};

/// Explicit non-circumvention disclosure attached to unsupported DRM compatibility notices.
pub const DRM_NON_CIRCUMVENTION_DISCLOSURE: &str = "This Pure-Rust browser does not bundle proprietary DRM/CDM modules and will not attempt to bypass or circumvent DRM protections.";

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
    /// Active Pure-Rust TLS cryptography provider profile (ADR 0005).
    #[serde(default)]
    pub tls_provider_profile: TlsProviderProfile,
    /// Whether the optional Pure-Rust adblock engine is compiled into this build.
    #[serde(default)]
    pub adblock_available: bool,
    /// Whether ad and tracker blocking is currently enabled in the active session.
    #[serde(default)]
    pub adblock_enabled: bool,
}

/// Unified hybrid browser application supporting Headless <-> GUI hot-swap and cross-device embedding.
///
/// # Custom Media Describers
///
/// By default, `BrowserApp` uses [`media_describer::MetadataFallbackDescriber`]. Hosts can
/// enable `browser-app`'s `ocr` (`OcrsMediaDescriber`) or `candle` (`CandleCaptioningSeam`)
/// features and install them via the feature-gated helpers or inject any `Arc<dyn MediaDescriber>`
/// via [`Self::with_media_describer`] or [`Self::set_media_describer`].
pub struct BrowserApp {
    host_target: AppHostTarget,
    config: BrowserConfig,
    config_path: Option<PathBuf>,
    js_worker_executable: Option<PathBuf>,
    tabs: BrowserTabManager,
    bookmarks: BookmarkStore,
    browsing_history: BrowsingHistoryStore,
    downloads: DownloadRegistry,
    #[cfg(feature = "persistence")]
    profile_store: Option<Arc<browser_core::RedbProfileStore>>,
    #[cfg(feature = "persistence")]
    oauth_vault_cipher: Option<profile_vault::OAuthVaultCipher>,
    orchestrator: SharedStateOrchestrator<PureRustWebEngine>,
    ui: HeadlessUiShell,
    host_bridge: HostBridgeState,
    wasi_limits: WasiResourceLimits,
    tls_provider_profile: TlsProviderProfile,
    tls_build_channel: TlsBuildChannel,
    migrator: JsonPortableMigrator,
    media_describer: Arc<dyn MediaDescriber>,
    oauth_cookie_vault: ZeroizingOAuthCookieVault,
    cookie_jar: Arc<CookieJar>,
    privacy_signals: SharedPrivacySignals,
    byok_vault: Arc<TaintGuardedVault<ByokVaultBackend, DefaultTaintFirewall>>,
    find_in_page_state: find_in_page::FindInPageSessionState,
    os_keyring_vault_active: bool,
    http_fetcher: Option<Arc<dyn HttpFetcher>>,
    pending_pre_auth: Option<PendingPreAuthRequest>,
    pending_terminal_approval: Option<PendingTerminalApproval>,
    translation_engine: Arc<WebPageTranslationEngine>,
    format_converter: BidirectionalFormatConverter,
    post_capture_media_editor: PostCaptureMediaEditor,
    file_metadata_inspector: FileMetadataInspector,
    stored_media_captures: BTreeMap<String, media_editor::StoredMediaCapture>,
    last_media_edit_result: Option<MediaEditResult>,
    inspectable_files: BTreeMap<String, metadata_inspector::InspectableFileRecord>,
    inspector_entry_seq: u64,
    capture_buffers: media_and_metadata::CaptureBufferRegistry,
    viewport_accessibility_fingerprint:
        Option<accessibility_bridge::ViewportAccessibilityFingerprint>,
}
