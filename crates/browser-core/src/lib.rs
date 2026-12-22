//! Core domain types and policies for the Pure Rust AI Hybrid Browser.
//!
//! `browser-core` is intentionally free of concrete GUI toolkits (`egui`, `wgpu`, `winit`)
//! and concrete web engines (`html5ever`, `boa_engine`) so it runs identically on Desktop,
//! Tablet, and Phone targets.
//!
//! # Example
//!
//! ```rust
//! use browser_core::{
//!     ControlMode, DeviceFormFactor, HandoffController, HandoffReason, HandoffState,
//!     InMemoryTabManager, TabManager, ViewportSize,
//! };
//!
//! let mut tabs = InMemoryTabManager::new("doc-session");
//! let tab_id = tabs
//!     .create_tab("https://www.rust-lang.org")
//!     .expect("public https URL should open");
//! assert_eq!(tabs.list_tabs().len(), 1);
//! assert_eq!(tabs.active_tab().map(|t| t.id), Some(tab_id));
//!
//! let mut handoff = HandoffController::new(ControlMode::AutonomousAgent, true);
//! assert!(handoff.can_emit_agent_updates());
//! handoff.request_human_intervention(HandoffReason::UserRequested);
//! assert!(matches!(handoff.state(), HandoffState::WaitingForHuman { .. }));
//! assert!(!handoff.can_emit_agent_updates());
//!
//! assert_eq!(
//!     DeviceFormFactor::from_logical_width(ViewportSize::new(390, 844, 3.0).width),
//!     DeviceFormFactor::Phone
//! );
//! ```

#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

pub mod action_log;
pub mod audit;
pub mod authorization;
pub mod browsing;
pub mod builtin_skills;
pub mod circuit_breaker;
pub mod config;
pub mod config_store;
pub mod device;
pub mod error;
pub mod handoff;
pub mod hooks;
#[cfg(feature = "desktop-keyring")]
pub mod os_keyring;
pub mod path_guard;
#[cfg(feature = "persistence")]
pub mod persistence;
pub mod rights;
pub mod sandbox;
pub mod secure_fs;
pub mod skills;
pub mod tab;
pub mod tab_context;
pub mod taint;
#[cfg(feature = "updater")]
pub mod updater;
pub mod url_policy;
pub mod vault;

pub use action_log::{
    ACTION_LOG_SCHEMA_VERSION, ActionActorSegment, ActionLogAnalysisReport, ActionLogAnalyzer,
    ActionLogAnalyzerConfig, ActionLogError, ActionLogFileFormat, ActionLogFilter,
    ActionLogFinding, ActionLogFindingKind, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
    BrowserActionLogStore, DEFAULT_ACTION_LOG_CAPACITY, DEFAULT_MAX_IMPORT_ENTRIES,
    DEFAULT_MAX_IMPORT_FILE_BYTES, ErrorCodeCount, ImportMode, ImportReport, SegmentActionStats,
    redact_action_log_text,
};
pub use audit::{
    AUDIT_RECORD_SCHEMA_VERSION, ActorIdentity, AgentDisclosure, AuditEventKind, AuditOutcome,
    AuditRecord, AuditSink, DEFAULT_AUDIT_SINK_CAPACITY, InMemoryAuditSink,
    MAX_DEBUG_SUMMARY_CHARS, checked_current_utc_timestamp_ms, current_utc_timestamp_ms,
    redact_sensitive_text,
};
pub use authorization::{
    ActionRiskLevel, AgentOAuthCookieVault, AuthorizationRequest, AuthorizationRiskAssessment,
    AuthorizedCookieMetadata, CookieSameSite, DisabledWebAuthnProvider, GrantDuration,
    HumanAuthorizationDecision, HumanAuthorizationResponse, MAX_AUTH_MESSAGE_CHARS,
    MAX_COOKIE_IDENTIFIER_LEN, MAX_OAUTH_CLIENT_ID_LEN, MAX_OAUTH_PROVIDER_ID_LEN,
    MAX_WEBAUTHN_ALLOW_CREDENTIALS, MAX_WEBAUTHN_CHALLENGE_BYTES, MAX_WEBAUTHN_CREDENTIAL_ID_BYTES,
    MAX_WEBAUTHN_DISPLAY_LEN, MAX_WEBAUTHN_PAYLOAD_BYTES, MAX_WEBAUTHN_RP_ID_LEN,
    MAX_WEBAUTHN_USER_HANDLE_BYTES, MIN_WEBAUTHN_CHALLENGE_BYTES, OAuthClientRegistration,
    OAuthClientSummary, PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationScope,
    PreAuthorizationStore, SecretCookieValue, SecretOAuthClientSecret, TaintGuardedOAuthAccess,
    WebAuthnAssertionRequest, WebAuthnAssertionResponse, WebAuthnCreationRequest,
    WebAuthnCreationResponse, WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
    ZeroizingOAuthCookieVault, assess_action_risk, enforce_webauthn_taint_policy,
    is_bidi_or_zero_width, sanitize_auth_message, sanitize_display_text,
    sanitize_optional_auth_message, validate_oauth_redirect_uri,
};
pub use browsing::{
    BookmarkEntry, BookmarkId, BookmarkStore, BrowsingHistoryEntry, BrowsingHistoryStore,
    DEFAULT_BOOKMARK_CAPACITY, DEFAULT_DOWNLOAD_CAPACITY, DEFAULT_HISTORY_CAPACITY, DownloadId,
    DownloadItem, DownloadRegistry, DownloadState, HistoryEntryId, MAX_DOWNLOAD_FILENAME_LEN,
    redact_url_query_secrets, sanitize_download_filename,
};
pub use builtin_skills::{
    MODERN_WEB_GUIDANCE_AGENT_NAME, MODERN_WEB_GUIDANCE_AGENT_SKILL_MD,
    MODERN_WEB_GUIDANCE_HUMAN_NAME, MODERN_WEB_GUIDANCE_HUMAN_SKILL_MD,
    MODERN_WEB_GUIDANCE_LLM_NAME, MODERN_WEB_GUIDANCE_LLM_SKILL_MD,
    builtin_modern_web_guidance_markdown, builtin_modern_web_guidance_skill,
    builtin_modern_web_guidance_skills, register_builtin_modern_web_guidance,
};
pub use circuit_breaker::{
    ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
    CompositeProgressFingerprint, MerkleCircuitBreaker, MutationOrigin,
};
pub use config::{
    AccessibilityConfig, AgentAutonomyLevel, AgentConfig, BrowserConfig, CONFIG_SCHEMA_VERSION,
    DEFAULT_UI_LANGUAGE, ExecutionMode, PrivacyConfig, ShortcutBindingConfig, ThemePreference,
    default_ui_language, validate_bcp47_tag,
};
pub use config_store::{
    ConfigLoadReport, MAX_CONFIG_FILE_BYTES, MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for,
    create_atomic_backup, create_versioned_atomic_backup, is_valid_backup_path_for,
    remove_migration_backups, versioned_backup_path_for,
};
pub use device::{DeviceCapabilities, DeviceFormFactor, DeviceProfile, ViewportSize};
pub use error::CoreError;
pub use handoff::{ControlMode, HandoffController, HandoffReason, HandoffResolution, HandoffState};
pub use hooks::{HookDecision, InMemoryHookBus, LifecycleEvent, LifecycleHook};
#[cfg(feature = "desktop-keyring")]
pub use os_keyring::{DEFAULT_KEYRING_SERVICE, OsKeyringBackendKind, OsKeyringVault};
pub use path_guard::{
    ensure_safe_output_dir, open_private_append_file, open_private_output_file,
    validate_output_dir_path, validate_output_file_path, write_safe_output_file,
};
#[cfg(feature = "persistence")]
pub use persistence::{
    AUDIT_STORE_SCHEMA_VERSION, GovernanceProfileSnapshot, MAX_PERSISTED_ACTION_LOG_ROWS,
    MAX_PERSISTED_AUDIT_ROWS, MAX_PERSISTED_BOOKMARK_ROWS, MAX_PERSISTED_BRIDGE_BANS,
    MAX_PERSISTED_DOWNLOAD_ROWS, MAX_PERSISTED_HANDOFF_PACKETS, MAX_PERSISTED_HISTORY_ROWS,
    MAX_PERSISTED_JSON_BYTES, MAX_PERSISTED_OAUTH_VAULT_ROWS, MAX_PERSISTED_PRE_AUTH_GRANTS,
    MAX_PERSISTED_TAB_ROWS, PROFILE_STORE_SCHEMA_VERSION, ProfileSnapshot, RedbAuditSink,
    RedbProfileStore, RedbTabManager, SCHEMA_VERSION_KEY, TAB_STORE_SCHEMA_VERSION,
};
pub use rights::{
    DEFAULT_RIGHTS_CACHE_MAX_ENTRIES, DEFAULT_RIGHTS_CACHE_TTL, DEFAULT_RIGHTS_USER_AGENT,
    OfflineRightsFetcher, OriginRightsBundle, RightsDecision, RightsMetadata, RightsOriginFetcher,
    RightsPolicyEvaluator, RobotsGroup, RobotsRule, RobotsRuleKind, RobotsTxt, TdmRep, TdmRepRule,
    split_http_origin_and_path, wildcard_path_matches,
};
pub use sandbox::{
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS, DEFAULT_WASI_FUEL_BUDGET,
    DEFAULT_WASI_MEMORY_BYTES, DEFAULT_WASI_TIMEOUT_MS, DisabledTerminalBackend,
    MAX_TERMINAL_OUTPUT_CAP_BYTES, MAX_TERMINAL_TIMEOUT_MS, MAX_WASI_FUEL_BUDGET,
    MAX_WASI_MEMORY_BYTES, MAX_WASI_TIMEOUT_MS, MAX_WASI_VIRTUAL_DIRS, NoopWasiSandbox,
    PolicyCheckingTerminalBackend, PolicyCheckingWasiSandbox, SandboxDecision,
    SandboxExecutionPolicy, SandboxTarget, TerminalApprovalToken, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, WasiExecutionRequest, WasiExecutionResult,
    WasiResourceLimits, WasiSandbox, mint_terminal_approval_from_human,
};
pub use skills::{
    InMemorySkillRegistry, SkillAudienceProfile, SkillManifest, SkillRegistry,
    parse_skill_markdown, parse_skill_markdown_with_trust,
};
pub use tab::{
    ClearBrowsingDataScope, DEFAULT_MAX_TAB_HISTORY_ENTRIES, ErasureReceipt, InMemoryTabManager,
    SessionId, StoragePartitionId, TabHistoryEntry, TabHistorySnapshot, TabId, TabManager,
    TabState, TabSummary,
};
pub use tab_context::{
    AgentContextProfile, CopiedCookieEntry, CopiedOAuthHandle, DEFAULT_COPY_AUDIT_CAPACITY,
    SecondaryTabContext, SelectiveCopyItem, SelectiveCopyRecord, TabContextMode,
    TabContextRegistry, UnifiedSharedRiskAck,
};
pub use taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TaintedValue, TrustLevel,
};
#[cfg(feature = "updater")]
pub use updater::{
    MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES, PINNED_UPDATE_KEYS, PinnedUpdateKey,
    UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateCheckOutcome, UpdateKeyRing,
    UpdateManifest, UpdateSignatureEnvelope, UpdateTargetArtifact, UpdateVersion, VerifiedUpdate,
    parse_and_verify_manifest, sha256_hex, validate_https_update_url, verify_manifest_signature,
    verify_reader_sha256,
};
pub use url_policy::{NavigationPolicy, UrlPolicy, ValidatedUrl};
pub use vault::{
    ApiKeyVault, ByokCredentialVerifier, ByokProviderRef, LlmProviderId, MAX_PROVIDER_ID_LEN,
    MAX_VAULT_KEY_HANDLE_LEN, SecretApiKey, TaintGuardedVault, VaultAccessOutcome, VaultConfig,
    VaultKeyHandle, ZeroizingMemoryVault,
};
