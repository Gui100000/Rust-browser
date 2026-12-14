//! Core domain types and policies for the Pure Rust AI Hybrid Browser.
//!
//! `browser-core` is intentionally free of concrete GUI toolkits (`iced`, `egui`),
//! concrete web engines (`blitz`, `boa_engine`), and desktop-only filesystem or
//! process assumptions so it can run identically on Desktop, Tablet, and Phone targets.

#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

pub mod action_log;
pub mod audit;
pub mod authorization;
pub mod browsing_data;
pub mod builtin_skills;
pub mod circuit_breaker;
pub mod config;
pub mod device;
pub mod error;
pub mod handoff;
pub mod hooks;
pub mod rights;
pub mod sandbox;
pub mod skills;
pub mod tab;
pub mod taint;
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
    ActorIdentity, AgentDisclosure, AuditEventKind, AuditOutcome, AuditRecord, AuditSink,
    DEFAULT_AUDIT_SINK_CAPACITY, InMemoryAuditSink, MAX_DEBUG_SUMMARY_CHARS,
    current_utc_timestamp_ms, redact_sensitive_text,
};
pub use authorization::{
    ActionRiskLevel, AgentOAuthCookieVault, AuthorizationRiskAssessment, AuthorizedCookieMetadata,
    CookieSameSite, GrantDuration, MAX_COOKIE_IDENTIFIER_LEN, MAX_OAUTH_CLIENT_ID_LEN,
    MAX_OAUTH_PROVIDER_ID_LEN, OAuthClientRegistration, OAuthClientSummary,
    PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationScope, PreAuthorizationStore,
    SecretCookieValue, SecretOAuthClientSecret, TaintGuardedOAuthAccess, ZeroizingOAuthCookieVault,
    assess_action_risk, validate_oauth_redirect_uri,
};
pub use browsing_data::{
    BOOKMARK_EXPORT_SCHEMA_VERSION, Bookmark, BookmarkId, BookmarkStore, BrowsingHistoryStore,
    DEFAULT_MAX_BOOKMARKS, DEFAULT_MAX_DOWNLOADS, DEFAULT_MAX_HISTORY_ENTRIES, DownloadId,
    DownloadRecord, DownloadRegistry, DownloadState, MAX_BOOKMARK_IMPORT_BYTES,
    MAX_DOWNLOAD_FILENAME_LEN, VisitEntry, VisitId, sanitize_download_filename,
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
    AccessibilityConfig, AgentAutonomyLevel, AgentConfig, BrowserConfig, DEFAULT_UI_LANGUAGE,
    ExecutionMode, PrivacyConfig, ShortcutBindingConfig, default_ui_language, validate_bcp47_tag,
};
pub use device::{DeviceCapabilities, DeviceFormFactor, DeviceProfile, ViewportSize};
pub use error::CoreError;
pub use handoff::{ControlMode, HandoffController, HandoffReason, HandoffResolution, HandoffState};
pub use hooks::{HookDecision, InMemoryHookBus, LifecycleEvent, LifecycleHook};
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
    NavigationEntry, SessionId, StoragePartitionId, TabId, TabManager, TabNavigationHistory,
    TabState, TabSummary,
};
pub use taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TaintedValue, TrustLevel,
};
pub use url_policy::{NavigationPolicy, UrlPolicy, ValidatedUrl};
pub use vault::{
    ApiKeyVault, ByokProviderRef, LlmProviderId, MAX_PROVIDER_ID_LEN, MAX_VAULT_KEY_HANDLE_LEN,
    SecretApiKey, TaintGuardedVault, VaultAccessOutcome, VaultConfig, VaultKeyHandle,
    ZeroizingMemoryVault,
};
