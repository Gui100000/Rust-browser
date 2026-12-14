//! Core domain types and policies for the Pure Rust AI Hybrid Browser.
//!
//! `browser-core` is intentionally free of concrete GUI toolkits (`iced`, `egui`),
//! concrete web engines (`blitz`, `boa_engine`), and desktop-only filesystem or
//! process assumptions so it can run identically on Desktop, Tablet, and Phone targets.

#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

pub mod audit;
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

pub use audit::{
    current_utc_timestamp_ms, redact_sensitive_text, ActorIdentity, AgentDisclosure,
    AuditEventKind, AuditOutcome, AuditRecord, AuditSink, InMemoryAuditSink,
    DEFAULT_AUDIT_SINK_CAPACITY, MAX_DEBUG_SUMMARY_CHARS,
};
pub use circuit_breaker::{
    ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
    CompositeProgressFingerprint, MerkleCircuitBreaker, MutationOrigin,
};
pub use config::{
    default_ui_language, validate_bcp47_tag, AccessibilityConfig, AgentAutonomyLevel, AgentConfig,
    BrowserConfig, ExecutionMode, PrivacyConfig, ShortcutBindingConfig, DEFAULT_UI_LANGUAGE,
};
pub use device::{DeviceCapabilities, DeviceFormFactor, DeviceProfile, ViewportSize};
pub use error::CoreError;
pub use handoff::{
    ControlMode, HandoffController, HandoffReason, HandoffResolution, HandoffState,
};
pub use hooks::{HookDecision, InMemoryHookBus, LifecycleEvent, LifecycleHook};
pub use rights::{
    DEFAULT_RIGHTS_CACHE_MAX_ENTRIES, DEFAULT_RIGHTS_CACHE_TTL, DEFAULT_RIGHTS_USER_AGENT,
    OfflineRightsFetcher, OriginRightsBundle, RightsDecision, RightsMetadata, RightsOriginFetcher,
    RightsPolicyEvaluator, RobotsGroup, RobotsRule, RobotsRuleKind, RobotsTxt, TdmRep, TdmRepRule,
    split_http_origin_and_path, wildcard_path_matches,
};
pub use sandbox::{
    mint_terminal_approval_from_human, DisabledTerminalBackend, NoopWasiSandbox,
    PolicyCheckingTerminalBackend, PolicyCheckingWasiSandbox, SandboxDecision,
    SandboxExecutionPolicy, SandboxTarget, TerminalApprovalToken, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, WasiExecutionRequest, WasiExecutionResult,
    WasiResourceLimits, WasiSandbox, DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
    DEFAULT_TERMINAL_TIMEOUT_MS, DEFAULT_WASI_FUEL_BUDGET, DEFAULT_WASI_MEMORY_BYTES,
    DEFAULT_WASI_TIMEOUT_MS, MAX_TERMINAL_OUTPUT_CAP_BYTES, MAX_TERMINAL_TIMEOUT_MS,
    MAX_WASI_FUEL_BUDGET, MAX_WASI_MEMORY_BYTES, MAX_WASI_TIMEOUT_MS, MAX_WASI_VIRTUAL_DIRS,
};
pub use skills::{
    parse_skill_markdown, parse_skill_markdown_with_trust, InMemorySkillRegistry, SkillManifest,
    SkillRegistry,
};
pub use tab::{
    ClearBrowsingDataScope, ErasureReceipt, InMemoryTabManager, SessionId, StoragePartitionId,
    TabId, TabManager, TabState, TabSummary,
};
pub use taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TaintedValue, TrustLevel,
};
pub use url_policy::{NavigationPolicy, UrlPolicy, ValidatedUrl};
pub use vault::{
    ApiKeyVault, ByokProviderRef, LlmProviderId, SecretApiKey, TaintGuardedVault,
    VaultAccessOutcome, VaultConfig, VaultKeyHandle, ZeroizingMemoryVault, MAX_PROVIDER_ID_LEN,
    MAX_VAULT_KEY_HANDLE_LEN,
};
