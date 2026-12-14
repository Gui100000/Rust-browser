//! Core domain types and policies for the Pure Rust AI Hybrid Browser.
//!
//! `browser-core` is intentionally free of concrete GUI toolkits (`iced`, `egui`),
//! concrete web engines (`blitz`, `boa_engine`), and desktop-only filesystem or
//! process assumptions so it can run identically on Desktop, Tablet, and Phone targets.

#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

pub mod circuit_breaker;
pub mod config;
pub mod device;
pub mod error;
pub mod handoff;
pub mod hooks;
pub mod skills;
pub mod tab;
pub mod taint;
pub mod url_policy;

pub use circuit_breaker::{
    ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
    CompositeProgressFingerprint, MerkleCircuitBreaker, MutationOrigin,
};
pub use config::{
    AccessibilityConfig, AgentAutonomyLevel, AgentConfig, BrowserConfig, ExecutionMode,
    PrivacyConfig, ShortcutBindingConfig,
};
pub use device::{DeviceCapabilities, DeviceFormFactor, DeviceProfile, ViewportSize};
pub use error::CoreError;
pub use handoff::{ControlMode, HandoffController, HandoffReason, HandoffState};
pub use hooks::{HookDecision, InMemoryHookBus, LifecycleEvent, LifecycleHook};
pub use skills::{
    parse_skill_markdown, parse_skill_markdown_with_trust, InMemorySkillRegistry, SkillManifest,
    SkillRegistry,
};
pub use tab::{
    InMemoryTabManager, SessionId, StoragePartitionId, TabId, TabManager, TabState, TabSummary,
};
pub use taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TaintedValue, TrustLevel,
};
pub use url_policy::{NavigationPolicy, UrlPolicy, ValidatedUrl};
