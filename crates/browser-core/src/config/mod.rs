//! TOML-serializable browser, privacy, accessibility, navigation, and agent configuration.
//!
//! Configuration validation enforces fail-closed security invariants such as safe homepage
//! URLs, bounded circuit-breaker repeat thresholds, strict taint firewall enforcement, and
//! Zero-Token Sleep.

mod accessibility;
mod agent;
mod privacy;
mod root;
mod validation;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod validation_tests;

pub use self::accessibility::{
    AccessibilityConfig, DEFAULT_UI_LANGUAGE, ThemePreference, default_ui_language,
};
pub use self::agent::{
    AgentAutonomyLevel, AgentConfig, MAX_CIRCUIT_BREAKER_REPEATS, MIN_CIRCUIT_BREAKER_REPEATS,
};
pub use self::privacy::PrivacyConfig;
pub use self::root::{BrowserConfig, CONFIG_SCHEMA_VERSION, ExecutionMode, ShortcutBindingConfig};
pub use self::validation::{validate_bcp47_tag, validate_safe_url};

const fn default_true() -> bool {
    true
}
