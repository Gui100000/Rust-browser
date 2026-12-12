use serde::{Deserialize, Serialize};

use crate::device::DeviceFormFactor;
use crate::error::CoreError;

/// Runtime execution mode for the unified browser entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Headless mode optimized for autonomous agents and LLM web grounding.
    Headless,
    /// Native GUI mode for interactive human browsing and collaborative handoff.
    #[default]
    Gui,
}

/// Privacy and content-blocking configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyConfig {
    pub adblock_enabled: bool,
    pub strict_taint_firewall: bool,
    pub send_do_not_track: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            adblock_enabled: true,
            strict_taint_firewall: true,
            send_do_not_track: true,
        }
    }
}

/// AI agent orchestration and safety limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Number of consecutive non-mutating agent actions before tripping the circuit breaker.
    pub circuit_breaker_max_repeats: u32,
    /// Suspends all agent emissions while waiting for human intervention (Zero-Token Sleep).
    pub zero_token_sleep_enabled: bool,
    /// Enables incremental Merkle semantic diffing for token efficiency.
    pub incremental_semantic_diff: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            circuit_breaker_max_repeats: 3,
            zero_token_sleep_enabled: true,
            incremental_semantic_diff: true,
        }
    }
}

/// Root TOML-serializable browser configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserConfig {
    pub execution_mode: ExecutionMode,
    pub default_homepage: String,
    pub form_factor_override: Option<DeviceFormFactor>,
    pub privacy: PrivacyConfig,
    pub agent: AgentConfig,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            execution_mode: ExecutionMode::Gui,
            default_homepage: "about:blank".to_owned(),
            form_factor_override: None,
            privacy: PrivacyConfig::default(),
            agent: AgentConfig::default(),
        }
    }
}

impl BrowserConfig {
    /// Parses a [`BrowserConfig`] from a TOML string.
    pub fn from_toml(input: &str) -> Result<Self, CoreError> {
        toml::from_str(input).map_err(|err| CoreError::ConfigError(err.to_string()))
    }

    /// Serializes this [`BrowserConfig`] into a TOML string.
    pub fn to_toml(&self) -> Result<String, CoreError> {
        toml::to_string_pretty(self).map_err(|err| CoreError::ConfigError(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_round_trip_preserves_config() {
        let cfg = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            form_factor_override: Some(DeviceFormFactor::Tablet),
            default_homepage: "https://example.org".to_owned(),
            ..BrowserConfig::default()
        };

        let serialized = cfg.to_toml().expect("config should serialize to TOML");
        let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse from TOML");
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.agent.circuit_breaker_max_repeats, 3);
    }
}
