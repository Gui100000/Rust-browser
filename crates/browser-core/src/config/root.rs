use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;
use crate::vault::VaultConfig;

use super::accessibility::AccessibilityConfig;
use super::agent::{AgentConfig, MAX_CIRCUIT_BREAKER_REPEATS, MIN_CIRCUIT_BREAKER_REPEATS};
use super::privacy::PrivacyConfig;
use super::validation::{validate_bcp47_tag, validate_safe_url, validate_skill_directory};

/// Current supported schema version for persisted [`BrowserConfig`] TOML files.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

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

/// Persisted keyboard shortcut binding configuration stored in [`BrowserConfig::shortcuts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutBindingConfig {
    /// Primary key name (case-insensitive, e.g., `"L"`, `"B"`, or `"Escape"`).
    pub key: String,
    /// Whether the `Ctrl` / `Control` modifier must be held.
    #[serde(default)]
    pub ctrl: bool,
    /// Whether the `Alt` / `Option` modifier must be held.
    #[serde(default)]
    pub alt: bool,
    /// Whether the `Shift` modifier must be held.
    #[serde(default)]
    pub shift: bool,
    /// Whether the `Meta` / `Cmd` / `Super` modifier must be held.
    #[serde(default)]
    pub meta: bool,
    /// Whether this shortcut binding is currently active.
    #[serde(default = "super::default_true")]
    pub enabled: bool,
}

/// Root TOML-serializable browser configuration.
///
/// # Examples
///
/// ```
/// use browser_core::{BrowserConfig, ExecutionMode};
///
/// let cfg = BrowserConfig {
///     execution_mode: ExecutionMode::Headless,
///     default_homepage: "https://example.org".to_owned(),
///     ..BrowserConfig::default()
/// };
/// cfg.validate().expect("default public homepage is valid");
///
/// let serialized = cfg.to_toml().expect("config serializes to TOML");
/// let parsed = BrowserConfig::from_toml(&serialized).expect("TOML parses and validates");
/// assert_eq!(parsed, cfg);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserConfig {
    /// Persisted configuration schema version (`0` for legacy unversioned TOML; upgraded to
    /// [`CONFIG_SCHEMA_VERSION`] on load).
    #[serde(default)]
    pub schema_version: u32,
    /// Runtime execution mode (`gui` or `headless`).
    pub execution_mode: ExecutionMode,
    /// Default homepage URL opened for new sessions; must pass [`validate_safe_url`].
    pub default_homepage: String,
    /// Optional explicit device form-factor override instead of inferring from viewport width.
    pub form_factor_override: Option<DeviceFormFactor>,
    /// Privacy and taint-firewall policy settings.
    pub privacy: PrivacyConfig,
    /// AI agent safety limits, autonomy tier, skills, and lifecycle hooks configuration.
    pub agent: AgentConfig,
    /// WCAG 2.2 accessibility preferences such as high-contrast mode and text scaling.
    #[serde(default)]
    pub accessibility: AccessibilityConfig,
    /// URL and SSRF navigation security policy applied to tabs and fetchers.
    #[serde(default)]
    pub navigation: NavigationPolicy,
    /// Persisted keyboard shortcut overrides and disabled states keyed by action name.
    #[serde(default)]
    pub shortcuts: BTreeMap<String, ShortcutBindingConfig>,
    /// Non-secret BYOK LLM provider references and opaque vault key handles.
    #[serde(default)]
    pub vault: VaultConfig,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            execution_mode: ExecutionMode::Gui,
            default_homepage: "about:blank".to_owned(),
            form_factor_override: None,
            privacy: PrivacyConfig::default(),
            agent: AgentConfig::default(),
            accessibility: AccessibilityConfig::default(),
            navigation: NavigationPolicy::default(),
            shortcuts: BTreeMap::new(),
            vault: VaultConfig::default(),
        }
    }
}

impl BrowserConfig {
    /// Validates security-critical policy bounds and URL safety on this configuration.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version > CONFIG_SCHEMA_VERSION {
            return Err(CoreError::ConfigError(format!(
                "unsupported future config schema_version {} (maximum supported is {}); restore from the pre-upgrade .bak backup or upgrade browser-app",
                self.schema_version, CONFIG_SCHEMA_VERSION
            )));
        }

        validate_safe_url(&self.default_homepage)?;

        if !(MIN_CIRCUIT_BREAKER_REPEATS..=MAX_CIRCUIT_BREAKER_REPEATS)
            .contains(&self.agent.circuit_breaker_max_repeats)
        {
            return Err(CoreError::ConfigError(format!(
                "agent.circuit_breaker_max_repeats must be within {}..={}, got {}",
                MIN_CIRCUIT_BREAKER_REPEATS,
                MAX_CIRCUIT_BREAKER_REPEATS,
                self.agent.circuit_breaker_max_repeats
            )));
        }

        if !self.privacy.strict_taint_firewall {
            return Err(CoreError::ConfigError(
                "privacy.strict_taint_firewall cannot be disabled via configuration".to_owned(),
            ));
        }

        if !self.agent.zero_token_sleep_enabled {
            return Err(CoreError::ConfigError(
                "agent.zero_token_sleep_enabled cannot be disabled via configuration".to_owned(),
            ));
        }

        self.navigation.validate()?;

        for skill_dir in &self.agent.skill_directories {
            validate_skill_directory(skill_dir)?;
        }

        for (action, binding) in &self.shortcuts {
            if binding.key.trim().is_empty() {
                return Err(CoreError::ConfigError(format!(
                    "shortcuts.{action}.key must not be empty"
                )));
            }
        }

        if !validate_bcp47_tag(&self.accessibility.ui_language) {
            return Err(CoreError::ConfigError(format!(
                "accessibility.ui_language must be a valid BCP 47 language tag, got '{}'",
                self.accessibility.ui_language
            )));
        }

        self.vault.validate()?;

        Ok(())
    }

    /// Parses a [`BrowserConfig`] from a TOML string, running sequential `vN -> vN+1`
    /// schema migrations from legacy versions (missing `schema_version` is treated as `0`)
    /// up to [`CONFIG_SCHEMA_VERSION`], rejecting unsupported future schema versions fail-closed,
    /// and enforcing [`Self::validate`].
    pub fn from_toml(input: &str) -> Result<Self, CoreError> {
        let (config, _raw_version) = Self::parse_and_migrate_toml(input)?;
        Ok(config)
    }

    /// Parses a [`BrowserConfig`] from TOML, returning `(migrated_config, original_schema_version)`.
    pub(crate) fn parse_and_migrate_toml(input: &str) -> Result<(Self, u32), CoreError> {
        let mut config: Self =
            toml::from_str(input).map_err(|err| CoreError::ConfigError(err.to_string()))?;
        let raw_version = config.schema_version;
        if raw_version > CONFIG_SCHEMA_VERSION {
            return Err(CoreError::ConfigError(format!(
                "unsupported future config schema_version {raw_version} (maximum supported is {CONFIG_SCHEMA_VERSION}); restore from the pre-upgrade .bak backup or upgrade browser-app"
            )));
        }
        let mut current = raw_version;
        while current < CONFIG_SCHEMA_VERSION {
            match current {
                0 => {
                    // v0 -> v1: struct-level serde defaults fill any newly introduced fields;
                    // stamp explicit schema_version = 1.
                    config.schema_version = 1;
                }
                other => {
                    return Err(CoreError::ConfigError(format!(
                        "missing sequential config migrator for schema_version {other} -> {}",
                        other + 1
                    )));
                }
            }
            current += 1;
        }
        config.validate()?;
        Ok((config, raw_version))
    }

    /// Serializes this [`BrowserConfig`] into a TOML string.
    pub fn to_toml(&self) -> Result<String, CoreError> {
        toml::to_string_pretty(self).map_err(|err| CoreError::ConfigError(err.to_string()))
    }
}
