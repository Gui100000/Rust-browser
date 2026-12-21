//! TOML-serializable browser, privacy, accessibility, navigation, and agent configuration.
//!
//! Configuration validation enforces fail-closed security invariants such as safe homepage
//! URLs, bounded circuit-breaker repeat thresholds, strict taint firewall enforcement, and
//! Zero-Token Sleep.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::url_policy::{NavigationPolicy, is_broad_filesystem_root};
use crate::vault::VaultConfig;

/// Current supported schema version for persisted [`BrowserConfig`] TOML files.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Minimum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MIN_CIRCUIT_BREAKER_REPEATS: u32 = 1;

/// Maximum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MAX_CIRCUIT_BREAKER_REPEATS: u32 = 20;

/// Validates that a URL is safe for browser navigation, homepages, bookmarks, or history entries.
///
/// Permits only `about:blank` or `http://` / `https://` URLs targeting public, non-loopback,
/// non-private, and non-link-local hosts.
pub fn validate_safe_url(raw: &str) -> Result<(), CoreError> {
    NavigationPolicy::default()
        .validate_url(raw)
        .map(|_| ())
        .map_err(|err| match err {
            CoreError::NavigationBlocked(reason) => CoreError::ConfigError(reason),
            other => other,
        })
}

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
#[serde(default)]
pub struct PrivacyConfig {
    /// Enables built-in tracker and advertisement blocking when supported by the web engine.
    ///
    /// Defaults to `false` because `web-engine`'s `adblock` (`MPL-2.0`) Cargo feature is
    /// optional and disabled in default builds.
    pub adblock_enabled: bool,
    /// Keeps the taint firewall in strict mode; cannot be disabled via configuration.
    pub strict_taint_firewall: bool,
    /// Sends the `Sec-GPC: 1` (Global Privacy Control) header and exposes
    /// `navigator.globalPrivacyControl = true` on outbound requests and scripts.
    ///
    /// Defaults to `true` so universal privacy opt-out signaling is active out of the box.
    #[serde(default = "default_true")]
    pub global_privacy_control: bool,
    /// Sends the `DNT: 1` (Do Not Track) preference header and exposes
    /// `navigator.doNotTrack = "1"` on outbound requests and scripts.
    ///
    /// Defaults to `false`.
    pub send_do_not_track: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            adblock_enabled: false,
            strict_taint_firewall: true,
            global_privacy_control: true,
            send_do_not_track: false,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Default BCP 47 UI language tag used when no explicit locale is configured (WCAG 2.2 SC 3.1.1).
pub const DEFAULT_UI_LANGUAGE: &str = "en-US";

/// Returns the default BCP 47 UI language tag (`"en-US"`).
#[must_use]
pub fn default_ui_language() -> String {
    DEFAULT_UI_LANGUAGE.to_owned()
}

/// Validates a BCP 47 language tag using Pure-Rust ASCII syntax rules (WCAG 2.2 SC 3.1.1).
///
/// A valid tag must be non-empty, at most 64 bytes long, contain only ASCII alphanumeric
/// subtags separated by single `'-'` delimiters (no leading, trailing, or consecutive
/// hyphens), start with a 2-to-3 ASCII letter primary language subtag, and have subsequent
/// subtags of 1 to 8 ASCII alphanumeric characters.
#[must_use]
pub fn validate_bcp47_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 64 || tag.starts_with('-') || tag.ends_with('-') {
        return false;
    }

    let mut subtags = tag.split('-');
    let Some(primary) = subtags.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }

    for subtag in subtags {
        if !(1..=8).contains(&subtag.len()) || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }

    true
}

/// Granular AI agent autonomy tier configurable in settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentAutonomyLevel {
    /// Agent may only read and summarize pages.
    ReadOnly,
    /// Agent may navigate and click, pausing on form submissions and payments.
    #[default]
    Supervised,
    /// Full autonomous mode within taint firewall and circuit breaker limits.
    Autonomous,
}

/// User-configured browser chrome and web content color scheme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    /// Follow the host operating system's light or dark appearance (falling back to Light).
    #[default]
    System,
    /// Always use the light theme regardless of OS appearance.
    Light,
    /// Always use the dark theme regardless of OS appearance.
    Dark,
}

impl ThemePreference {
    /// Resolves whether dark mode should be active given an optional host OS dark-mode hint.
    ///
    /// When set to [`Self::System`] and `os_prefers_dark` is `None` (for example, in headless
    /// sessions without a display server), this deterministically falls back to `false` (light).
    #[must_use]
    pub const fn resolves_to_dark(self, os_prefers_dark: Option<bool>) -> bool {
        match self {
            Self::System => matches!(os_prefers_dark, Some(true)),
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

/// Accessibility preferences persisted in [`BrowserConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessibilityConfig {
    /// Enables high-contrast mode (WCAG 2.2 SC 1.4.3 / Technique G174).
    pub high_contrast_mode: bool,
    /// Text scaling factor supporting at least 200% resize (WCAG 2.2 SC 1.4.4 / Technique G178).
    pub font_scale: f32,
    /// Reduces non-essential motion and animations in browser chrome (WCAG 2.2 SC 2.3.3).
    #[serde(default)]
    pub prefers_reduced_motion: bool,
    /// BCP 47 language tag for browser chrome and assistive-technology announcements (WCAG 2.2 SC 3.1.1).
    #[serde(default = "default_ui_language")]
    pub ui_language: String,
    /// Color scheme preference (`system`, `light`, or `dark`) synchronized across chrome and web content.
    #[serde(default)]
    pub theme_preference: ThemePreference,
}

impl Default for AccessibilityConfig {
    fn default() -> Self {
        Self {
            high_contrast_mode: false,
            font_scale: 1.0,
            prefers_reduced_motion: false,
            ui_language: default_ui_language(),
            theme_preference: ThemePreference::default(),
        }
    }
}

impl AccessibilityConfig {
    /// Returns `font_scale` clamped to `0.5..=3.0` (WCAG 2.2 SC 1.4.4),
    /// replacing non-finite values (`NaN`, `±inf`) with `1.0`.
    #[must_use]
    pub fn clamped_font_scale(&self) -> f32 {
        if self.font_scale.is_finite() {
            self.font_scale.clamp(0.5, 3.0)
        } else {
            1.0
        }
    }
}

/// AI agent orchestration and safety limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// Number of consecutive non-mutating agent actions before tripping the circuit breaker.
    pub circuit_breaker_max_repeats: u32,
    /// Suspends all agent emissions while waiting for human intervention (Zero-Token Sleep).
    pub zero_token_sleep_enabled: bool,
    /// Enables incremental Merkle semantic diffing for token efficiency.
    pub incremental_semantic_diff: bool,
    /// Granular AI agent autonomy tier (`read_only`, `supervised`, or `autonomous`).
    #[serde(default)]
    pub autonomy_level: AgentAutonomyLevel,
    /// Enables native `SKILL.md` workflow discovery and invocation.
    #[serde(default = "default_true")]
    pub skills_enabled: bool,
    /// Enables synchronous lifecycle hook dispatch on the in-memory hook bus.
    #[serde(default = "default_true")]
    pub hooks_enabled: bool,
    /// Optional directories to scan for `SKILL.md` workflows on desktop targets.
    #[serde(default)]
    pub skill_directories: Vec<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            circuit_breaker_max_repeats: 3,
            zero_token_sleep_enabled: true,
            incremental_semantic_diff: true,
            autonomy_level: AgentAutonomyLevel::default(),
            skills_enabled: true,
            hooks_enabled: true,
            skill_directories: Vec::new(),
        }
    }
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
    #[serde(default = "default_true")]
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

/// Returns `true` if `path` is or resides under a shared temporary directory such as `/tmp`,
/// `/var/tmp`, `/dev/shm`, or `std::env::temp_dir()`.
fn is_shared_temp_directory(path: &Path) -> bool {
    let temp_dir = std::env::temp_dir();
    if !temp_dir.as_os_str().is_empty() && path.starts_with(&temp_dir) {
        return true;
    }

    for shared_root in ["/tmp", "/var/tmp", "/dev/shm"] {
        if path.starts_with(Path::new(shared_root)) {
            return true;
        }
    }

    false
}

/// Returns `true` on Unix if `path` or any of its existing ancestors has the world-writable bit
/// (`0o002`) set.
#[cfg(unix)]
fn has_world_writable_permission(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && (meta.permissions().mode() & 0o002) != 0
        {
            return true;
        }
    }
    false
}

#[cfg(not(unix))]
fn has_world_writable_permission(_path: &Path) -> bool {
    false
}

/// Validates a single `agent.skill_directories` entry fail-closed with redacted error messages.
fn validate_skill_directory(raw: &str) -> Result<(), CoreError> {
    if raw.trim().is_empty() {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain empty paths".to_owned(),
        ));
    }

    if raw.as_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain NUL bytes".to_owned(),
        ));
    }

    let path = Path::new(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain '..' traversal components".to_owned(),
        ));
    }

    if is_broad_filesystem_root(path) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not point to a filesystem root".to_owned(),
        ));
    }

    if is_shared_temp_directory(path) || has_world_writable_permission(path) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not use world-writable or shared temporary directories"
                .to_owned(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::ConfigError(
            "agent.skill_directories parent directory must not be a symbolic link".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories must not contain symbolic links".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories entries must reference directories".to_owned(),
                ));
            }
            if let Ok(canonical) = std::fs::canonicalize(path)
                && (is_broad_filesystem_root(&canonical)
                    || is_shared_temp_directory(&canonical)
                    || has_world_writable_permission(&canonical))
            {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories must not resolve to a filesystem root or world-writable directory"
                        .to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(CoreError::ConfigError(
                "agent.skill_directories entry could not be inspected safely".to_owned(),
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_config_defaults_match_implemented_features() {
        let privacy = PrivacyConfig::default();
        assert!(
            !privacy.adblock_enabled,
            "adblock_enabled must default to false while web-engine/adblock is an optional feature"
        );
        assert!(
            privacy.strict_taint_firewall,
            "strict_taint_firewall must default to true and remain enforced"
        );
        assert!(
            privacy.global_privacy_control,
            "global_privacy_control must default to true for universal privacy opt-out signaling"
        );
        assert!(
            !privacy.send_do_not_track,
            "send_do_not_track must default to false"
        );
    }

    #[test]
    fn legacy_privacy_toml_without_gpc_defaults_global_privacy_control_to_true() {
        let legacy_toml = r#"
            execution_mode = "gui"
            default_homepage = "https://example.org"

            [privacy]
            adblock_enabled = false
            strict_taint_firewall = true
            send_do_not_track = false
        "#;
        let parsed = BrowserConfig::from_toml(legacy_toml)
            .expect("legacy TOML without global_privacy_control should parse");
        assert!(parsed.privacy.global_privacy_control);
        assert!(!parsed.privacy.send_do_not_track);

        let mut explicit_off = BrowserConfig::default();
        explicit_off.privacy.global_privacy_control = false;
        explicit_off.privacy.send_do_not_track = true;
        let serialized = explicit_off.to_toml().expect("serialize");
        let roundtripped = BrowserConfig::from_toml(&serialized).expect("deserialize");
        assert!(!roundtripped.privacy.global_privacy_control);
        assert!(roundtripped.privacy.send_do_not_track);
    }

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

    #[test]
    fn default_config_and_public_urls_validate() {
        BrowserConfig::default()
            .validate()
            .expect("default config should validate");

        for valid_url in [
            "about:blank",
            "  about:blank  ",
            "ABOUT:BLANK",
            "https://example.org",
            "http://example.org/path?query=1#frag",
            "HTTPS://www.rust-lang.org:443/tools/install",
            "  https://docs.rs/browser-core  ",
            "https://93.184.216.34/",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            "https://[::ffff:93.184.216.34]/",
        ] {
            let cfg = BrowserConfig {
                default_homepage: valid_url.to_owned(),
                ..BrowserConfig::default()
            };
            let toml = cfg.to_toml().expect("serialize");
            assert!(
                BrowserConfig::from_toml(&toml).is_ok(),
                "expected '{valid_url}' to be accepted"
            );
        }
    }

    #[test]
    fn from_toml_rejects_disallowed_schemes_and_private_hosts() {
        let malicious_urls = [
            "",
            "   ",
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "  file:///etc/passwd  ",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "  JavaScript:alert(1)  ",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/html,hi",
            "ftp://example.org/file",
            "http://localhost/admin",
            "https://LOCALHOST:8080/",
            "https://localhost./",
            "https://sub.localhost/",
            "http://127.0.0.1/",
            "http://127.0.0.1:8080/metrics",
            "  http://127.0.0.1/  ",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[::1]:8080/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.1.1]/",
            "http://[::127.0.0.1]/",
            "http://[fe80::1%25eth0]/",
            "http://example.com@127.0.0.1/",
            "http://127.0.0.1\\@example.com/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "https://example.org\r\nX-Injected: 1",
        ];

        for bad_url in malicious_urls {
            let cfg = BrowserConfig {
                default_homepage: bad_url.to_owned(),
                ..BrowserConfig::default()
            };
            let toml = cfg.to_toml().expect("serialize");
            let result = BrowserConfig::from_toml(&toml);
            assert!(
                matches!(result, Err(CoreError::ConfigError(_))),
                "expected '{bad_url}' to be rejected, got {result:?}"
            );
        }
    }

    #[test]
    fn from_toml_rejects_circuit_breaker_out_of_bounds() {
        for invalid_repeats in [0, 21, 1000, u32::MAX] {
            let mut cfg = BrowserConfig::default();
            cfg.agent.circuit_breaker_max_repeats = invalid_repeats;
            let toml = cfg.to_toml().expect("serialize");
            let result = BrowserConfig::from_toml(&toml);
            assert!(
                matches!(result, Err(CoreError::ConfigError(_))),
                "expected circuit_breaker_max_repeats={invalid_repeats} to be rejected"
            );
        }

        for valid_repeats in [MIN_CIRCUIT_BREAKER_REPEATS, 3, MAX_CIRCUIT_BREAKER_REPEATS] {
            let mut cfg = BrowserConfig::default();
            cfg.agent.circuit_breaker_max_repeats = valid_repeats;
            let toml = cfg.to_toml().expect("serialize");
            assert!(
                BrowserConfig::from_toml(&toml).is_ok(),
                "expected circuit_breaker_max_repeats={valid_repeats} to be accepted"
            );
        }
    }

    #[test]
    fn from_toml_rejects_disabled_security_flags() {
        let mut no_taint = BrowserConfig::default();
        no_taint.privacy.strict_taint_firewall = false;
        let toml = no_taint.to_toml().expect("serialize");
        assert!(matches!(
            BrowserConfig::from_toml(&toml),
            Err(CoreError::ConfigError(_))
        ));

        let mut no_sleep = BrowserConfig::default();
        no_sleep.agent.zero_token_sleep_enabled = false;
        let toml = no_sleep.to_toml().expect("serialize");
        assert!(matches!(
            BrowserConfig::from_toml(&toml),
            Err(CoreError::ConfigError(_))
        ));
    }

    #[test]
    fn legacy_toml_without_navigation_section_deserializes_with_default_policy() {
        let legacy_toml = r#"
            execution_mode = "gui"
            default_homepage = "https://example.org"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true
        "#;
        let parsed = BrowserConfig::from_toml(legacy_toml)
            .expect("legacy TOML without [navigation] should parse");
        assert_eq!(parsed.navigation, NavigationPolicy::default());
        assert!(parsed.navigation.block_private_networks);
        assert!(parsed.navigation.allowed_file_roots.is_empty());
        assert!(parsed.agent.skills_enabled);
        assert!(parsed.agent.hooks_enabled);
        assert!(parsed.agent.skill_directories.is_empty());
        assert_eq!(parsed.agent.autonomy_level, AgentAutonomyLevel::Supervised);
        assert!(!parsed.accessibility.high_contrast_mode);
        assert!((parsed.accessibility.font_scale - 1.0).abs() < f32::EPSILON);
        assert!(!parsed.accessibility.prefers_reduced_motion);
        assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);
        assert_eq!(
            parsed.accessibility.theme_preference,
            ThemePreference::System
        );
        assert!(parsed.shortcuts.is_empty());
    }

    #[test]
    fn theme_preference_round_trips_through_toml_and_resolves_deterministically() {
        assert!(!ThemePreference::System.resolves_to_dark(None));
        assert!(!ThemePreference::System.resolves_to_dark(Some(false)));
        assert!(ThemePreference::System.resolves_to_dark(Some(true)));
        assert!(!ThemePreference::Light.resolves_to_dark(Some(true)));
        assert!(ThemePreference::Dark.resolves_to_dark(None));
        assert!(ThemePreference::Dark.resolves_to_dark(Some(false)));

        for pref in [
            ThemePreference::System,
            ThemePreference::Light,
            ThemePreference::Dark,
        ] {
            let mut cfg = BrowserConfig::default();
            cfg.accessibility.theme_preference = pref;
            let toml = cfg.to_toml().expect("config should serialize");
            let parsed = BrowserConfig::from_toml(&toml).expect("config should parse");
            assert_eq!(parsed.accessibility.theme_preference, pref);
        }
    }

    #[test]
    fn toml_round_trip_preserves_accessibility_and_autonomy_level() {
        for autonomy in [
            AgentAutonomyLevel::ReadOnly,
            AgentAutonomyLevel::Supervised,
            AgentAutonomyLevel::Autonomous,
        ] {
            let mut cfg = BrowserConfig::default();
            cfg.agent.autonomy_level = autonomy;
            cfg.accessibility.high_contrast_mode = true;
            cfg.accessibility.font_scale = 2.0;

            let serialized = cfg.to_toml().expect("config should serialize");
            let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse");
            assert_eq!(parsed, cfg);
            assert_eq!(parsed.agent.autonomy_level, autonomy);
            assert!(parsed.accessibility.high_contrast_mode);
            assert!((parsed.accessibility.clamped_font_scale() - 2.0).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn partial_accessibility_table_fills_missing_fields_from_default() {
        let only_contrast = r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true

            [accessibility]
            high_contrast_mode = true
        "#;
        let parsed = BrowserConfig::from_toml(only_contrast)
            .expect("partial [accessibility] with only high_contrast_mode should parse");
        assert!(parsed.accessibility.high_contrast_mode);
        assert!((parsed.accessibility.font_scale - 1.0).abs() < f32::EPSILON);
        assert!(!parsed.accessibility.prefers_reduced_motion);
        assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);

        let only_scale = r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true

            [accessibility]
            font_scale = 2.25
        "#;
        let parsed = BrowserConfig::from_toml(only_scale)
            .expect("partial [accessibility] with only font_scale should parse");
        assert!(!parsed.accessibility.high_contrast_mode);
        assert!((parsed.accessibility.clamped_font_scale() - 2.25).abs() < f32::EPSILON);
        assert!(!parsed.accessibility.prefers_reduced_motion);
        assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);
    }

    #[test]
    fn clamped_font_scale_handles_non_finite_and_out_of_range_values() {
        for (raw, expected) in [
            (f32::NAN, 1.0),
            (f32::INFINITY, 1.0),
            (f32::NEG_INFINITY, 1.0),
            (-2.0, 0.5),
            (0.0, 0.5),
            (0.49, 0.5),
            (0.5, 0.5),
            (2.0, 2.0),
            (3.0, 3.0),
            (10.0, 3.0),
        ] {
            let a11y = AccessibilityConfig {
                high_contrast_mode: false,
                font_scale: raw,
                ..AccessibilityConfig::default()
            };
            let clamped = a11y.clamped_font_scale();
            assert!(
                clamped.is_finite(),
                "clamped_font_scale must be finite for {raw}"
            );
            assert!(
                (clamped - expected).abs() < f32::EPSILON,
                "expected {expected} for font_scale={raw}, got {clamped}"
            );
        }
    }

    #[test]
    fn from_toml_rejects_unknown_autonomy_level_variant() {
        let invalid_toml = r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true
            autonomy_level = "unrestricted_god_mode"
        "#;
        assert!(matches!(
            BrowserConfig::from_toml(invalid_toml),
            Err(CoreError::ConfigError(_))
        ));
    }

    #[test]
    fn toml_round_trip_preserves_custom_skill_and_hook_config() {
        let custom_skills_dir = std::env::current_dir()
            .expect("cwd")
            .join("custom-skills")
            .to_string_lossy()
            .into_owned();
        let mut cfg = BrowserConfig::default();
        cfg.agent.skills_enabled = false;
        cfg.agent.hooks_enabled = false;
        cfg.agent.skill_directories = vec![custom_skills_dir.clone(), "./local-skills".to_owned()];

        let serialized = cfg
            .to_toml()
            .expect("config with custom skill/hook fields should serialize");
        let parsed = BrowserConfig::from_toml(&serialized)
            .expect("config with custom skill/hook fields should deserialize");
        assert_eq!(parsed, cfg);
        assert!(!parsed.agent.skills_enabled);
        assert!(!parsed.agent.hooks_enabled);
        assert_eq!(
            parsed.agent.skill_directories,
            vec![custom_skills_dir, "./local-skills".to_owned()]
        );
    }

    #[test]
    fn toml_round_trip_preserves_custom_and_disabled_shortcuts() {
        let mut cfg = BrowserConfig::default();
        cfg.shortcuts.insert(
            "toggle_tab_sidebar".to_owned(),
            ShortcutBindingConfig {
                key: "T".to_owned(),
                ctrl: false,
                alt: false,
                shift: false,
                meta: true,
                enabled: true,
            },
        );
        cfg.shortcuts.insert(
            "emergency_stop".to_owned(),
            ShortcutBindingConfig {
                key: "Escape".to_owned(),
                ctrl: true,
                alt: false,
                shift: true,
                meta: false,
                enabled: false,
            },
        );

        let serialized = cfg
            .to_toml()
            .expect("config with shortcuts should serialize");
        let parsed = BrowserConfig::from_toml(&serialized)
            .expect("config with shortcuts should deserialize");
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.shortcuts["toggle_tab_sidebar"].key, "T");
        assert!(parsed.shortcuts["toggle_tab_sidebar"].meta);
        assert!(!parsed.shortcuts["emergency_stop"].enabled);
    }

    #[test]
    fn partial_shortcuts_table_deserializes_with_default_modifiers_and_enabled() {
        let partial_toml = r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = true
            strict_taint_firewall = true
            send_do_not_track = true

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true

            [shortcuts.toggle_tab_sidebar]
            key = "S"
            ctrl = true
        "#;
        let parsed = BrowserConfig::from_toml(partial_toml)
            .expect("partial [shortcuts] table should deserialize");
        assert_eq!(parsed.shortcuts.len(), 1);
        let binding = &parsed.shortcuts["toggle_tab_sidebar"];
        assert_eq!(binding.key, "S");
        assert!(binding.ctrl);
        assert!(!binding.alt);
        assert!(!binding.shift);
        assert!(!binding.meta);
        assert!(binding.enabled);
    }

    #[test]
    fn validate_rejects_empty_shortcut_key() {
        for empty_key in ["", "   ", "\t\n"] {
            let mut cfg = BrowserConfig::default();
            cfg.shortcuts.insert(
                "focus_url_bar".to_owned(),
                ShortcutBindingConfig {
                    key: empty_key.to_owned(),
                    ctrl: true,
                    alt: false,
                    shift: false,
                    meta: false,
                    enabled: true,
                },
            );
            let toml = cfg.to_toml().expect("serialize");
            assert!(
                matches!(
                    BrowserConfig::from_toml(&toml),
                    Err(CoreError::ConfigError(_))
                ),
                "expected empty shortcut key '{empty_key}' to be rejected"
            );
        }
    }

    #[test]
    fn validate_bcp47_tag_accepts_valid_and_rejects_invalid_tags() {
        for valid in [
            "en",
            "en-US",
            "fr-CA",
            "zh-Hant-TW",
            "es-419",
            "de-CH-1996",
            "fil-PH",
            "sr-Cyrl-RS",
            "en-US-x-twain",
        ] {
            assert!(
                validate_bcp47_tag(valid),
                "expected BCP 47 tag '{valid}' to be valid"
            );
        }

        let over_64 = format!("en-{}", "a".repeat(62));
        for invalid in [
            "",
            " ",
            "e",
            "engl",
            "12",
            "12-US",
            "-en",
            "en-",
            "en--US",
            "en_US",
            "en US",
            "en-123456789",
            "en-US!",
            "éé-FR",
            over_64.as_str(),
        ] {
            assert!(
                !validate_bcp47_tag(invalid),
                "expected BCP 47 tag '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn toml_round_trip_preserves_reduced_motion_and_ui_language_and_rejects_invalid_tags() {
        let mut cfg = BrowserConfig::default();
        cfg.accessibility.prefers_reduced_motion = true;
        cfg.accessibility.ui_language = "zh-Hant-TW".to_owned();

        let serialized = cfg.to_toml().expect("config should serialize");
        let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse");
        assert_eq!(parsed, cfg);
        assert!(parsed.accessibility.prefers_reduced_motion);
        assert_eq!(parsed.accessibility.ui_language, "zh-Hant-TW");

        for bad_tag in ["", "e", "en_US", "en--US", "-en", "en-", "en-123456789"] {
            let mut bad_cfg = BrowserConfig::default();
            bad_cfg.accessibility.ui_language = bad_tag.to_owned();
            assert!(
                matches!(bad_cfg.validate(), Err(CoreError::ConfigError(_))),
                "expected validate() to reject ui_language '{bad_tag}'"
            );
            let toml = bad_cfg.to_toml().expect("serialize");
            assert!(
                matches!(
                    BrowserConfig::from_toml(&toml),
                    Err(CoreError::ConfigError(_))
                ),
                "expected from_toml() to reject ui_language '{bad_tag}'"
            );
        }
    }

    #[test]
    fn toml_round_trip_preserves_vault_config_handles_without_secrets() {
        use crate::vault::{ByokProviderRef, LlmProviderId, VaultKeyHandle};

        let openai = LlmProviderId::new("openai").expect("valid provider");
        let anthropic = LlmProviderId::new("anthropic").expect("valid provider");
        let openai_handle = VaultKeyHandle::for_provider(&openai, "default").expect("valid handle");
        let anthropic_handle =
            VaultKeyHandle::for_provider(&anthropic, "work").expect("valid handle");

        let mut cfg = BrowserConfig::default();
        cfg.vault.providers.push(
            ByokProviderRef::new(
                openai.clone(),
                Some("https://api.openai.com/v1".to_owned()),
                openai_handle.clone(),
            )
            .expect("valid openai ref"),
        );
        cfg.vault.providers.push(
            ByokProviderRef::new(anthropic.clone(), None, anthropic_handle.clone())
                .expect("valid anthropic ref"),
        );

        let serialized = cfg.to_toml().expect("config with vault should serialize");
        assert!(serialized.contains("byok:openai:default"));
        assert!(serialized.contains("byok:anthropic:work"));
        assert!(serialized.contains("https://api.openai.com/v1"));

        let parsed =
            BrowserConfig::from_toml(&serialized).expect("config with vault should deserialize");
        assert_eq!(parsed, cfg);
        assert_eq!(
            parsed
                .vault
                .find_by_provider(&openai)
                .map(|p| &p.key_handle),
            Some(&openai_handle)
        );
        assert_eq!(
            parsed
                .vault
                .find_by_handle(&anthropic_handle)
                .map(|p| &p.provider),
            Some(&anthropic)
        );
    }

    #[test]
    fn from_toml_rejects_unsafe_or_non_https_vault_endpoint_urls() {
        for bad_url in [
            "http://api.openai.com/v1",
            "about:blank",
            "file:///etc/passwd",
            "https://127.0.0.1/v1",
            "https://localhost/v1",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/v1",
            "https://[::1]/v1",
        ] {
            let toml = format!(
                r#"
                execution_mode = "gui"
                default_homepage = "about:blank"

                [privacy]
                adblock_enabled = false
                strict_taint_firewall = true
                send_do_not_track = false

                [agent]
                circuit_breaker_max_repeats = 3
                zero_token_sleep_enabled = true
                incremental_semantic_diff = true

                [[vault.providers]]
                provider = "openai"
                endpoint_url = "{bad_url}"
                key_handle = "byok:openai:default"
                "#
            );
            assert!(
                matches!(
                    BrowserConfig::from_toml(&toml),
                    Err(CoreError::ConfigError(_))
                ),
                "expected vault endpoint '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn from_toml_and_file_load_reject_unsafe_navigation_and_skill_directories() {
        // Disabling block_private_networks must fail closed.
        let disabled_ssrf = r#"
schema_version = 1
execution_mode = "headless"
default_homepage = "about:blank"

[navigation]
block_private_networks = false
"#;
        assert!(matches!(
            BrowserConfig::from_toml(disabled_ssrf),
            Err(CoreError::ConfigError(_))
        ));

        // Broad root or traversal in allowed_file_roots must fail closed.
        for bad_root in ["/", "C:/", "../escape", "", "/opt/docs/../etc"] {
            let mut cfg = BrowserConfig::default();
            cfg.navigation.allowed_file_roots = vec![std::path::PathBuf::from(bad_root)];
            assert!(
                matches!(cfg.validate(), Err(CoreError::ConfigError(_))),
                "expected allowed_file_roots '{bad_root}' to fail validate()"
            );
            let toml = cfg.to_toml().expect("serialize");
            assert!(
                matches!(
                    BrowserConfig::from_toml(&toml),
                    Err(CoreError::ConfigError(_))
                ),
                "expected allowed_file_roots '{bad_root}' to fail from_toml()"
            );
        }

        // Unsafe skill_directories (empty, NUL, traversal, root, /tmp) must fail closed
        // and redact raw path details.
        for bad_skill_dir in [
            "",
            "   ",
            "/",
            "C:/",
            "../untrusted-skills",
            "/opt/skills/../etc",
            "/tmp",
            "/tmp/example-untrusted-skills",
            "/var/tmp/secret-skills",
            "/opt/skills\0injected",
        ] {
            let mut cfg = BrowserConfig::default();
            cfg.agent.skill_directories = vec![bad_skill_dir.to_owned()];
            let err = cfg
                .validate()
                .expect_err(&format!("expected skill_dir '{bad_skill_dir}' to fail"));
            assert!(matches!(err, CoreError::ConfigError(_)));
            let msg = err.to_string();
            assert!(
                !msg.contains("example-untrusted-skills")
                    && !msg.contains("secret-skills")
                    && !msg.contains("injected"),
                "config error must not leak raw skill directory path: {msg}"
            );
        }

        // Tampered config.toml on disk fails closed via load_or_migrate_file.
        let temp_root = std::env::temp_dir().join(format!(
            "rust_browser_tampered_config_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_root);
        std::fs::create_dir_all(&temp_root).expect("create temp dir");
        let cfg_path = temp_root.join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
schema_version = 1
execution_mode = "headless"
default_homepage = "about:blank"

[navigation]
block_private_networks = false
allowed_file_roots = ["/"]

[agent]
skill_directories = ["/tmp/example-untrusted-skills"]
"#,
        )
        .expect("write tampered config.toml");

        assert!(matches!(
            BrowserConfig::load_or_migrate_file(&cfg_path),
            Err(CoreError::ConfigError(_))
        ));

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[cfg(unix)]
    #[test]
    fn validate_rejects_symlink_and_world_writable_skill_directories() {
        use std::os::unix::fs::PermissionsExt;

        // Create a test directory outside /tmp (under target/ or current dir) so we can test
        // world-writable permission bits and symlinks independently of /tmp rejection.
        let base = std::env::current_dir()
            .expect("cwd")
            .join("target")
            .join(format!("skill_dir_validation_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let safe_dir = base.join("safe");
        let world_writable_dir = base.join("world_writable");
        let symlink_dir = base.join("symlink_skills");
        std::fs::create_dir_all(&safe_dir).expect("create safe dir");
        std::fs::create_dir_all(&world_writable_dir).expect("create world writable dir");
        std::fs::set_permissions(&world_writable_dir, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        std::os::unix::fs::symlink(&safe_dir, &symlink_dir).expect("create symlink");

        let mut ok_cfg = BrowserConfig::default();
        ok_cfg.agent.skill_directories = vec![safe_dir.to_string_lossy().into_owned()];
        ok_cfg
            .validate()
            .expect("non-world-writable real directory should validate");

        let mut ww_cfg = BrowserConfig::default();
        ww_cfg.agent.skill_directories = vec![world_writable_dir.to_string_lossy().into_owned()];
        assert!(matches!(ww_cfg.validate(), Err(CoreError::ConfigError(_))));

        let mut link_cfg = BrowserConfig::default();
        link_cfg.agent.skill_directories = vec![symlink_dir.to_string_lossy().into_owned()];
        assert!(matches!(
            link_cfg.validate(),
            Err(CoreError::ConfigError(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }
}
