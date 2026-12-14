use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::device::DeviceFormFactor;
use crate::error::CoreError;

/// Minimum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MIN_CIRCUIT_BREAKER_REPEATS: u32 = 1;

/// Maximum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MAX_CIRCUIT_BREAKER_REPEATS: u32 = 20;

/// Returns `true` if an IPv4 address targets loopback, private, link-local, or otherwise non-public space.
fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_reserved = octets[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_reserved
}

/// Returns `true` if an IPv6 address targets loopback, link-local, unique-local, multicast,
/// unspecified, or a forbidden IPv4-mapped/IPv4-compatible address.
fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let first_segment = ip.segments()[0];
    let is_unique_local = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;

    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_ipv4(v4);
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
}

/// Validates that a URL is safe for browser navigation, homepages, bookmarks, or history entries.
///
/// Permits only `about:blank` or `http://` / `https://` URLs targeting public, non-loopback,
/// non-private, and non-link-local hosts.
pub fn validate_safe_url(raw: &str) -> Result<(), CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError("URL must not be empty".to_owned()));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(CoreError::ConfigError(
            "URL must not contain control characters".to_owned(),
        ));
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }

    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' uses a disallowed scheme; only 'about:blank', 'http://', and 'https://' are permitted"
        )));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' is missing a host"
        )));
    }
    if authority.contains('\\') || authority.chars().any(char::is_whitespace) {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' contains invalid characters in authority"
        )));
    }

    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if hostport.is_empty() {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' is missing a host"
        )));
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
            return Err(CoreError::ConfigError(format!(
                "URL '{trimmed}' has an unterminated IPv6 literal"
            )));
        };
        if !remainder.is_empty() {
            let Some(port_str) = remainder.strip_prefix(':') else {
                return Err(CoreError::ConfigError(format!(
                    "URL '{trimmed}' has an invalid IPv6 host/port separator"
                )));
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return Err(CoreError::ConfigError(format!(
                    "URL '{trimmed}' has an invalid port"
                )));
            }
        }
        if ipv6_str.contains('%') {
            return Err(CoreError::ConfigError(format!(
                "URL '{trimmed}' uses a zone-scoped IPv6 address"
            )));
        }
        let ip = ipv6_str.parse::<Ipv6Addr>().map_err(|_| {
            CoreError::ConfigError(format!("URL '{trimmed}' has an invalid IPv6 address"))
        })?;
        if is_forbidden_ipv6(ip) {
            return Err(CoreError::ConfigError(format!(
                "URL '{trimmed}' targets a forbidden IPv6 address"
            )));
        }
        return Ok(());
    }

    let host = match hostport.rsplit_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return Err(CoreError::ConfigError(format!(
                    "URL '{trimmed}' has an invalid port or unbracketed IPv6 host"
                )));
            }
            h
        }
        None => hostport,
    };

    if host.is_empty() || host.contains([':', '[', ']', '%']) {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' has an invalid host"
        )));
    }

    let normalized = host.to_ascii_lowercase();
    let normalized = normalized.trim_end_matches('.');
    if normalized.is_empty() {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' has an empty host"
        )));
    }

    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
    {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' targets a loopback hostname"
        )));
    }

    if let Ok(ipv4) = normalized.parse::<Ipv4Addr>() {
        if is_forbidden_ipv4(ipv4) {
            return Err(CoreError::ConfigError(format!(
                "URL '{trimmed}' targets a forbidden IPv4 address"
            )));
        }
        return Ok(());
    }

    if normalized.split('.').any(str::is_empty) {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' contains an empty domain label"
        )));
    }

    // Reject non-canonical numeric IPv4 representations (decimal, octal, hex, or shorthand
    // forms like 127.1, 0177.0.0.1, 0x7f000001, or 2130706433). Valid public DNS TLDs
    // never begin with an ASCII digit.
    if normalized
        .rsplit('.')
        .next()
        .is_some_and(|last_label| last_label.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    {
        return Err(CoreError::ConfigError(format!(
            "URL '{trimmed}' uses a non-canonical numeric host"
        )));
    }

    Ok(())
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
    /// Validates security-critical policy bounds and URL safety on this configuration.
    pub fn validate(&self) -> Result<(), CoreError> {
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

        Ok(())
    }

    /// Parses and validates a [`BrowserConfig`] from a TOML string.
    pub fn from_toml(input: &str) -> Result<Self, CoreError> {
        let config: Self =
            toml::from_str(input).map_err(|err| CoreError::ConfigError(err.to_string()))?;
        config.validate()?;
        Ok(config)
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
}
