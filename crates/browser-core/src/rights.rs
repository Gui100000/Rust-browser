//! Pure-Rust web rights, crawler opt-out, and Text and Data Mining (TDM) reservation policy.
//!
//! Implements zero-FFI, `--no-default-features`-compatible parsing and evaluation for:
//! - RFC 9309 `robots.txt` (`User-agent`, `Allow`, `Disallow`, `*`/`$` wildcards, longest-match
//!   precedence with `Allow` tie-breaking).
//! - W3C `/.well-known/tdmrep.json` (`location`, `tdm-reservation`, `tdm-policy`).
//! - HTTP response headers (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`).
//! - HTML `<head>` metadata (`<meta name="robots">`, `<meta name="tdm-reservation">`,
//!   `<meta name="tdm-policy">`, `<meta name="copyright">`, `<link rel="license">`).
//!
//! Interactive human browsing ([`ControlMode::HumanGui`]) is never blocked by crawler or TDM
//! opt-outs, whereas automated browsing and LLM grounding modes fail closed whenever an opt-out
//! applies or origin rights cannot be fetched/parsed.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::handoff::ControlMode;

/// Default user-agent product token used by [`RightsPolicyEvaluator`].
pub const DEFAULT_RIGHTS_USER_AGENT: &str = "RustBrowser";

/// Default maximum number of origins cached in [`RightsPolicyEvaluator`].
pub const DEFAULT_RIGHTS_CACHE_MAX_ENTRIES: usize = 256;

/// Default time-to-live for cached origin rights bundles (5 minutes).
pub const DEFAULT_RIGHTS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Maximum nesting depth permitted by the built-in Pure-Rust JSON parser for `tdmrep.json`.
const MAX_JSON_DEPTH: usize = 64;

/// Structured rights, crawler opt-out, TDM reservation, and licensing metadata for a document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsMetadata {
    /// W3C TDM Reservation Protocol flag (`true` = `tdm-reservation: 1`, `false` = `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdm_reservation: Option<bool>,
    /// Optional W3C TDM Policy URI or identifier (`TDM-Policy` / `tdm-policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdm_policy: Option<String>,
    /// Whether the `noai` directive was declared in HTTP headers or HTML `<meta>` tags.
    #[serde(default)]
    pub noai: bool,
    /// Whether the `noimageai` directive was declared in HTTP headers or HTML `<meta>` tags.
    #[serde(default)]
    pub noimageai: bool,
    /// Whether the `noindex` directive was declared.
    #[serde(default)]
    pub noindex: bool,
    /// Whether the `nofollow` directive was declared.
    #[serde(default)]
    pub nofollow: bool,
    /// Optional copyright statement extracted from `<meta name="copyright">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copyright: Option<String>,
    /// Optional license URI extracted from `<link rel="license" href="...">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_url: Option<String>,
    /// Optional result of evaluating origin `robots.txt` for this URL (`Some(false)` = disallowed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robots_allowed: Option<bool>,
    /// Normalized raw robots directive tokens observed in headers or `<meta>` tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_robots_directives: Vec<String>,
}

impl RightsMetadata {
    /// Returns `true` when no rights directives, TDM flags, or license/copyright fields are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tdm_reservation.is_none()
            && self.tdm_policy.is_none()
            && !self.noai
            && !self.noimageai
            && !self.noindex
            && !self.nofollow
            && self.copyright.is_none()
            && self.license_url.is_none()
            && self.robots_allowed.is_none()
            && self.raw_robots_directives.is_empty()
    }

    /// Parses rights directives from a map of HTTP response headers for `user_agent`.
    ///
    /// Recognizes `X-Robots-Tag`, `TDM-Reservation`, and `TDM-Policy` case-insensitively.
    #[must_use]
    pub fn from_http_headers(headers: &BTreeMap<String, String>, user_agent: &str) -> Self {
        let mut meta = Self::default();
        meta.apply_http_headers(headers, user_agent);
        meta
    }

    /// Applies HTTP response headers (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`) into `self`.
    pub fn apply_http_headers(&mut self, headers: &BTreeMap<String, String>, user_agent: &str) {
        for (name, value) in headers {
            let lower = name.trim().to_ascii_lowercase();
            match lower.as_str() {
                "x-robots-tag" => self.apply_robots_tag(value, user_agent),
                "tdm-reservation" => {
                    if let Some(reserved) = parse_tdm_reservation_str(value) {
                        self.tdm_reservation = Some(reserved);
                    }
                }
                "tdm-policy" => {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        self.tdm_policy = Some(trimmed.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    /// Applies a single `X-Robots-Tag` header value (which may contain an optional `<bot>:` prefix
    /// and comma-separated directives) for `user_agent`.
    pub fn apply_robots_tag(&mut self, header_value: &str, user_agent: &str) {
        let trimmed = header_value.trim();
        if trimmed.is_empty() {
            return;
        }

        // Check for optional `<bot-name>: <directives>` prefix, avoiding parameterized
        // directives such as `unavailable_after: ...` or `max-snippet: ...`.
        let directives_part = if let Some((prefix, rest)) = trimmed.split_once(':') {
            let candidate = prefix.trim();
            if !candidate.is_empty()
                && !candidate.contains([',', ' ', '\t'])
                && !is_parameterized_robots_directive(candidate)
            {
                if !user_agent_matches_token(user_agent, candidate) {
                    return;
                }
                rest
            } else {
                trimmed
            }
        } else {
            trimmed
        };

        self.apply_robots_directives(directives_part);
    }

    /// Applies comma-separated robots directives (`noai`, `noimageai`, `noindex`, `nofollow`, `none`).
    pub fn apply_robots_directives(&mut self, directives: &str) {
        for raw_token in directives.split(',') {
            let token = raw_token.trim();
            if token.is_empty() {
                continue;
            }
            let lower = token.to_ascii_lowercase();
            let directive_name = lower
                .split_once(':')
                .map_or(lower.as_str(), |(name, _)| name.trim());

            if !self.raw_robots_directives.iter().any(|d| d == &lower) {
                self.raw_robots_directives.push(lower.clone());
            }

            match directive_name {
                "noai" => self.noai = true,
                "noimageai" => self.noimageai = true,
                "noindex" => self.noindex = true,
                "nofollow" => self.nofollow = true,
                "none" => {
                    self.noindex = true;
                    self.nofollow = true;
                }
                _ => {}
            }
        }
    }

    /// Applies an HTML `<meta name="..." content="...">` tag for `user_agent`.
    ///
    /// Supports `robots` (and bot-specific `<meta name="<user-agent>">`), `tdm-reservation`,
    /// `tdm-policy`, and `copyright`.
    pub fn apply_meta_tag(&mut self, name: &str, content: &str, user_agent: &str) {
        let lower_name = name.trim().to_ascii_lowercase();
        let trimmed_content = content.trim();
        if lower_name.is_empty() || trimmed_content.is_empty() {
            return;
        }

        match lower_name.as_str() {
            "robots" => self.apply_robots_directives(trimmed_content),
            "tdm-reservation" => {
                if let Some(reserved) = parse_tdm_reservation_str(trimmed_content) {
                    self.tdm_reservation = Some(reserved);
                }
            }
            "tdm-policy" => {
                self.tdm_policy = Some(trimmed_content.to_owned());
            }
            "copyright" => {
                self.copyright = Some(trimmed_content.to_owned());
            }
            other => {
                // Support bot-specific `<meta name="RustBrowser" content="noai">`.
                if user_agent_matches_token(user_agent, other) {
                    self.apply_robots_directives(trimmed_content);
                }
            }
        }
    }

    /// Merges a more-specific metadata layer (`other`) into `self`.
    ///
    /// Restrictive directives (`noai`, `noimageai`, `noindex`, `nofollow`) combine via logical OR,
    /// while explicit `tdm_reservation`, `tdm_policy`, `copyright`, and `license_url` from `other`
    /// override unset or lower-precedence values (preserving fail-closed `tdm_reservation = Some(true)`
    /// unless overridden by an explicit `Some(false)` from a higher-precedence page header/meta).
    pub fn merge_from(&mut self, other: &Self) {
        if other.tdm_reservation.is_some() {
            self.tdm_reservation = other.tdm_reservation;
        }
        if other.tdm_policy.is_some() {
            self.tdm_policy.clone_from(&other.tdm_policy);
        }
        self.noai |= other.noai;
        self.noimageai |= other.noimageai;
        self.noindex |= other.noindex;
        self.nofollow |= other.nofollow;
        if other.copyright.is_some() {
            self.copyright.clone_from(&other.copyright);
        }
        if other.license_url.is_some() {
            self.license_url.clone_from(&other.license_url);
        }
        if let Some(other_allowed) = other.robots_allowed {
            self.robots_allowed = match self.robots_allowed {
                Some(false) => Some(false),
                _ => Some(other_allowed),
            };
        }
        for token in &other.raw_robots_directives {
            if !self.raw_robots_directives.iter().any(|d| d == token) {
                self.raw_robots_directives.push(token.clone());
            }
        }
    }
}

/// Policy enforcement decision returned by [`RightsPolicyEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RightsDecision {
    /// Navigation and automated ingestion/grounding are permitted.
    Allow,
    /// Textual grounding is permitted, but image assets must be omitted/redacted (`noimageai`).
    DisallowImageAi,
    /// Automated navigation, scraping, or LLM grounding is blocked by publisher rights policy.
    BlockAutomatedIngestion {
        /// Human-readable reason explaining why automated ingestion was blocked.
        reason: String,
    },
}

impl RightsDecision {
    /// Returns `true` if automated ingestion is completely blocked.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::BlockAutomatedIngestion { .. })
    }
}

/// Kind of rule inside an RFC 9309 `robots.txt` group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RobotsRuleKind {
    /// `Allow: <pattern>` rule.
    Allow,
    /// `Disallow: <pattern>` rule.
    Disallow,
}

/// Single `Allow` or `Disallow` path rule parsed from `robots.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsRule {
    /// Whether this rule permits or forbids matching paths.
    pub kind: RobotsRuleKind,
    /// Path pattern supporting `*` and trailing `$` wildcards per RFC 9309.
    pub pattern: String,
}

/// Logical `User-agent` group parsed from `robots.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsGroup {
    /// One or more `User-agent` product tokens associated with this group.
    pub user_agents: Vec<String>,
    /// `Allow` and `Disallow` rules declared in this group.
    pub rules: Vec<RobotsRule>,
}

/// Parsed RFC 9309 `robots.txt` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsTxt {
    /// Parsed `User-agent` rule groups in declaration order.
    pub groups: Vec<RobotsGroup>,
}

impl RobotsTxt {
    /// Parses a raw RFC 9309 `robots.txt` text payload.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let mut groups: Vec<RobotsGroup> = Vec::new();
        let mut current_agents: Vec<String> = Vec::new();
        let mut current_rules: Vec<RobotsRule> = Vec::new();
        let mut seen_rule_in_group = false;

        for raw_line in stripped.lines() {
            let without_comment = raw_line
                .split_once('#')
                .map_or(raw_line, |(before, _)| before);
            let line = without_comment.trim();
            if line.is_empty() {
                continue;
            }
            let Some((field_raw, value_raw)) = line.split_once(':') else {
                continue;
            };
            let field = field_raw.trim().to_ascii_lowercase();
            let value = value_raw.trim();

            match field.as_str() {
                "user-agent" => {
                    if value.is_empty() {
                        continue;
                    }
                    if seen_rule_in_group && !current_agents.is_empty() {
                        groups.push(RobotsGroup {
                            user_agents: std::mem::take(&mut current_agents),
                            rules: std::mem::take(&mut current_rules),
                        });
                        seen_rule_in_group = false;
                    }
                    current_agents.push(value.to_owned());
                }
                "allow" => {
                    if current_agents.is_empty() {
                        continue;
                    }
                    seen_rule_in_group = true;
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RobotsRuleKind::Allow,
                            pattern: value.to_owned(),
                        });
                    }
                }
                "disallow" => {
                    if current_agents.is_empty() {
                        continue;
                    }
                    seen_rule_in_group = true;
                    // Per RFC 9309, an empty `Disallow:` directive has no disallow effect.
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RobotsRuleKind::Disallow,
                            pattern: value.to_owned(),
                        });
                    }
                }
                _ => {
                    // Ignore unknown extensions such as Sitemap or Crawl-delay.
                }
            }
        }

        if !current_agents.is_empty() {
            groups.push(RobotsGroup {
                user_agents: current_agents,
                rules: current_rules,
            });
        }

        Self { groups }
    }

    /// Evaluates whether `user_agent` is allowed to access `path` (path + optional `?query`)
    /// according to RFC 9309 specificity and longest-match rules.
    #[must_use]
    pub fn is_allowed(&self, user_agent: &str, path: &str) -> bool {
        let normalized_path = normalize_request_path(path);
        let product_token = extract_product_token(user_agent).to_ascii_lowercase();

        // RFC 9309 §2.2.1: select the most specific matching user-agent token (longest match),
        // falling back to `*` if no specific product token matches.
        let mut best_specific_len = 0usize;
        for group in &self.groups {
            for agent in &group.user_agents {
                let candidate = agent.trim().to_ascii_lowercase();
                if candidate == "*" || candidate.is_empty() {
                    continue;
                }
                if product_token == candidate || product_token.starts_with(&candidate) {
                    best_specific_len = best_specific_len.max(candidate.len());
                }
            }
        }

        let mut applicable_rules: Vec<&RobotsRule> = Vec::new();
        for group in &self.groups {
            let group_matches = if best_specific_len > 0 {
                group.user_agents.iter().any(|agent| {
                    let candidate = agent.trim().to_ascii_lowercase();
                    candidate != "*"
                        && candidate.len() == best_specific_len
                        && (product_token == candidate || product_token.starts_with(&candidate))
                })
            } else {
                group.user_agents.iter().any(|agent| agent.trim() == "*")
            };
            if group_matches {
                applicable_rules.extend(group.rules.iter());
            }
        }

        // RFC 9309 §2.2.2: longest matching pattern wins; on equal length, Allow wins over Disallow.
        let mut winning: Option<(usize, RobotsRuleKind)> = None;
        for rule in applicable_rules {
            if wildcard_path_matches(&rule.pattern, &normalized_path) {
                let match_len = rule.pattern.len();
                let should_replace = match winning {
                    None => true,
                    Some((best_len, best_kind)) => {
                        match_len > best_len
                            || (match_len == best_len
                                && best_kind == RobotsRuleKind::Disallow
                                && rule.kind == RobotsRuleKind::Allow)
                    }
                };
                if should_replace {
                    winning = Some((match_len, rule.kind));
                }
            }
        }

        !matches!(winning, Some((_, RobotsRuleKind::Disallow)))
    }
}

/// Single rule parsed from a W3C `/.well-known/tdmrep.json` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdmRepRule {
    /// Path pattern (supporting `*` and trailing `$` wildcards) to which this rule applies.
    pub location: String,
    /// Whether Text and Data Mining rights are reserved (`true` for `1`, `false` for `0`).
    #[serde(rename = "tdm-reservation")]
    pub tdm_reservation: bool,
    /// Optional URI referencing the publisher's TDM licensing policy.
    #[serde(
        rename = "tdm-policy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tdm_policy: Option<String>,
}

/// Parsed W3C `/.well-known/tdmrep.json` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdmRep {
    /// Ordered list of TDM reservation rules.
    pub rules: Vec<TdmRepRule>,
}

impl TdmRep {
    /// Parses a W3C `/.well-known/tdmrep.json` JSON array using a strict Pure-Rust parser.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the JSON is malformed or does not represent an
    /// array of rule objects containing valid `location` and `tdm-reservation` fields.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let value = parse_json(stripped)?;
        let JsonValue::Array(items) = value else {
            return Err(CoreError::ConfigError(
                "tdmrep.json root must be a JSON array".to_owned(),
            ));
        };

        let mut rules = Vec::with_capacity(items.len());
        for (idx, item) in items.into_iter().enumerate() {
            let JsonValue::Object(map) = item else {
                return Err(CoreError::ConfigError(format!(
                    "tdmrep.json entry {idx} must be a JSON object"
                )));
            };

            let location = match map.get("location") {
                Some(JsonValue::String(s)) if !s.trim().is_empty() => s.clone(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing a non-empty string 'location'"
                    )));
                }
            };

            let tdm_reservation = match map.get("tdm-reservation") {
                Some(JsonValue::Number(n)) => match n.as_str() {
                    "1" => true,
                    "0" => false,
                    _ => {
                        return Err(CoreError::ConfigError(format!(
                            "tdmrep.json entry {idx} has invalid numeric 'tdm-reservation': {n}"
                        )));
                    }
                },
                Some(JsonValue::String(s)) => parse_tdm_reservation_str(s).ok_or_else(|| {
                    CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} has invalid string 'tdm-reservation': {s}"
                    ))
                })?,
                Some(JsonValue::Bool(b)) => *b,
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing 'tdm-reservation'"
                    )));
                }
            };

            let tdm_policy = match map.get("tdm-policy") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    }
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} has non-string 'tdm-policy'"
                    )));
                }
            };

            rules.push(TdmRepRule {
                location,
                tdm_reservation,
                tdm_policy,
            });
        }

        Ok(Self { rules })
    }

    /// Evaluates the first matching rule in array order for `path` per W3C TDMRep.
    #[must_use]
    pub fn match_path(&self, path: &str) -> Option<&TdmRepRule> {
        let normalized_path = normalize_request_path(path);
        self.rules
            .iter()
            .find(|rule| wildcard_path_matches(&rule.location, &normalized_path))
    }
}

/// Raw origin-level rights documents fetched for a web origin (`scheme://host[:port]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRightsBundle {
    /// Raw contents of `/robots.txt`, if present (`HTTP 200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robots_txt: Option<String>,
    /// Raw contents of `/.well-known/tdmrep.json`, if present (`HTTP 200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdmrep_json: Option<String>,
}

/// Pluggable origin-level rights document fetcher (`robots.txt` and `/.well-known/tdmrep.json`).
///
/// Implementations must be `Send + Sync` so [`RightsPolicyEvaluator`] can be shared across
/// orchestrator and worker threads.
pub trait RightsOriginFetcher: Send + Sync {
    /// Fetches raw origin rights documents for a normalized origin (e.g. `"https://example.org"`).
    ///
    /// Returning `Err(_)` causes [`RightsPolicyEvaluator`] to fail closed for automated modes.
    fn fetch_origin_rights(&self, origin: &str) -> Result<OriginRightsBundle, CoreError>;
}

/// Deterministic offline [`RightsOriginFetcher`] for `--no-default-features` mobile builds and tests.
///
/// Serves pre-seeded in-memory origin rights bundles without performing any network I/O, and
/// returns an empty [`OriginRightsBundle`] for unseeded origins.
#[derive(Debug, Clone, Default)]
pub struct OfflineRightsFetcher {
    origins: BTreeMap<String, OriginRightsBundle>,
}

impl OfflineRightsFetcher {
    /// Creates an empty offline fetcher with no pre-seeded origin rules.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an offline [`OriginRightsBundle`] for `origin` (normalized to lowercase
    /// `scheme://host[:port]`).
    #[must_use]
    pub fn with_origin(mut self, origin: impl AsRef<str>, bundle: OriginRightsBundle) -> Self {
        let key = normalize_origin_key(origin.as_ref());
        self.origins.insert(key, bundle);
        self
    }

    /// Inserts or replaces an offline [`OriginRightsBundle`] in place.
    pub fn insert_origin(&mut self, origin: impl AsRef<str>, bundle: OriginRightsBundle) {
        let key = normalize_origin_key(origin.as_ref());
        self.origins.insert(key, bundle);
    }
}

impl RightsOriginFetcher for OfflineRightsFetcher {
    fn fetch_origin_rights(&self, origin: &str) -> Result<OriginRightsBundle, CoreError> {
        let key = normalize_origin_key(origin);
        Ok(self.origins.get(&key).cloned().unwrap_or_default())
    }
}

#[derive(Debug, Clone)]
struct CachedOriginEntry {
    fetched_at: Instant,
    robots: Option<RobotsTxt>,
    tdmrep: Option<Result<TdmRep, String>>,
}

/// Unified rights policy evaluator with a bounded in-memory TTL cache for origin rights documents.
///
/// Enforces publisher opt-outs (`robots.txt`, `/.well-known/tdmrep.json`, HTTP headers, and HTML
/// `<meta>` directives) for automated and grounding modes while never blocking interactive human
/// browsing in [`ControlMode::HumanGui`].
pub struct RightsPolicyEvaluator {
    user_agent: String,
    fetcher: Arc<dyn RightsOriginFetcher>,
    cache: Mutex<HashMap<String, CachedOriginEntry>>,
    max_cache_entries: usize,
    cache_ttl: Duration,
}

impl std::fmt::Debug for RightsPolicyEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RightsPolicyEvaluator")
            .field("user_agent", &self.user_agent)
            .field("max_cache_entries", &self.max_cache_entries)
            .field("cache_ttl", &self.cache_ttl)
            .finish_non_exhaustive()
    }
}

impl Default for RightsPolicyEvaluator {
    fn default() -> Self {
        Self::new(
            DEFAULT_RIGHTS_USER_AGENT,
            Arc::new(OfflineRightsFetcher::new()),
        )
    }
}

impl RightsPolicyEvaluator {
    /// Creates a new [`RightsPolicyEvaluator`] using `user_agent`, `fetcher`, and default cache
    /// bounds ([`DEFAULT_RIGHTS_CACHE_MAX_ENTRIES`], [`DEFAULT_RIGHTS_CACHE_TTL`]).
    #[must_use]
    pub fn new(user_agent: impl Into<String>, fetcher: Arc<dyn RightsOriginFetcher>) -> Self {
        Self {
            user_agent: user_agent.into(),
            fetcher,
            cache: Mutex::new(HashMap::new()),
            max_cache_entries: DEFAULT_RIGHTS_CACHE_MAX_ENTRIES,
            cache_ttl: DEFAULT_RIGHTS_CACHE_TTL,
        }
    }

    /// Creates a new [`RightsPolicyEvaluator`] with explicit cache capacity and TTL bounds.
    #[must_use]
    pub fn with_cache_config(
        user_agent: impl Into<String>,
        fetcher: Arc<dyn RightsOriginFetcher>,
        max_cache_entries: usize,
        cache_ttl: Duration,
    ) -> Self {
        Self {
            user_agent: user_agent.into(),
            fetcher,
            cache: Mutex::new(HashMap::new()),
            max_cache_entries,
            cache_ttl,
        }
    }

    /// Returns the configured user-agent string.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Clears all cached origin rights entries.
    pub fn clear_cache(&self) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Returns the current number of entries stored in the in-memory origin cache.
    #[must_use]
    pub fn cache_len(&self) -> usize {
        let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    /// Evaluates a target `url` under `mode` with optional page-level [`RightsMetadata`]
    /// (from HTTP headers and/or HTML `<meta>` directives).
    ///
    /// - [`ControlMode::HumanGui`] always returns [`RightsDecision::Allow`].
    /// - Automated and grounding modes fail closed if origin rights fetching/parsing fails,
    ///   if `robots.txt` disallows the path, if `tdm-reservation=1` applies, or if `noai` is set.
    /// - Returns [`RightsDecision::DisallowImageAi`] when `noimageai` applies without a full block.
    #[must_use]
    pub fn evaluate_url(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        if mode == ControlMode::HumanGui {
            return RightsDecision::Allow;
        }

        let mut combined = RightsMetadata::default();

        if let Some((origin, path)) = split_http_origin_and_path(url) {
            let entry = match self.get_or_fetch_origin(&origin) {
                Ok(entry) => entry,
                Err(err) => {
                    return RightsDecision::BlockAutomatedIngestion {
                        reason: format!("failed to fetch origin rights policy: {err}"),
                    };
                }
            };

            if let Some(robots) = &entry.robots {
                let allowed = robots.is_allowed(&self.user_agent, &path);
                combined.robots_allowed = Some(allowed);
                if !allowed {
                    return RightsDecision::BlockAutomatedIngestion {
                        reason: format!(
                            "URL path '{path}' is disallowed by robots.txt for user-agent '{}'",
                            self.user_agent
                        ),
                    };
                }
            }

            if let Some(tdm_result) = &entry.tdmrep {
                match tdm_result {
                    Ok(tdmrep) => {
                        if let Some(rule) = tdmrep.match_path(&path) {
                            combined.tdm_reservation = Some(rule.tdm_reservation);
                            if rule.tdm_policy.is_some() {
                                combined.tdm_policy.clone_from(&rule.tdm_policy);
                            }
                        }
                    }
                    Err(parse_err) => {
                        return RightsDecision::BlockAutomatedIngestion {
                            reason: format!("malformed tdmrep.json (fail-closed): {parse_err}"),
                        };
                    }
                }
            }
        }

        if let Some(page) = page_metadata {
            combined.merge_from(page);
        }

        Self::evaluate_metadata(mode, &combined)
    }

    /// Evaluates a [`RightsMetadata`] record under `mode` without performing origin fetches.
    #[must_use]
    pub fn evaluate_metadata(mode: ControlMode, metadata: &RightsMetadata) -> RightsDecision {
        if mode == ControlMode::HumanGui {
            return RightsDecision::Allow;
        }

        if metadata.robots_allowed == Some(false) {
            return RightsDecision::BlockAutomatedIngestion {
                reason: "automated ingestion disallowed by robots.txt".to_owned(),
            };
        }

        if metadata.noai {
            return RightsDecision::BlockAutomatedIngestion {
                reason: "automated ingestion blocked by 'noai' directive".to_owned(),
            };
        }

        if metadata.tdm_reservation == Some(true) {
            let reason = match &metadata.tdm_policy {
                Some(policy) => format!(
                    "automated ingestion blocked by TDM reservation (tdm-reservation=1; policy: {policy})"
                ),
                None => {
                    "automated ingestion blocked by TDM reservation (tdm-reservation=1)".to_owned()
                }
            };
            return RightsDecision::BlockAutomatedIngestion { reason };
        }

        if metadata.noimageai {
            return RightsDecision::DisallowImageAi;
        }

        RightsDecision::Allow
    }

    fn get_or_fetch_origin(&self, origin: &str) -> Result<CachedOriginEntry, CoreError> {
        let now = Instant::now();
        if self.max_cache_entries > 0 && !self.cache_ttl.is_zero() {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(origin)
                && now.saturating_duration_since(entry.fetched_at) < self.cache_ttl
            {
                return Ok(entry.clone());
            }
        }

        let bundle = self.fetcher.fetch_origin_rights(origin)?;
        let entry = CachedOriginEntry {
            fetched_at: Instant::now(),
            robots: bundle.robots_txt.as_deref().map(RobotsTxt::parse),
            tdmrep: bundle
                .tdmrep_json
                .as_deref()
                .map(|raw| TdmRep::parse(raw).map_err(|e| e.to_string())),
        };

        if self.max_cache_entries > 0 && !self.cache_ttl.is_zero() {
            let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            // Evict expired entries first.
            guard.retain(|_, v| now.saturating_duration_since(v.fetched_at) < self.cache_ttl);
            // If still at capacity and inserting a new key, evict the oldest entry.
            if !guard.contains_key(origin)
                && guard.len() >= self.max_cache_entries
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.fetched_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            guard.insert(origin.to_owned(), entry.clone());
        }

        Ok(entry)
    }
}

/// Extracts the HTTP/HTTPS `(origin, path_and_query)` pair from a URL.
///
/// Returns `None` for non-HTTP(S) URLs such as `about:blank` or `file://`.
#[must_use]
pub fn split_http_origin_and_path(url: &str) -> Option<(String, String)> {
    let trimmed = url.trim();
    let (scheme_raw, rest_after_colon) = trimmed.split_once(':')?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let after_slashes = rest_after_colon.strip_prefix("//")?;
    let authority_end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    let authority = &after_slashes[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let origin = format!("{scheme}://{}", authority.to_ascii_lowercase());

    let remainder = &after_slashes[authority_end..];
    let without_fragment = remainder
        .split_once('#')
        .map_or(remainder, |(before, _)| before);
    let path = if without_fragment.is_empty() {
        "/".to_owned()
    } else if without_fragment.starts_with('?') {
        format!("/{without_fragment}")
    } else {
        without_fragment.to_owned()
    };

    Some((origin, path))
}

fn normalize_origin_key(origin: &str) -> String {
    let trimmed = origin.trim().trim_end_matches('/');
    trimmed.to_ascii_lowercase()
}

fn normalize_request_path(path: &str) -> String {
    let without_fragment = path.split_once('#').map_or(path, |(before, _)| before);
    if without_fragment.is_empty() {
        "/".to_owned()
    } else if without_fragment.starts_with('/') {
        without_fragment.to_owned()
    } else {
        format!("/{without_fragment}")
    }
}

fn extract_product_token(user_agent: &str) -> &str {
    let trimmed = user_agent.trim();
    let end = trimmed
        .find(|c: char| c == '/' || c.is_whitespace())
        .unwrap_or(trimmed.len());
    &trimmed[..end]
}

fn user_agent_matches_token(user_agent: &str, token: &str) -> bool {
    let candidate = token.trim().to_ascii_lowercase();
    if candidate == "*" {
        return true;
    }
    if candidate.is_empty() {
        return false;
    }
    let product = extract_product_token(user_agent).to_ascii_lowercase();
    product == candidate || product.starts_with(&candidate)
}

fn is_parameterized_robots_directive(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "unavailable_after" | "max-snippet" | "max-image-preview" | "max-video-preview"
    )
}

fn parse_tdm_reservation_str(value: &str) -> Option<bool> {
    match value.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Matches a request `path` against a `robots.txt` / `tdmrep.json` pattern supporting `*`
/// (zero or more of any character) and trailing `$` (end-of-path anchor).
#[must_use]
pub fn wildcard_path_matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let (anchored_end, core_pattern) = match pattern.strip_suffix('$') {
        Some(stripped) => (true, stripped),
        None => (false, pattern),
    };

    let p_bytes = core_pattern.as_bytes();
    let s_bytes = path.as_bytes();
    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p_bytes.len() && p_bytes[pi] == s_bytes[si] {
            pi += 1;
            si += 1;
        } else if !anchored_end && pi == p_bytes.len() {
            // Prefix match succeeded before end of path.
            return true;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }

    pi == p_bytes.len()
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RFC 8259 JSON parser (zero external dependencies)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Result<JsonValue, CoreError> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::ConfigError(format!(
            "unexpected trailing characters in JSON at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CoreError::ConfigError(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(CoreError::ConfigError(
                "unexpected end of JSON input".to_owned(),
            ));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(CoreError::ConfigError(format!(
                "unexpected JSON byte '{}' at offset {}",
                other as char, self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, CoreError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(CoreError::ConfigError(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1; // skip '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CoreError> {
        self.pos += 1; // skip '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::ConfigError(format!(
                    "expected string key in JSON object at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CoreError::ConfigError(format!(
                    "expected ':' after JSON object key at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        self.pos += 1; // skip opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(CoreError::ConfigError(
                            "unterminated escape sequence in JSON string".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(CoreError::ConfigError(
                                        "unpaired high surrogate in JSON string".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CoreError::ConfigError(
                                        "invalid low surrogate in JSON string".to_owned(),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                char::from_u32(combined).ok_or_else(|| {
                                    CoreError::ConfigError(
                                        "invalid Unicode scalar in JSON string".to_owned(),
                                    )
                                })?
                            } else {
                                char::from_u32(u32::from(code)).ok_or_else(|| {
                                    CoreError::ConfigError(
                                        "invalid Unicode escape in JSON string".to_owned(),
                                    )
                                })?
                            };
                            out.push(ch);
                        }
                        _ => {
                            return Err(CoreError::ConfigError(format!(
                                "invalid escape '\\{}' in JSON string",
                                esc as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(CoreError::ConfigError(
                        "unescaped control character in JSON string".to_owned(),
                    ));
                }
                _ => {
                    let start = self.pos;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice =
                        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
                            CoreError::ConfigError("invalid UTF-8 in JSON string".to_owned())
                        })?;
                    out.push_str(slice);
                }
            }
        }
        Err(CoreError::ConfigError(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, CoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(CoreError::ConfigError(
                "truncated \\uXXXX escape in JSON string".to_owned(),
            ));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| CoreError::ConfigError("invalid \\uXXXX escape".to_owned()))?;
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| CoreError::ConfigError(format!("invalid hex escape '\\u{hex}'")))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, CoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::ConfigError(format!(
                    "invalid JSON number at offset {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::ConfigError(format!(
                    "invalid fractional JSON number at offset {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::ConfigError(format!(
                    "invalid exponent in JSON number at offset {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let num = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CoreError::ConfigError("invalid UTF-8 in JSON number".to_owned()))?;
        Ok(num.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn robots_txt_longest_match_and_allow_tie_break() {
        let robots = RobotsTxt::parse(
            "\u{feff}# Global rules\n\
             User-agent: *\n\
             Disallow: /private/\n\
             Allow: /private/public/\n\
             Disallow: /exact$\n\
             Disallow: /search*secret\n\
             Allow: /tie\n\
             Disallow: /tie\n",
        );

        assert!(robots.is_allowed("RustBrowser/1.0", "/"));
        assert!(!robots.is_allowed("RustBrowser/1.0", "/private/doc.html"));
        assert!(robots.is_allowed("RustBrowser/1.0", "/private/public/doc.html"));
        assert!(!robots.is_allowed("RustBrowser/1.0", "/exact"));
        assert!(robots.is_allowed("RustBrowser/1.0", "/exact/more"));
        assert!(!robots.is_allowed("RustBrowser/1.0", "/search?q=mysecret"));
        assert!(robots.is_allowed("RustBrowser/1.0", "/tie"));
    }

    #[test]
    fn robots_txt_specific_user_agent_overrides_wildcard_and_merges_groups() {
        let robots = RobotsTxt::parse(
            "User-agent: *\n\
             Disallow: /\n\
             \n\
             User-agent: RustBrowser\n\
             Allow: /docs/\n\
             \n\
             User-agent: rustbrowser\n\
             Disallow: /docs/internal/\n",
        );

        assert!(!robots.is_allowed("OtherBot", "/docs/guide"));
        assert!(robots.is_allowed("RustBrowser/2.0", "/docs/guide"));
        assert!(!robots.is_allowed("RustBrowser/2.0", "/docs/internal/secret"));
    }

    #[test]
    fn robots_txt_empty_disallow_allows_all() {
        let robots = RobotsTxt::parse("User-agent: *\nDisallow:\n");
        assert!(robots.is_allowed("RustBrowser", "/anything"));
    }

    #[test]
    fn tdmrep_json_parses_numeric_string_and_wildcard_rules() {
        let raw = r#"[
            {
                "location": "/open/*",
                "tdm-reservation": 0
            },
            {
                "location": "/articles/*",
                "tdm-reservation": 1,
                "tdm-policy": "https://publisher.example/tdm-policy.json"
            },
            {
                "location": "/legacy$",
                "tdm-reservation": "1"
            }
        ]"#;

        let tdmrep = TdmRep::parse(raw).expect("valid tdmrep.json should parse");
        assert_eq!(tdmrep.rules.len(), 3);

        let open = tdmrep
            .match_path("/open/page.html")
            .expect("matches /open/*");
        assert!(!open.tdm_reservation);
        assert_eq!(open.tdm_policy, None);

        let article = tdmrep
            .match_path("/articles/2026/rust.html")
            .expect("matches /articles/*");
        assert!(article.tdm_reservation);
        assert_eq!(
            article.tdm_policy.as_deref(),
            Some("https://publisher.example/tdm-policy.json")
        );

        assert!(tdmrep.match_path("/legacy").is_some());
        assert!(tdmrep.match_path("/legacy/extra").is_none());
    }

    #[test]
    fn tdmrep_json_rejects_malformed_payloads() {
        for invalid in [
            "",
            "{}",
            r#"[{"location": "/a"}]"#,
            r#"[{"tdm-reservation": 1}]"#,
            r#"[{"location": "/a", "tdm-reservation": 2}]"#,
            r#"[{"location": "/a", "tdm-reservation": 1},]"#,
        ] {
            assert!(
                TdmRep::parse(invalid).is_err(),
                "expected invalid tdmrep.json '{invalid}' to fail"
            );
        }
    }

    #[test]
    fn headers_and_meta_parse_noai_noimageai_noindex_and_tdm() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "X-Robots-Tag".to_owned(),
            "noimageai, noindex, unavailable_after: 2027-01-01".to_owned(),
        );
        headers.insert("TDM-Reservation".to_owned(), "1".to_owned());
        headers.insert(
            "TDM-Policy".to_owned(),
            "https://example.org/tdm.json".to_owned(),
        );

        let mut meta = RightsMetadata::from_http_headers(&headers, "RustBrowser/1.0");
        assert!(meta.noimageai);
        assert!(meta.noindex);
        assert!(!meta.noai);
        assert_eq!(meta.tdm_reservation, Some(true));
        assert_eq!(
            meta.tdm_policy.as_deref(),
            Some("https://example.org/tdm.json")
        );

        // Bot-specific X-Robots-Tag for a different bot must not apply.
        meta.apply_robots_tag("OtherBot: noai", "RustBrowser/1.0");
        assert!(!meta.noai);

        // Bot-specific X-Robots-Tag for our bot applies.
        meta.apply_robots_tag("RustBrowser: noai", "RustBrowser/1.0");
        assert!(meta.noai);

        meta.apply_meta_tag("copyright", "Copyright 2026 Example Corp", "RustBrowser");
        assert_eq!(
            meta.copyright.as_deref(),
            Some("Copyright 2026 Example Corp")
        );
    }

    #[test]
    fn evaluator_never_blocks_human_gui_and_blocks_automated_opt_outs() {
        let fetcher = OfflineRightsFetcher::new().with_origin(
            "https://publisher.example",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /blocked/\n".to_owned()),
                tdmrep_json: Some(
                    r#"[{"location": "/tdm/*", "tdm-reservation": 1, "tdm-policy": "https://publisher.example/policy"}]"#
                        .to_owned(),
                ),
            },
        );
        let evaluator = RightsPolicyEvaluator::new("RustBrowser/1.0", Arc::new(fetcher));

        // Human interactive browsing is NEVER blocked.
        assert_eq!(
            evaluator.evaluate_url(
                "https://publisher.example/blocked/page",
                ControlMode::HumanGui,
                None,
            ),
            RightsDecision::Allow
        );
        assert_eq!(
            evaluator.evaluate_url(
                "https://publisher.example/tdm/article",
                ControlMode::HumanGui,
                None,
            ),
            RightsDecision::Allow
        );

        // Automated modes are blocked by robots.txt and tdmrep.json.
        for mode in [
            ControlMode::AutonomousAgent,
            ControlMode::HeadlessGrounding,
            ControlMode::Collaborative,
        ] {
            assert!(
                evaluator
                    .evaluate_url("https://publisher.example/blocked/page", mode, None)
                    .is_blocked()
            );
            assert!(
                evaluator
                    .evaluate_url("https://publisher.example/tdm/article", mode, None)
                    .is_blocked()
            );
            assert_eq!(
                evaluator.evaluate_url("https://publisher.example/open/article", mode, None),
                RightsDecision::Allow
            );
        }

        // Page-level `noimageai` yields DisallowImageAi without blocking text grounding.
        let image_opt_out = RightsMetadata {
            noimageai: true,
            ..RightsMetadata::default()
        };
        assert_eq!(
            evaluator.evaluate_url(
                "https://publisher.example/open/article",
                ControlMode::HeadlessGrounding,
                Some(&image_opt_out),
            ),
            RightsDecision::DisallowImageAi
        );
    }

    struct CountingFetcher {
        calls: AtomicUsize,
        fail: bool,
    }

    impl RightsOriginFetcher for CountingFetcher {
        fn fetch_origin_rights(&self, _origin: &str) -> Result<OriginRightsBundle, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(CoreError::NavigationBlocked("network down".to_owned()));
            }
            Ok(OriginRightsBundle::default())
        }
    }

    #[test]
    fn evaluator_caches_origins_with_bounded_capacity_and_fails_closed_on_fetch_error() {
        let fetcher = Arc::new(CountingFetcher {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let evaluator = RightsPolicyEvaluator::with_cache_config(
            "RustBrowser",
            Arc::clone(&fetcher) as Arc<dyn RightsOriginFetcher>,
            2,
            Duration::from_secs(60),
        );

        assert_eq!(
            evaluator.evaluate_url("https://a.example/1", ControlMode::AutonomousAgent, None),
            RightsDecision::Allow
        );
        assert_eq!(
            evaluator.evaluate_url("https://a.example/2", ControlMode::AutonomousAgent, None),
            RightsDecision::Allow
        );
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        assert_eq!(evaluator.cache_len(), 1);

        let _ = evaluator.evaluate_url("https://b.example/1", ControlMode::AutonomousAgent, None);
        let _ = evaluator.evaluate_url("https://c.example/1", ControlMode::AutonomousAgent, None);
        assert_eq!(evaluator.cache_len(), 2);

        // Failing fetcher fails closed for automated modes, but still allows HumanGui.
        let failing = Arc::new(CountingFetcher {
            calls: AtomicUsize::new(0),
            fail: true,
        });
        let fail_eval = RightsPolicyEvaluator::new("RustBrowser", failing);
        assert!(
            fail_eval
                .evaluate_url("https://down.example/", ControlMode::AutonomousAgent, None)
                .is_blocked()
        );
        assert_eq!(
            fail_eval.evaluate_url("https://down.example/", ControlMode::HumanGui, None),
            RightsDecision::Allow
        );
    }
}
