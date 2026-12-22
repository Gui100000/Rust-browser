use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::evaluator::normalize_request_path;
use crate::error::CoreError;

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

/// Policy enforcement decision returned by [`super::RightsPolicyEvaluator`].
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
        let serde_json::Value::Array(items) = value else {
            return Err(CoreError::ConfigError(
                "tdmrep.json root must be a JSON array".to_owned(),
            ));
        };

        let mut rules = Vec::with_capacity(items.len());
        for (idx, item) in items.into_iter().enumerate() {
            let serde_json::Value::Object(map) = item else {
                return Err(CoreError::ConfigError(format!(
                    "tdmrep.json entry {idx} must be a JSON object"
                )));
            };

            let location = match map.get("location") {
                Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.clone(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing a non-empty string 'location'"
                    )));
                }
            };

            let tdm_reservation = match map.get("tdm-reservation") {
                Some(serde_json::Value::Number(n)) => match n.as_u64() {
                    Some(1) => true,
                    Some(0) => false,
                    _ => {
                        return Err(CoreError::ConfigError(format!(
                            "tdmrep.json entry {idx} has invalid numeric 'tdm-reservation': {n}"
                        )));
                    }
                },
                Some(serde_json::Value::String(s)) => {
                    parse_tdm_reservation_str(s).ok_or_else(|| {
                        CoreError::ConfigError(format!(
                            "tdmrep.json entry {idx} has invalid string 'tdm-reservation': {s}"
                        ))
                    })?
                }
                Some(serde_json::Value::Bool(b)) => *b,
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing 'tdm-reservation'"
                    )));
                }
            };

            let tdm_policy = match map.get("tdm-policy") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => {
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
// Bounded-depth RFC 8259 JSON parsing backed by `serde_json`
// ---------------------------------------------------------------------------

fn parse_json(input: &str) -> Result<serde_json::Value, CoreError> {
    let val: serde_json::Value = serde_json::from_str(input).map_err(|err| {
        let message = err.to_string();
        if message.contains("recursion limit exceeded") {
            CoreError::ConfigError("JSON nesting depth limit exceeded".to_owned())
        } else {
            CoreError::ConfigError(format!("invalid tdmrep.json: {message}"))
        }
    })?;
    validate_json_depth(&val, 0)?;
    Ok(val)
}

fn validate_json_depth(value: &serde_json::Value, depth: usize) -> Result<(), CoreError> {
    if depth > MAX_JSON_DEPTH {
        return Err(CoreError::ConfigError(
            "JSON nesting depth limit exceeded".to_owned(),
        ));
    }
    match value {
        serde_json::Value::Array(items) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(CoreError::ConfigError(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for item in items {
                validate_json_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(CoreError::ConfigError(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for val in map.values() {
                validate_json_depth(val, depth + 1)?;
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
    Ok(())
}
