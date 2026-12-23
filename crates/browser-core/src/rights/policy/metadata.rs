use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::matching::{parse_tdm_reservation_str, user_agent_matches_token};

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

fn is_parameterized_robots_directive(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "unavailable_after" | "max-snippet" | "max-image-preview" | "max-video-preview"
    )
}
