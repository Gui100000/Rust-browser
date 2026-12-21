use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::policy::{OriginRightsBundle, RightsDecision, RightsMetadata, RobotsTxt, TdmRep};
use crate::error::CoreError;
use crate::handoff::ControlMode;

/// Default user-agent product token used by [`RightsPolicyEvaluator`].
pub const DEFAULT_RIGHTS_USER_AGENT: &str = "RustBrowser";

/// Default maximum number of origins cached in [`RightsPolicyEvaluator`].
pub const DEFAULT_RIGHTS_CACHE_MAX_ENTRIES: usize = 256;

/// Default time-to-live for cached origin rights bundles (5 minutes).
pub const DEFAULT_RIGHTS_CACHE_TTL: Duration = Duration::from_secs(300);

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

fn parse_optional_port(port_str: &str) -> Option<Option<u16>> {
    if port_str.is_empty() {
        return Some(None);
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some(Some(port))
}

fn canonicalize_http_authority(scheme: &str, authority: &str) -> Option<String> {
    let host_port = match authority.rsplit_once('@') {
        Some((_, after_at)) => after_at,
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }

    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_raw, rest) = after_open.split_once(']')?;
        if ipv6_raw.is_empty()
            || ipv6_raw.contains('[')
            || ipv6_raw.chars().any(char::is_whitespace)
        {
            return None;
        }
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest.strip_prefix(':')?;
            parse_optional_port(port_str)?
        };
        (format!("[{}]", ipv6_raw.to_ascii_lowercase()), port)
    } else {
        let (raw_host, port) = match host_port.split_once(':') {
            Some((h, port_str)) => (h, parse_optional_port(port_str)?),
            None => (host_port, None),
        };
        let trimmed_host = raw_host.trim_end_matches('.');
        if trimmed_host.is_empty()
            || trimmed_host.contains(['[', ']'])
            || trimmed_host.chars().any(char::is_whitespace)
        {
            return None;
        }
        (trimmed_host.to_ascii_lowercase(), port)
    };

    let is_default_port = (scheme.eq_ignore_ascii_case("http") && port == Some(80))
        || (scheme.eq_ignore_ascii_case("https") && port == Some(443));

    match port {
        Some(p) if !is_default_port => Some(format!("{host}:{p}")),
        _ => Some(host),
    }
}

/// Extracts the HTTP/HTTPS `(origin, path_and_query)` pair from a URL.
///
/// Canonicalizes the authority to `scheme://host[:non-default-port]` by stripping `userinfo@`
/// prefixes, lowercasing the host, trimming trailing DNS root dots, and omitting default ports
/// (`:80` for `http`, `:443` for `https`).
///
/// Returns `None` for non-HTTP(S) URLs such as `about:blank` or `file://`, or when the authority
/// has an empty host or invalid port.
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
    let canonical_authority = canonicalize_http_authority(&scheme, authority)?;
    let origin = format!("{scheme}://{canonical_authority}");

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
    if let Some((canonical_origin, _)) = split_http_origin_and_path(origin) {
        return canonical_origin;
    }
    let trimmed = origin.trim().trim_end_matches('/');
    trimmed.to_ascii_lowercase()
}

pub(super) fn normalize_request_path(path: &str) -> String {
    let without_fragment = path.split_once('#').map_or(path, |(before, _)| before);
    if without_fragment.is_empty() {
        "/".to_owned()
    } else if without_fragment.starts_with('/') {
        without_fragment.to_owned()
    } else {
        format!("/{without_fragment}")
    }
}
