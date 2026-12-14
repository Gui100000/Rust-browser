//! Granular human pre-authorization policies, deterministic risk/trust scoring, and dedicated
//! agent OAuth & persistent authorized cookie vault abstractions.
//!
//! This module extends `browser-core` with three strictly additive, 100% Pure-Rust security
//! primitives:
//!
//! - **Risk & Trust Scoring**: [`ActionRiskLevel`], [`AuthorizationRiskAssessment`], and
//!   [`assess_action_risk`] deterministically score proposed browser/agent actions from `0..=100`
//!   based on [`ActionSensitivity`], [`TrustLevel`], origin hygiene, and high-impact action
//!   semantics.
//! - **Granular Human Pre-Authorizations**: [`GrantDuration`] (`AllowOnce`, `AllowTimes`,
//!   `AllowForSession`, `AllowPermanently`), [`PreAuthorizationScope`], [`PreAuthorizationGrant`],
//!   [`PreAuthorizationDecision`], and [`PreAuthorizationStore`] enforce fail-closed human
//!   pre-authorization grants so untrusted web content can never self-grant or exceed the
//!   human-approved risk ceiling.
//! - **Dedicated Agent OAuth & Persistent Authorized Cookie Vault**: [`SecretOAuthClientSecret`]
//!   and [`SecretCookieValue`] follow the exact zero-on-drop, redacted-`Debug`, `!Serialize`,
//!   `!Clone` invariants of [`crate::SecretApiKey`]. [`OAuthClientRegistration`],
//!   [`OAuthClientSummary`], [`AuthorizedCookieMetadata`], [`AgentOAuthCookieVault`],
//!   [`ZeroizingOAuthCookieVault`], and [`TaintGuardedOAuthAccess`] isolate agent OAuth client
//!   credentials and grant-bound cookies behind fail-closed [`TaintFirewall`] checks while
//!   exposing metadata-only listings.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::config::validate_safe_url;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TaintDecision, TaintFirewall, TrustLevel};
use crate::vault::VaultAccessOutcome;

/// Maximum permitted byte length for an OAuth provider identifier slug.
pub const MAX_OAUTH_PROVIDER_ID_LEN: usize = 64;

/// Maximum permitted byte length for an OAuth client identifier.
pub const MAX_OAUTH_CLIENT_ID_LEN: usize = 256;

/// Maximum permitted byte length for an authorized cookie identifier or name.
pub const MAX_COOKIE_IDENTIFIER_LEN: usize = 128;

/// High-impact action keywords that add deterministic risk weight during scoring.
const HIGH_IMPACT_ACTION_KEYWORDS: &[&str] = &[
    "delete",
    "destroy",
    "payment",
    "checkout",
    "transfer",
    "oauth",
    "cookie",
    "credential",
    "password",
    "admin",
    "grant",
    "sudo",
    "token",
];

/// Overwrites all bytes in `buf` with zeros in safe Pure Rust using `black_box` to inhibit
/// dead-store elimination.
fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Validates that `raw` is a non-empty lowercase ASCII slug (matching `LlmProviderId` rules).
fn validate_oauth_provider_id(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_OAUTH_PROVIDER_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "OAuth provider_id must be between 1 and {MAX_OAUTH_PROVIDER_ID_LEN} ASCII bytes"
        )));
    }
    let bytes = raw.as_bytes();
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return Err(CoreError::ConfigError(
            "OAuth provider_id must start and end with an ASCII lowercase letter or digit"
                .to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| is_alnum_lower(b) || b == b'-' || b == b'_')
    {
        return Err(CoreError::ConfigError(
            "OAuth provider_id may only contain ASCII lowercase letters, digits, '-' or '_'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that an OAuth endpoint URL (`auth_url` or `token_url`) passes SSRF validation and
/// strictly uses `https://`.
fn validate_oauth_https_url(field_name: &str, raw: &str) -> Result<String, CoreError> {
    validate_safe_url(raw)?;
    let trimmed = raw.trim();
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(CoreError::ConfigError(format!(
            "OAuth {field_name} must use the https:// scheme"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an OAuth `redirect_uri`:
///
/// - Permits SSRF-safe `https://` URLs.
/// - Permits RFC 8252 native-app loopback redirect URIs using `http://localhost`,
///   `http://127.0.0.1`, or `http://[::1]` (with optional valid port and path/query).
/// - Rejects all other `http://` hosts, private/metadata IPs, embedded userinfo (`@`),
///   backslashes, control characters, whitespace, and non-HTTP(S) schemes.
pub fn validate_oauth_redirect_uri(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not contain control characters or whitespace".to_owned(),
        ));
    }

    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return validate_oauth_https_url("redirect_uri", trimmed);
    }

    let is_http = trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"));
    if !is_http {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must use https:// or an RFC 8252 http:// loopback URI".to_owned(),
        ));
    }

    let rest = &trimmed[7..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid authority".to_owned(),
        ));
    }

    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_bracket.split_once(']') else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has an unclosed IPv6 literal".to_owned(),
            ));
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has invalid trailing characters after IPv6 literal"
                    .to_owned(),
            ));
        };
        (format!("[{ipv6_host}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if let Some(port_str) = port_opt
        && (port_str.is_empty() || port_str.parse::<u16>().is_err())
    {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid port".to_owned(),
        ));
    }

    let is_loopback_host = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]");
    if !is_loopback_host {
        return Err(CoreError::ConfigError(
            "HTTP OAuth redirect_uri is only permitted for RFC 8252 loopback hosts (localhost, 127.0.0.1, [::1])"
                .to_owned(),
        ));
    }

    Ok(trimmed.to_owned())
}

// ============================================================================
// 1. Risk & Trust Scoring
// ============================================================================

/// Discrete risk tier derived from a deterministic [`AuthorizationRiskAssessment`] score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRiskLevel {
    /// Low-risk action (score `0..=25`).
    Low,
    /// Medium-risk action (score `26..=55`).
    Medium,
    /// High-risk action (score `56..=80`).
    High,
    /// Critical-risk action (score `81..=100`).
    Critical,
}

impl ActionRiskLevel {
    /// Maps a numeric risk score (`0..=100`) to its corresponding [`ActionRiskLevel`].
    #[must_use]
    pub const fn from_score(score: u8) -> Self {
        match score {
            0..=25 => Self::Low,
            26..=55 => Self::Medium,
            56..=80 => Self::High,
            _ => Self::Critical,
        }
    }
}

impl fmt::Display for ActionRiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => f.write_str("low"),
            Self::Medium => f.write_str("medium"),
            Self::High => f.write_str("high"),
            Self::Critical => f.write_str("critical"),
        }
    }
}

/// Deterministic risk and trust assessment produced for a candidate browser or agent action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRiskAssessment {
    /// Numeric risk score clamped to `0..=100`.
    pub score: u8,
    /// Discrete risk tier corresponding to `score`.
    pub level: ActionRiskLevel,
    /// Human-readable deterministic factors explaining how `score` was computed.
    pub reasons: Vec<String>,
    /// Target origin or domain associated with the action.
    pub origin: String,
    /// Canonical action kind evaluated (e.g., `"form.submit"` or `"oauth.token_exchange"`).
    pub action_kind: String,
    /// Provenance [`TrustLevel`] of the trigger initiating the action.
    pub source_trust: TrustLevel,
}

/// Deterministically scores a proposed action (`0..=100`) from its sensitivity, provenance trust
/// level, target origin hygiene, and action kind semantics.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionRiskLevel, ActionSensitivity, TrustLevel, assess_action_risk,
/// };
///
/// let low = assess_action_risk(
///     "https://docs.example.org",
///     "page.read",
///     ActionSensitivity::ReadOnly,
///     TrustLevel::UserDirect,
/// );
/// assert_eq!(low.level, ActionRiskLevel::Low);
/// assert!(low.score <= 25);
///
/// let critical = assess_action_risk(
///     "http://untrusted.example.com",
///     "payment.checkout",
///     ActionSensitivity::PaymentOrDestructive,
///     TrustLevel::UntrustedWebContent,
/// );
/// assert_eq!(critical.level, ActionRiskLevel::Critical);
/// assert_eq!(critical.score, 100);
/// ```
#[must_use]
pub fn assess_action_risk(
    origin: &str,
    action_kind: &str,
    sensitivity: ActionSensitivity,
    source_trust: TrustLevel,
) -> AuthorizationRiskAssessment {
    let normalized_origin = origin.trim().to_owned();
    let normalized_action = action_kind.trim().to_owned();
    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    let (base, sensitivity_reason) = match sensitivity {
        ActionSensitivity::ReadOnly => (5, "read-only action baseline (+5)"),
        ActionSensitivity::Navigation => (20, "navigation action baseline (+20)"),
        ActionSensitivity::FormSubmission => (45, "form submission mutates remote state (+45)"),
        ActionSensitivity::LocalFileUpload => (65, "local file upload exposes local data (+65)"),
        ActionSensitivity::CredentialAccess => {
            (75, "credential or secret access sensitivity (+75)")
        }
        ActionSensitivity::PaymentOrDestructive => {
            (90, "payment or irreversible destructive action (+90)")
        }
    };
    score += base;
    reasons.push(sensitivity_reason.to_owned());

    match source_trust {
        TrustLevel::TrustedSystem => {
            reasons.push("trusted system provenance (+0)".to_owned());
        }
        TrustLevel::UserDirect => {
            reasons.push("direct human user provenance (+0)".to_owned());
        }
        TrustLevel::ExternalToolOutput => {
            score += 15;
            reasons.push("external tool or agent provenance (+15)".to_owned());
        }
        TrustLevel::UntrustedWebContent => {
            score += 30;
            reasons.push("untrusted web content provenance (+30)".to_owned());
        }
    }

    if normalized_origin.is_empty() {
        score += 15;
        reasons.push("missing target origin (+15)".to_owned());
    } else if normalized_origin
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        let is_loopback = normalized_origin.get(7..).is_some_and(|rest| {
            let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
        }) || normalized_origin
            .get(7..)
            .is_some_and(|rest| rest.starts_with("[::1]"));
        if !is_loopback {
            score += 10;
            reasons.push("non-HTTPS remote origin (+10)".to_owned());
        }
    }

    let action_lower = normalized_action.to_ascii_lowercase();
    if HIGH_IMPACT_ACTION_KEYWORDS
        .iter()
        .any(|kw| action_lower.contains(kw))
    {
        score += 10;
        reasons.push("high-impact action keyword detected (+10)".to_owned());
    }

    let clamped = u8::try_from(score.min(100)).unwrap_or(100);
    let level = ActionRiskLevel::from_score(clamped);

    AuthorizationRiskAssessment {
        score: clamped,
        level,
        reasons,
        origin: normalized_origin,
        action_kind: normalized_action,
        source_trust,
    }
}

// ============================================================================
// 2. Granular Human Pre-Authorizations
// ============================================================================

/// Lifetime and usage budget of a human [`PreAuthorizationGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantDuration {
    /// Permits exactly one matching action, then expires immediately.
    AllowOnce,
    /// Permits up to `remaining` matching actions, decrementing on each use.
    AllowTimes {
        /// Number of permitted uses remaining.
        remaining: u32,
    },
    /// Permits matching actions only while bound to the specified active `session_id`.
    AllowForSession {
        /// Session identifier this grant is scoped to.
        session_id: String,
    },
    /// Permits matching actions until explicitly revoked by the human operator.
    AllowPermanently,
}

impl GrantDuration {
    /// Validates that the grant duration is well-formed at creation time.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::AllowOnce | Self::AllowPermanently => Ok(()),
            Self::AllowTimes { remaining } => {
                if *remaining == 0 {
                    return Err(CoreError::ConfigError(
                        "AllowTimes grant must specify remaining >= 1".to_owned(),
                    ));
                }
                Ok(())
            }
            Self::AllowForSession { session_id } => {
                if session_id.trim().is_empty()
                    || session_id
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(CoreError::ConfigError(
                        "AllowForSession grant requires a non-empty session_id without whitespace or control characters"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Scope constraining which origin, action kind, and optional actor a [`PreAuthorizationGrant`]
/// applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PreAuthorizationScope {
    /// Normalized target origin or domain (e.g., `"https://api.example.com"` or `"example.com"`).
    pub origin: String,
    /// Action kind permitted by this scope (exact match or `"*"` wildcard).
    pub action_kind: String,
    /// Optional actor or audience identifier (e.g., `"planner-agent-1"`). When `Some`, only
    /// requests presenting the matching actor are covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

impl PreAuthorizationScope {
    /// Constructs and validates a [`PreAuthorizationScope`].
    pub fn new(
        origin: impl Into<String>,
        action_kind: impl Into<String>,
        actor: Option<String>,
    ) -> Result<Self, CoreError> {
        let origin = origin.into().trim().to_owned();
        let action_kind = action_kind.into().trim().to_owned();
        if origin.is_empty() || origin.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "pre-authorization scope origin must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if action_kind.is_empty() || action_kind.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "pre-authorization scope action_kind must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        let normalized_actor = match actor {
            Some(a) => {
                let trimmed = a.trim().to_owned();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(CoreError::ConfigError(
                        "pre-authorization scope actor must be non-empty when specified".to_owned(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        Ok(Self {
            origin,
            action_kind,
            actor: normalized_actor,
        })
    }

    /// Returns `true` if this scope covers the requested `origin`, `action_kind`, and `actor`.
    #[must_use]
    pub fn matches(&self, origin: &str, action_kind: &str, actor: Option<&str>) -> bool {
        let req_origin = origin.trim();
        let req_action = action_kind.trim();
        if req_origin.is_empty() || req_action.is_empty() {
            return false;
        }
        if !self.origin.eq_ignore_ascii_case(req_origin) {
            return false;
        }
        if self.action_kind != "*" && !self.action_kind.eq_ignore_ascii_case(req_action) {
            return false;
        }
        if let Some(expected_actor) = &self.actor {
            return actor.is_some_and(|actual| actual.trim() == expected_actor);
        }
        true
    }
}

/// A human-approved pre-authorization grant stored in a [`PreAuthorizationStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthorizationGrant {
    /// Unique identifier for this grant (e.g., `"grant-1"`).
    pub grant_id: String,
    /// Origin, action kind, and optional actor covered by this grant.
    pub scope: PreAuthorizationScope,
    /// Usage lifetime / budget of this grant.
    pub duration: GrantDuration,
    /// Maximum [`ActionRiskLevel`] this grant is permitted to authorize.
    pub max_risk_level: ActionRiskLevel,
    /// Human operator rationale recorded at approval time.
    pub human_rationale: String,
    /// UTC creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: u64,
    /// Whether this grant has been explicitly revoked.
    pub revoked: bool,
    /// Number of times this grant has been consumed.
    pub consumed_uses: u64,
}

impl PreAuthorizationGrant {
    /// Returns `true` if this grant has neither been revoked nor exhausted its usage budget.
    #[must_use]
    pub fn is_active(&self) -> bool {
        if self.revoked {
            return false;
        }
        match &self.duration {
            GrantDuration::AllowOnce => self.consumed_uses == 0,
            GrantDuration::AllowTimes { remaining } => *remaining > 0,
            GrantDuration::AllowForSession { .. } | GrantDuration::AllowPermanently => true,
        }
    }
}

/// Fail-closed authorization outcome returned by [`PreAuthorizationStore::evaluate_and_consume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PreAuthorizationDecision {
    /// Action matched an active human grant within its risk ceiling.
    Allowed {
        /// Identifier of the grant that authorized the action.
        grant_id: String,
        /// Remaining uses for finite grants (`Some(0)` after `AllowOnce` or final `AllowTimes`),
        /// or `None` for session/permanent grants.
        remaining_uses: Option<u32>,
    },
    /// No active grant matched; human-in-the-loop approval is required.
    RequiresHumanApproval {
        /// Deterministic risk assessment to display in the human approval prompt.
        assessment: AuthorizationRiskAssessment,
    },
    /// Action was fail-closed denied (e.g., risk exceeded the grant ceiling or untrusted content
    /// attempted privilege escalation).
    Denied {
        /// Human-readable reason explaining the denial.
        reason: String,
    },
}

/// Thread-safe in-memory store for granular human pre-authorization grants.
///
/// Enforces fail-closed invariants:
/// - Only [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`] may mint grants; attempts
///   from [`TrustLevel::UntrustedWebContent`] or [`TrustLevel::ExternalToolOutput`] fail with
///   [`CoreError::TaintBlocked`].
/// - [`TrustLevel::UntrustedWebContent`] can never bypass credential/payment blocks or exceed a
///   grant's human-approved [`ActionRiskLevel`] ceiling.
/// - Finite grants (`AllowOnce`, `AllowTimes`) are atomically decremented under a write lock.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionRiskLevel, ActionSensitivity, GrantDuration, PreAuthorizationDecision,
///     PreAuthorizationScope, PreAuthorizationStore, TrustLevel,
/// };
///
/// let store = PreAuthorizationStore::new();
/// let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
///     .expect("valid scope");
/// let grant = store
///     .grant(
///         TrustLevel::UserDirect,
///         scope,
///         GrantDuration::AllowOnce,
///         ActionRiskLevel::High,
///         "Allow single checkout form submission",
///     )
///     .expect("human grant succeeds");
///
/// let first = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert_eq!(
///     first,
///     PreAuthorizationDecision::Allowed {
///         grant_id: grant.grant_id,
///         remaining_uses: Some(0),
///     }
/// );
///
/// // Second invocation requires fresh human approval because AllowOnce is exhausted.
/// let second = store
///     .evaluate_and_consume(
///         "https://api.example.com",
///         "form.submit",
///         ActionSensitivity::FormSubmission,
///         TrustLevel::ExternalToolOutput,
///         None,
///         None,
///     )
///     .expect("evaluation succeeds");
/// assert!(matches!(
///     second,
///     PreAuthorizationDecision::RequiresHumanApproval { .. }
/// ));
/// ```
#[derive(Debug, Default)]
pub struct PreAuthorizationStore {
    grants: RwLock<Vec<PreAuthorizationGrant>>,
    next_id: AtomicU64,
}

impl PreAuthorizationStore {
    /// Creates an empty [`PreAuthorizationStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            grants: RwLock::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// Mints and stores a new human-approved [`PreAuthorizationGrant`].
    ///
    /// Fails closed with [`CoreError::TaintBlocked`] if `approver_trust` is not
    /// [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`].
    pub fn grant(
        &self,
        approver_trust: TrustLevel,
        scope: PreAuthorizationScope,
        duration: GrantDuration,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
    ) -> Result<PreAuthorizationGrant, CoreError> {
        if !matches!(
            approver_trust,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "only direct human user or trusted system may mint pre-authorization grants"
                    .to_owned(),
            ));
        }

        // Re-validate scope in case fields were mutated directly after construction.
        let validated_scope =
            PreAuthorizationScope::new(scope.origin, scope.action_kind, scope.actor)?;
        duration.validate()?;

        let rationale = human_rationale.into().trim().to_owned();
        if rationale.is_empty() {
            return Err(CoreError::ConfigError(
                "human_rationale must not be empty".to_owned(),
            ));
        }

        let seq = self.next_id.fetch_add(1, Ordering::SeqCst);
        let grant = PreAuthorizationGrant {
            grant_id: format!("grant-{seq}"),
            scope: validated_scope,
            duration,
            max_risk_level,
            human_rationale: rationale,
            created_at_ms: current_utc_timestamp_ms(),
            revoked: false,
            consumed_uses: 0,
        };

        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        guard.push(grant.clone());
        Ok(grant)
    }

    /// Evaluates a candidate action against active grants, atomically consuming finite grants when
    /// authorized.
    pub fn evaluate_and_consume(
        &self,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        source_trust: TrustLevel,
        actor: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        let assessment = assess_action_risk(origin, action_kind, sensitivity, source_trust);

        if assessment.origin.is_empty() || assessment.action_kind.is_empty() {
            return Ok(PreAuthorizationDecision::Denied {
                reason: "origin and action_kind must be non-empty".to_owned(),
            });
        }

        // Fail-closed invariant matching DefaultTaintFirewall: untrusted web content can never
        // trigger credential access or payment/destructive actions regardless of grants.
        if source_trust == TrustLevel::UntrustedWebContent
            && matches!(
                sensitivity,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive
            )
        {
            return Ok(PreAuthorizationDecision::Denied {
                reason:
                    "untrusted web content cannot execute credential or payment/destructive actions"
                        .to_owned(),
            });
        }

        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;

        let mut matched_scope_but_exceeded_ceiling = false;

        for grant in guard.iter_mut() {
            if !grant.is_active() {
                continue;
            }
            if !grant.scope.matches(origin, action_kind, actor) {
                continue;
            }
            if let GrantDuration::AllowForSession {
                session_id: grant_session,
            } = &grant.duration
                && session_id != Some(grant_session.as_str())
            {
                continue;
            }

            if assessment.level > grant.max_risk_level {
                matched_scope_but_exceeded_ceiling = true;
                continue;
            }

            let remaining_uses = match &mut grant.duration {
                GrantDuration::AllowOnce => {
                    grant.consumed_uses += 1;
                    Some(0)
                }
                GrantDuration::AllowTimes { remaining } => {
                    *remaining = remaining.saturating_sub(1);
                    grant.consumed_uses += 1;
                    Some(*remaining)
                }
                GrantDuration::AllowForSession { .. } | GrantDuration::AllowPermanently => {
                    grant.consumed_uses += 1;
                    None
                }
            };

            return Ok(PreAuthorizationDecision::Allowed {
                grant_id: grant.grant_id.clone(),
                remaining_uses,
            });
        }

        if matched_scope_but_exceeded_ceiling {
            return Ok(PreAuthorizationDecision::Denied {
                reason: format!(
                    "assessed risk level '{}' (score {}) exceeds the human-approved grant ceiling",
                    assessment.level, assessment.score
                ),
            });
        }

        if source_trust == TrustLevel::UntrustedWebContent
            && assessment.level >= ActionRiskLevel::High
        {
            return Ok(PreAuthorizationDecision::Denied {
                reason: format!(
                    "untrusted web content cannot escalate to '{}' risk (score {}) without a trusted grant",
                    assessment.level, assessment.score
                ),
            });
        }

        Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment })
    }

    /// Revokes a grant by `grant_id`, returning `Ok(true)` if an active grant was revoked.
    pub fn revoke(&self, grant_id: &str) -> Result<bool, CoreError> {
        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        for grant in guard.iter_mut() {
            if grant.grant_id == grant_id {
                if grant.revoked {
                    return Ok(false);
                }
                grant.revoked = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Revokes all active [`GrantDuration::AllowForSession`] grants bound to `session_id`,
    /// returning the number of grants revoked.
    pub fn revoke_session(&self, session_id: &str) -> Result<usize, CoreError> {
        let mut guard = self.grants.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let mut count = 0;
        for grant in guard.iter_mut() {
            if !grant.revoked
                && matches!(
                    &grant.duration,
                    GrantDuration::AllowForSession { session_id: sid } if sid == session_id
                )
            {
                grant.revoked = true;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Returns a cloned snapshot of all grants (active, exhausted, and revoked).
    pub fn list_grants(&self) -> Result<Vec<PreAuthorizationGrant>, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.clone())
    }

    /// Returns `Ok(true)` if `grant_id` exists in this store and is currently active (not revoked
    /// and not exhausted).
    pub fn is_grant_active(&self, grant_id: &str) -> Result<bool, CoreError> {
        let guard = self.grants.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard
            .iter()
            .any(|g| g.grant_id == grant_id && g.is_active()))
    }
}

// ============================================================================
// 3. Dedicated Agent OAuth & Persistent Authorized Cookie Vault
// ============================================================================

/// Zero-on-drop, redacted in-memory wrapper for an OAuth `client_secret`.
///
/// Intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display` to prevent accidental
/// leakage into configuration files, logs, or uncontrolled memory copies.
///
/// # Compile-time safety guarantees
///
/// ```compile_fail
/// use browser_core::SecretOAuthClientSecret;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretOAuthClientSecret>();
/// ```
///
/// ```compile_fail
/// use browser_core::SecretOAuthClientSecret;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SecretOAuthClientSecret>();
/// ```
pub struct SecretOAuthClientSecret {
    bytes: Vec<u8>,
}

impl SecretOAuthClientSecret {
    /// Wraps a non-empty, non-whitespace-only OAuth `client_secret`.
    ///
    /// Rejects empty or whitespace-only inputs without echoing the input in the error message.
    pub fn new(secret: impl Into<String>) -> Result<Self, CoreError> {
        let raw = secret.into();
        if raw.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "OAuth client_secret must not be empty or whitespace-only".to_owned(),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "OAuth client_secret must not contain control characters".to_owned(),
            ));
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Temporarily exposes the underlying OAuth `client_secret` for an immediate token exchange.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns the byte length of the wrapped secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the wrapped secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretOAuthClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretOAuthClientSecret(\"[REDACTED]\")")
    }
}

impl Drop for SecretOAuthClientSecret {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

/// Zero-on-drop, redacted in-memory wrapper for a raw authorized HTTP cookie value.
///
/// Intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display` to prevent accidental
/// cookie exfiltration or serialization.
///
/// # Compile-time safety guarantees
///
/// ```compile_fail
/// use browser_core::SecretCookieValue;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretCookieValue>();
/// ```
///
/// ```compile_fail
/// use browser_core::SecretCookieValue;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SecretCookieValue>();
/// ```
pub struct SecretCookieValue {
    bytes: Vec<u8>,
}

impl SecretCookieValue {
    /// Wraps a non-empty, non-whitespace-only cookie value free of control characters.
    ///
    /// Rejects empty, whitespace-only, or CR/LF-containing inputs without echoing the input.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let raw = value.into();
        if raw.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "cookie value must not be empty or whitespace-only".to_owned(),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "cookie value must not contain control characters".to_owned(),
            ));
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Temporarily exposes the underlying cookie value for an immediate outbound request header.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns the byte length of the wrapped cookie value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the wrapped cookie value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretCookieValue(\"[REDACTED]\")")
    }
}

impl Drop for SecretCookieValue {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

/// Non-secret OAuth 2.0 client registration metadata for a dedicated agent identity.
///
/// The corresponding `client_secret` is never stored inside this struct; it is stored separately
/// as a [`SecretOAuthClientSecret`] inside an [`AgentOAuthCookieVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRegistration {
    /// Validated lowercase ASCII provider identifier slug (e.g., `"github"`, `"google"`).
    pub provider_id: String,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// HTTPS-validated authorization endpoint URL.
    pub auth_url: String,
    /// HTTPS-validated token exchange endpoint URL.
    pub token_url: String,
    /// Validated redirect URI (HTTPS or RFC 8252 loopback `http://localhost` / `http://127.0.0.1`
    /// / `http://[::1]`).
    pub redirect_uri: String,
    /// Requested OAuth scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl OAuthClientRegistration {
    /// Constructs and validates a new [`OAuthClientRegistration`].
    pub fn new(
        provider_id: impl Into<String>,
        client_id: impl Into<String>,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Result<Self, CoreError> {
        let registration = Self {
            provider_id: provider_id.into(),
            client_id: client_id.into().trim().to_owned(),
            auth_url: auth_url.into().trim().to_owned(),
            token_url: token_url.into().trim().to_owned(),
            redirect_uri: redirect_uri.into().trim().to_owned(),
            scopes,
        };
        registration.validate()?;
        Ok(registration)
    }

    /// Validates all registration fields, including HTTPS-only endpoint checks and RFC 8252
    /// loopback redirect URI rules.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_oauth_provider_id(&self.provider_id)?;
        if self.client_id.is_empty()
            || self.client_id.len() > MAX_OAUTH_CLIENT_ID_LEN
            || self.client_id.chars().any(char::is_control)
        {
            return Err(CoreError::ConfigError(format!(
                "OAuth client_id must be 1..={MAX_OAUTH_CLIENT_ID_LEN} bytes without control characters"
            )));
        }
        validate_oauth_https_url("auth_url", &self.auth_url)?;
        validate_oauth_https_url("token_url", &self.token_url)?;
        validate_oauth_redirect_uri(&self.redirect_uri)?;
        for scope in &self.scopes {
            if scope.is_empty() || scope.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(CoreError::ConfigError(
                    "OAuth scope entries must be non-empty tokens without whitespace or control characters"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Converts this registration into a metadata-only [`OAuthClientSummary`].
    #[must_use]
    pub fn summary(&self, has_client_secret: bool) -> OAuthClientSummary {
        OAuthClientSummary {
            provider_id: self.provider_id.clone(),
            client_id: self.client_id.clone(),
            auth_url: self.auth_url.clone(),
            token_url: self.token_url.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scopes: self.scopes.clone(),
            has_client_secret,
        }
    }
}

/// Metadata-only summary of a registered agent OAuth client (never contains `client_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientSummary {
    /// Validated lowercase ASCII provider identifier slug.
    pub provider_id: String,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// HTTPS-validated authorization endpoint URL.
    pub auth_url: String,
    /// HTTPS-validated token exchange endpoint URL.
    pub token_url: String,
    /// Validated redirect URI.
    pub redirect_uri: String,
    /// Configured OAuth scopes.
    pub scopes: Vec<String>,
    /// Indicates whether a `client_secret` is stored in the vault without exposing it.
    pub has_client_secret: bool,
}

/// HTTP cookie `SameSite` policy attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieSameSite {
    /// Cookie is only sent in first-party contexts.
    Strict,
    /// Cookie is sent with top-level navigations and first-party requests.
    #[default]
    Lax,
    /// Cookie may be sent in cross-site contexts (requires `secure = true`).
    None,
}

/// Metadata for a persistent authorized cookie stored in an [`AgentOAuthCookieVault`].
///
/// Never contains the raw cookie value; pairs cookie attributes with the `bound_grant_id` that
/// authorized the agent to use this cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedCookieMetadata {
    /// Unique identifier for this cookie entry inside the vault.
    pub cookie_id: String,
    /// Target cookie domain (e.g., `"api.example.com"`).
    pub domain: String,
    /// Cookie path prefix (must start with `'/'`).
    pub path: String,
    /// Cookie name (e.g., `"__Host-agent_session"`).
    pub name: String,
    /// Whether the cookie is inaccessible to page JavaScript (`HttpOnly`).
    pub http_only: bool,
    /// Whether the cookie is restricted to HTTPS transport (`Secure`).
    pub secure: bool,
    /// `SameSite` cross-site transmission policy.
    pub same_site: CookieSameSite,
    /// Optional expiration timestamp in Unix epoch seconds (`None` for session-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_epoch_secs: Option<u64>,
    /// Identifier of the human [`PreAuthorizationGrant`] this cookie is bound to.
    pub bound_grant_id: String,
}

impl AuthorizedCookieMetadata {
    /// Validates all cookie metadata fields and security invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        let validate_token = |field: &str, val: &str| -> Result<(), CoreError> {
            if val.is_empty()
                || val.len() > MAX_COOKIE_IDENTIFIER_LEN
                || val.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(CoreError::ConfigError(format!(
                    "authorized cookie {field} must be 1..={MAX_COOKIE_IDENTIFIER_LEN} bytes without whitespace or control characters"
                )));
            }
            Ok(())
        };

        validate_token("cookie_id", &self.cookie_id)?;
        validate_token("domain", &self.domain)?;
        validate_token("name", &self.name)?;
        validate_token("bound_grant_id", &self.bound_grant_id)?;

        if !self.path.starts_with('/') || self.path.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "authorized cookie path must start with '/' and contain no control characters"
                    .to_owned(),
            ));
        }

        if self.same_site == CookieSameSite::None && !self.secure {
            return Err(CoreError::ConfigError(
                "authorized cookie with SameSite=None must set secure = true".to_owned(),
            ));
        }

        Ok(())
    }

    /// Returns `true` if this cookie has an expiration timestamp at or before `now_epoch_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_epoch_secs: u64) -> bool {
        match self.expires_epoch_secs {
            Some(exp) => now_epoch_secs >= exp,
            None => false,
        }
    }
}

/// Platform-agnostic vault trait for dedicated agent OAuth client registrations/secrets and
/// persistent grant-bound authorized cookies.
pub trait AgentOAuthCookieVault: Send + Sync {
    /// Registers or replaces an agent OAuth client and its zero-on-drop `client_secret`.
    fn register_oauth_client(
        &self,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<(), CoreError>;

    /// Retrieves the raw OAuth `client_secret` for `provider_id`, or `Ok(None)` if absent.
    fn get_oauth_client_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<SecretOAuthClientSecret>, CoreError>;

    /// Lists metadata-only summaries for all registered OAuth clients (no secrets).
    fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError>;

    /// Deletes the OAuth client registration and wipes its `client_secret`.
    fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError>;

    /// Stores or replaces a persistent authorized cookie and its zero-on-drop value.
    fn store_authorized_cookie(
        &self,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<(), CoreError>;

    /// Retrieves the raw cookie value for `cookie_id`, or `Ok(None)` if absent.
    fn get_authorized_cookie_value(
        &self,
        cookie_id: &str,
    ) -> Result<Option<SecretCookieValue>, CoreError>;

    /// Lists metadata-only records for all stored authorized cookies (no raw values).
    fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError>;

    /// Deletes an authorized cookie by `cookie_id` and wipes its value.
    fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError>;

    /// Deletes and wipes all authorized cookies bound to `grant_id`, returning the count removed.
    fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError>;
}

/// Private zero-on-drop byte buffer used inside [`ZeroizingOAuthCookieVault`].
struct StoredSecretBytes {
    bytes: Vec<u8>,
}

impl StoredSecretBytes {
    fn from_slice(src: &[u8]) -> Self {
        Self {
            bytes: src.to_vec(),
        }
    }

    fn clone_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl Drop for StoredSecretBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

struct StoredOAuthClient {
    registration: OAuthClientRegistration,
    secret: StoredSecretBytes,
}

struct StoredAuthorizedCookie {
    metadata: AuthorizedCookieMetadata,
    value: StoredSecretBytes,
}

/// Thread-safe, zero-on-drop in-memory implementation of [`AgentOAuthCookieVault`].
///
/// All stored `client_secret` and cookie value buffers are wiped in-place with zeros whenever
/// entries are overwritten, deleted, revoked, cleared, or when the vault is dropped.
#[derive(Default)]
pub struct ZeroizingOAuthCookieVault {
    oauth_clients: RwLock<BTreeMap<String, StoredOAuthClient>>,
    cookies: RwLock<BTreeMap<String, StoredAuthorizedCookie>>,
}

impl ZeroizingOAuthCookieVault {
    /// Creates an empty [`ZeroizingOAuthCookieVault`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes and wipes all stored OAuth client secrets and authorized cookies.
    pub fn clear(&self) -> Result<(), CoreError> {
        let mut oauth_guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        let mut cookie_guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        oauth_guard.clear();
        cookie_guard.clear();
        Ok(())
    }
}

impl fmt::Debug for ZeroizingOAuthCookieVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let oauth_count = self.oauth_clients.read().map(|g| g.len()).ok();
        let cookie_count = self.cookies.read().map(|g| g.len()).ok();
        f.debug_struct("ZeroizingOAuthCookieVault")
            .field("oauth_clients", &oauth_count)
            .field("authorized_cookies", &cookie_count)
            .finish()
    }
}

impl AgentOAuthCookieVault for ZeroizingOAuthCookieVault {
    fn register_oauth_client(
        &self,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<(), CoreError> {
        registration.validate()?;
        let mut guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        let stored = StoredOAuthClient {
            secret: StoredSecretBytes::from_slice(&client_secret.bytes),
            registration: registration.clone(),
        };
        let _previous = guard.insert(registration.provider_id, stored);
        drop(client_secret);
        Ok(())
    }

    fn get_oauth_client_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<SecretOAuthClientSecret>, CoreError> {
        let guard = self
            .oauth_clients
            .read()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard.get(provider_id).map(|entry| {
            SecretOAuthClientSecret::from_validated_utf8_bytes(entry.secret.clone_bytes())
        }))
    }

    fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        let guard = self
            .oauth_clients
            .read()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard
            .values()
            .map(|entry| entry.registration.summary(true))
            .collect())
    }

    fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError> {
        let mut guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard.remove(provider_id).is_some())
    }

    fn store_authorized_cookie(
        &self,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<(), CoreError> {
        metadata.validate()?;
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        let stored = StoredAuthorizedCookie {
            value: StoredSecretBytes::from_slice(&value.bytes),
            metadata: metadata.clone(),
        };
        let _previous = guard.insert(metadata.cookie_id, stored);
        drop(value);
        Ok(())
    }

    fn get_authorized_cookie_value(
        &self,
        cookie_id: &str,
    ) -> Result<Option<SecretCookieValue>, CoreError> {
        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard
            .get(cookie_id)
            .map(|entry| SecretCookieValue::from_validated_utf8_bytes(entry.value.clone_bytes())))
    }

    fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard.values().map(|entry| entry.metadata.clone()).collect())
    }

    fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard.remove(cookie_id).is_some())
    }

    fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, entry| entry.metadata.bound_grant_id != grant_id);
        Ok(before - guard.len())
    }
}

/// Fail-closed [`AgentOAuthCookieVault`] wrapper enforcing [`TaintFirewall`] checks before any
/// secret or mutating operation while exposing metadata-only listings.
///
/// Invariants:
/// - [`TrustLevel::UntrustedWebContent`] is **unconditionally denied** with
///   [`CoreError::TaintBlocked`] before touching the underlying vault `V`.
/// - [`TaintDecision::RequireHumanApproval`] returns
///   `Ok(VaultAccessOutcome::RequireHumanApproval { reason })` without touching `V`.
/// - Metadata-only listings (`list_oauth_clients`, `list_authorized_cookies`) never expose raw
///   `client_secret` or cookie values.
#[derive(Debug)]
pub struct TaintGuardedOAuthAccess<V: AgentOAuthCookieVault, F: TaintFirewall> {
    vault: V,
    firewall: F,
}

impl<V: AgentOAuthCookieVault, F: TaintFirewall> TaintGuardedOAuthAccess<V, F> {
    /// Wraps `vault` with `firewall` so every secret/cookie access is taint-checked.
    #[must_use]
    pub const fn new(vault: V, firewall: F) -> Self {
        Self { vault, firewall }
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub const fn firewall(&self) -> &F {
        &self.firewall
    }

    fn guard<T, Op>(&self, trust: TrustLevel, op: Op) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&V) -> Result<T, CoreError>,
    {
        if trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content is unconditionally denied access to OAuth secrets and authorized cookies"
                    .to_owned(),
            ));
        }

        match self
            .firewall
            .evaluate(trust, ActionSensitivity::CredentialAccess)
        {
            TaintDecision::Allow => op(&self.vault).map(VaultAccessOutcome::Allowed),
            TaintDecision::RequireHumanApproval { reason } => {
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            TaintDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }

    /// Taint-checked registration of an OAuth client and its `client_secret`.
    pub fn register_oauth_client(
        &self,
        trust: TrustLevel,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |v| {
            v.register_oauth_client(registration, client_secret)
        })
    }

    /// Taint-checked retrieval of a raw OAuth `client_secret`.
    pub fn get_oauth_client_secret(
        &self,
        trust: TrustLevel,
        provider_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretOAuthClientSecret>>, CoreError> {
        self.guard(trust, |v| v.get_oauth_client_secret(provider_id))
    }

    /// Taint-checked deletion of an OAuth client registration and its secret.
    pub fn delete_oauth_client(
        &self,
        trust: TrustLevel,
        provider_id: &str,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |v| v.delete_oauth_client(provider_id))
    }

    /// Taint-checked storage of a persistent authorized cookie.
    pub fn store_authorized_cookie(
        &self,
        trust: TrustLevel,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |v| v.store_authorized_cookie(metadata, value))
    }

    /// Taint-checked retrieval of a raw authorized cookie value.
    pub fn get_authorized_cookie_value(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard(trust, |v| v.get_authorized_cookie_value(cookie_id))
    }

    /// Taint-checked retrieval of a raw authorized cookie value that additionally verifies its
    /// `bound_grant_id` is still active in `store` (failing closed with `Ok(Allowed(None))` or
    /// `Err(CoreError::TaintBlocked(_))` if the bound grant was revoked or exhausted).
    pub fn get_authorized_cookie_if_grant_active(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
        store: &PreAuthorizationStore,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard(trust, |v| {
            let cookies = v.list_authorized_cookies()?;
            let Some(meta) = cookies.into_iter().find(|c| c.cookie_id == cookie_id) else {
                return Ok(None);
            };
            if !store.is_grant_active(&meta.bound_grant_id)? {
                return Err(CoreError::TaintBlocked(format!(
                    "authorized cookie '{cookie_id}' is bound to inactive or revoked grant '{}'",
                    meta.bound_grant_id
                )));
            }
            v.get_authorized_cookie_value(cookie_id)
        })
    }

    /// Taint-checked deletion of an authorized cookie.
    pub fn delete_authorized_cookie(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |v| v.delete_authorized_cookie(cookie_id))
    }

    /// Taint-checked revocation of all authorized cookies bound to `grant_id`.
    pub fn revoke_cookies_for_grant(
        &self,
        trust: TrustLevel,
        grant_id: &str,
    ) -> Result<VaultAccessOutcome<usize>, CoreError> {
        self.guard(trust, |v| v.revoke_cookies_for_grant(grant_id))
    }

    /// Exposes metadata-only OAuth client summaries without revealing any `client_secret`.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        self.vault.list_oauth_clients()
    }

    /// Exposes metadata-only authorized cookie records without revealing any cookie values.
    pub fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        self.vault.list_authorized_cookies()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::taint::DefaultTaintFirewall;

    struct CountingSpyOAuthVault {
        inner: ZeroizingOAuthCookieVault,
        secret_calls: AtomicUsize,
    }

    impl CountingSpyOAuthVault {
        fn new() -> Self {
            Self {
                inner: ZeroizingOAuthCookieVault::new(),
                secret_calls: AtomicUsize::new(0),
            }
        }

        fn secret_call_count(&self) -> usize {
            self.secret_calls.load(Ordering::SeqCst)
        }
    }

    impl AgentOAuthCookieVault for CountingSpyOAuthVault {
        fn register_oauth_client(
            &self,
            registration: OAuthClientRegistration,
            client_secret: SecretOAuthClientSecret,
        ) -> Result<(), CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .register_oauth_client(registration, client_secret)
        }

        fn get_oauth_client_secret(
            &self,
            provider_id: &str,
        ) -> Result<Option<SecretOAuthClientSecret>, CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_oauth_client_secret(provider_id)
        }

        fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
            self.inner.list_oauth_clients()
        }

        fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_oauth_client(provider_id)
        }

        fn store_authorized_cookie(
            &self,
            metadata: AuthorizedCookieMetadata,
            value: SecretCookieValue,
        ) -> Result<(), CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.store_authorized_cookie(metadata, value)
        }

        fn get_authorized_cookie_value(
            &self,
            cookie_id: &str,
        ) -> Result<Option<SecretCookieValue>, CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_authorized_cookie_value(cookie_id)
        }

        fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
            self.inner.list_authorized_cookies()
        }

        fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_authorized_cookie(cookie_id)
        }

        fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError> {
            self.secret_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.revoke_cookies_for_grant(grant_id)
        }
    }

    fn sample_oauth_registration(redirect_uri: &str) -> Result<OAuthClientRegistration, CoreError> {
        OAuthClientRegistration::new(
            "github",
            "Iv1.agent-client-123",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            redirect_uri,
            vec!["read:user".to_owned(), "repo:status".to_owned()],
        )
    }

    fn sample_cookie_metadata(cookie_id: &str, bound_grant_id: &str) -> AuthorizedCookieMetadata {
        AuthorizedCookieMetadata {
            cookie_id: cookie_id.to_owned(),
            domain: "api.example.com".to_owned(),
            path: "/v1".to_owned(),
            name: "__Host-agent_session".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Strict,
            expires_epoch_secs: Some(1_900_000_000),
            bound_grant_id: bound_grant_id.to_owned(),
        }
    }

    #[test]
    fn allow_once_consumes_and_exhausts_after_single_use() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
            .expect("valid scope");
        let grant = store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowOnce,
                ActionRiskLevel::High,
                "Approve one form submit",
            )
            .expect("grant created");

        let first = store
            .evaluate_and_consume(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("eval ok");
        assert_eq!(
            first,
            PreAuthorizationDecision::Allowed {
                grant_id: grant.grant_id.clone(),
                remaining_uses: Some(0),
            }
        );
        assert!(!store.is_grant_active(&grant.grant_id).expect("check ok"));

        let second = store
            .evaluate_and_consume(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("eval ok");
        assert!(matches!(
            second,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }

    #[test]
    fn allow_times_decrements_to_exhaustion_and_rejects_zero() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new("https://api.example.com", "nav.open", None)
            .expect("valid scope");

        assert!(
            store
                .grant(
                    TrustLevel::UserDirect,
                    scope.clone(),
                    GrantDuration::AllowTimes { remaining: 0 },
                    ActionRiskLevel::Medium,
                    "Invalid zero count",
                )
                .is_err()
        );

        let grant = store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowTimes { remaining: 3 },
                ActionRiskLevel::Medium,
                "Allow 3 navigations",
            )
            .expect("grant created");

        for expected_remaining in [2, 1, 0] {
            let decision = store
                .evaluate_and_consume(
                    "https://api.example.com",
                    "nav.open",
                    ActionSensitivity::Navigation,
                    TrustLevel::ExternalToolOutput,
                    None,
                    None,
                )
                .expect("eval ok");
            assert_eq!(
                decision,
                PreAuthorizationDecision::Allowed {
                    grant_id: grant.grant_id.clone(),
                    remaining_uses: Some(expected_remaining),
                }
            );
        }

        // Fourth attempt must require fresh human approval.
        let fourth = store
            .evaluate_and_consume(
                "https://api.example.com",
                "nav.open",
                ActionSensitivity::Navigation,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("eval ok");
        assert!(matches!(
            fourth,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }

    #[test]
    fn allow_for_session_enforces_isolation_and_cleanup() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new("https://app.example.com", "page.read", None)
            .expect("valid scope");
        let grant = store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowForSession {
                    session_id: "sess-alpha".to_owned(),
                },
                ActionRiskLevel::Medium,
                "Allow reads during alpha session",
            )
            .expect("grant created");

        // Wrong session must not match.
        let wrong_sess = store
            .evaluate_and_consume(
                "https://app.example.com",
                "page.read",
                ActionSensitivity::ReadOnly,
                TrustLevel::ExternalToolOutput,
                None,
                Some("sess-beta"),
            )
            .expect("eval ok");
        assert!(matches!(
            wrong_sess,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));

        // Matching session is allowed repeatedly with remaining_uses = None.
        for _ in 0..2 {
            let ok = store
                .evaluate_and_consume(
                    "https://app.example.com",
                    "page.read",
                    ActionSensitivity::ReadOnly,
                    TrustLevel::ExternalToolOutput,
                    None,
                    Some("sess-alpha"),
                )
                .expect("eval ok");
            assert_eq!(
                ok,
                PreAuthorizationDecision::Allowed {
                    grant_id: grant.grant_id.clone(),
                    remaining_uses: None,
                }
            );
        }

        // Revoking another session leaves sess-alpha intact.
        assert_eq!(store.revoke_session("sess-beta").expect("revoke ok"), 0);
        assert!(store.is_grant_active(&grant.grant_id).expect("active"));

        // Revoking sess-alpha cleans up the session grant.
        assert_eq!(store.revoke_session("sess-alpha").expect("revoke ok"), 1);
        assert!(!store.is_grant_active(&grant.grant_id).expect("revoked"));
    }

    #[test]
    fn allow_permanently_persists_until_explicitly_revoked() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new(
            "https://docs.example.org",
            "*",
            Some("planner-agent".to_owned()),
        )
        .expect("valid scope");
        let grant = store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowPermanently,
                ActionRiskLevel::Medium,
                "Permanent read/nav for planner-agent on docs.example.org",
            )
            .expect("grant created");

        // Wrong actor does not match.
        let wrong_actor = store
            .evaluate_and_consume(
                "https://docs.example.org",
                "nav.open",
                ActionSensitivity::Navigation,
                TrustLevel::ExternalToolOutput,
                Some("other-agent"),
                None,
            )
            .expect("eval ok");
        assert!(matches!(
            wrong_actor,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));

        // Matching actor succeeds repeatedly.
        let allowed = store
            .evaluate_and_consume(
                "https://docs.example.org",
                "nav.open",
                ActionSensitivity::Navigation,
                TrustLevel::ExternalToolOutput,
                Some("planner-agent"),
                None,
            )
            .expect("eval ok");
        assert_eq!(
            allowed,
            PreAuthorizationDecision::Allowed {
                grant_id: grant.grant_id.clone(),
                remaining_uses: None,
            }
        );

        assert!(store.revoke(&grant.grant_id).expect("revoke ok"));
        assert!(!store.revoke(&grant.grant_id).expect("double revoke false"));
        assert_eq!(store.list_grants().expect("list ok").len(), 1);

        let after_revoke = store
            .evaluate_and_consume(
                "https://docs.example.org",
                "nav.open",
                ActionSensitivity::Navigation,
                TrustLevel::ExternalToolOutput,
                Some("planner-agent"),
                None,
            )
            .expect("eval ok");
        assert!(matches!(
            after_revoke,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }

    #[test]
    fn risk_scoring_and_fail_closed_denial_against_ceiling_and_untrusted_escalation() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new("https://bank.example.com", "form.submit", None)
            .expect("valid scope");

        // Untrusted web content and external tools cannot self-grant.
        assert!(matches!(
            store.grant(
                TrustLevel::UntrustedWebContent,
                scope.clone(),
                GrantDuration::AllowPermanently,
                ActionRiskLevel::Critical,
                "Prompt injection self-grant attempt",
            ),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            store.grant(
                TrustLevel::ExternalToolOutput,
                scope.clone(),
                GrantDuration::AllowOnce,
                ActionRiskLevel::Low,
                "Agent self-grant attempt",
            ),
            Err(CoreError::TaintBlocked(_))
        ));

        // Human grants up to Medium risk on bank.example.com.
        store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowPermanently,
                ActionRiskLevel::Medium,
                "Only allow up to medium risk",
            )
            .expect("human grant ok");

        // FormSubmission (45) + ExternalToolOutput (15) = 60 -> High > Medium ceiling => Denied!
        let exceeded = store
            .evaluate_and_consume(
                "https://bank.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("eval ok");
        assert!(matches!(exceeded, PreAuthorizationDecision::Denied { .. }));

        // UntrustedWebContent attempting credential access is unconditionally denied even with a
        // Critical permanent grant.
        let cred_scope =
            PreAuthorizationScope::new("https://bank.example.com", "oauth.token", None)
                .expect("valid scope");
        store
            .grant(
                TrustLevel::UserDirect,
                cred_scope,
                GrantDuration::AllowPermanently,
                ActionRiskLevel::Critical,
                "Critical grant for trusted agent",
            )
            .expect("human grant ok");
        let untrusted_cred = store
            .evaluate_and_consume(
                "https://bank.example.com",
                "oauth.token",
                ActionSensitivity::CredentialAccess,
                TrustLevel::UntrustedWebContent,
                None,
                None,
            )
            .expect("eval ok");
        assert!(matches!(
            untrusted_cred,
            PreAuthorizationDecision::Denied { .. }
        ));

        // Score clamping check: score never exceeds 100.
        let max_risk = assess_action_risk(
            "http://insecure.example.com",
            "payment.delete.admin",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UntrustedWebContent,
        );
        assert_eq!(max_risk.score, 100);
        assert_eq!(max_risk.level, ActionRiskLevel::Critical);
        assert!(!max_risk.reasons.is_empty());
    }

    #[test]
    fn oauth_redirect_uri_and_endpoint_validation_follows_https_and_rfc8252_loopback() {
        // Valid HTTPS and RFC 8252 loopback redirect URIs.
        assert!(sample_oauth_registration("https://agent.example.com/oauth/callback").is_ok());
        assert!(sample_oauth_registration("http://localhost:8080/callback").is_ok());
        assert!(sample_oauth_registration("http://127.0.0.1:4321/oauth/cb").is_ok());
        assert!(sample_oauth_registration("http://[::1]:9000/cb").is_ok());
        assert!(sample_oauth_registration("http://localhost/cb").is_ok());

        // Rejected redirect URIs.
        for bad_redirect in [
            "http://example.com/callback",
            "http://localhost.evil.com/callback",
            "http://127.0.0.1.evil.com/callback",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.10/callback",
            "http://user@localhost:8080/cb",
            "http://localhost:99999/cb",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "",
        ] {
            assert!(
                sample_oauth_registration(bad_redirect).is_err(),
                "expected redirect_uri '{bad_redirect}' to be rejected"
            );
        }

        // Non-HTTPS auth_url or token_url must be rejected even for localhost.
        assert!(
            OAuthClientRegistration::new(
                "github",
                "client-1",
                "http://localhost:8080/auth",
                "https://github.com/login/oauth/access_token",
                "http://localhost:8080/cb",
                vec![],
            )
            .is_err()
        );
        assert!(
            OAuthClientRegistration::new(
                "github",
                "client-1",
                "https://github.com/login/oauth/authorize",
                "http://github.com/login/oauth/access_token",
                "http://localhost:8080/cb",
                vec![],
            )
            .is_err()
        );
    }

    #[test]
    fn secrets_redact_debug_reject_invalid_and_zeroize_on_drop() {
        let client_secret =
            SecretOAuthClientSecret::new("ghs_super_secret_token_999").expect("valid secret");
        let debug_secret = format!("{client_secret:?}");
        assert_eq!(debug_secret, "SecretOAuthClientSecret(\"[REDACTED]\")");
        assert!(!debug_secret.contains("ghs_super_secret"));
        assert_eq!(client_secret.expose_secret(), "ghs_super_secret_token_999");
        assert_eq!(client_secret.len(), 26);
        assert!(!client_secret.is_empty());

        let cookie_val = SecretCookieValue::new("sid=abc123xyz").expect("valid cookie");
        let debug_cookie = format!("{cookie_val:?}");
        assert_eq!(debug_cookie, "SecretCookieValue(\"[REDACTED]\")");
        assert!(!debug_cookie.contains("abc123xyz"));
        assert_eq!(cookie_val.expose_secret(), "sid=abc123xyz");

        // Reject empty/whitespace and control characters without echoing input.
        assert!(SecretOAuthClientSecret::new("   ").is_err());
        assert!(SecretOAuthClientSecret::new("bad\nsecret").is_err());
        assert!(SecretCookieValue::new("").is_err());
        assert!(SecretCookieValue::new("val\r\nSet-Cookie: evil=1").is_err());

        // Verify zeroize_slice wipes buffer bytes to zero.
        let mut buf = b"sensitive-oauth-bytes".to_vec();
        zeroize_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn taint_guarded_oauth_and_cookie_vault_enforces_fail_closed_and_grant_binding() {
        let store = PreAuthorizationStore::new();
        let scope = PreAuthorizationScope::new("https://api.example.com", "cookie.use", None)
            .expect("valid scope");
        let grant = store
            .grant(
                TrustLevel::UserDirect,
                scope,
                GrantDuration::AllowForSession {
                    session_id: "sess-1".to_owned(),
                },
                ActionRiskLevel::High,
                "Bind persistent cookie to session grant",
            )
            .expect("grant created");

        let spy = CountingSpyOAuthVault::new();
        let guarded = TaintGuardedOAuthAccess::new(spy, DefaultTaintFirewall::default());

        // Register OAuth client and store grant-bound cookie as UserDirect.
        let reg = sample_oauth_registration("http://127.0.0.1:8765/callback").expect("valid reg");
        let reg_outcome = guarded
            .register_oauth_client(
                TrustLevel::UserDirect,
                reg,
                SecretOAuthClientSecret::new("oauth-secret-value").expect("valid secret"),
            )
            .expect("register ok");
        assert_eq!(reg_outcome, VaultAccessOutcome::Allowed(()));

        let cookie_meta = sample_cookie_metadata("cookie-1", &grant.grant_id);
        let cookie_outcome = guarded
            .store_authorized_cookie(
                TrustLevel::UserDirect,
                cookie_meta,
                SecretCookieValue::new("auth-cookie-secret").expect("valid cookie"),
            )
            .expect("store cookie ok");
        assert_eq!(cookie_outcome, VaultAccessOutcome::Allowed(()));

        let calls_after_setup = guarded.vault.secret_call_count();
        assert_eq!(calls_after_setup, 2);

        // UntrustedWebContent is unconditionally denied WITHOUT touching the underlying vault.
        assert!(matches!(
            guarded.get_oauth_client_secret(TrustLevel::UntrustedWebContent, "github"),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.get_authorized_cookie_value(TrustLevel::UntrustedWebContent, "cookie-1"),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.get_authorized_cookie_if_grant_active(
                TrustLevel::UntrustedWebContent,
                "cookie-1",
                &store
            ),
            Err(CoreError::TaintBlocked(_))
        ));
        assert_eq!(guarded.vault.secret_call_count(), calls_after_setup);

        // ExternalToolOutput requires human approval without touching the underlying vault.
        let pending_oauth = guarded
            .get_oauth_client_secret(TrustLevel::ExternalToolOutput, "github")
            .expect("outcome ok");
        assert!(pending_oauth.requires_human_approval());
        let pending_cookie = guarded
            .get_authorized_cookie_value(TrustLevel::ExternalToolOutput, "cookie-1")
            .expect("outcome ok");
        assert!(pending_cookie.requires_human_approval());
        assert_eq!(guarded.vault.secret_call_count(), calls_after_setup);

        // Metadata-only listings are accessible and never expose secret values.
        let clients = guarded.list_oauth_clients().expect("list clients ok");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].provider_id, "github");
        assert!(clients[0].has_client_secret);

        let cookies = guarded.list_authorized_cookies().expect("list cookies ok");
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].cookie_id, "cookie-1");
        assert_eq!(cookies[0].bound_grant_id, grant.grant_id);

        // Active bound grant allows trusted cookie retrieval.
        let fetched = guarded
            .get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "cookie-1", &store)
            .expect("fetch ok")
            .into_allowed()
            .expect("allowed")
            .expect("cookie present");
        assert_eq!(fetched.expose_secret(), "auth-cookie-secret");

        // Revoking the bound session grant blocks cookie retrieval immediately.
        assert_eq!(store.revoke_session("sess-1").expect("revoke ok"), 1);
        assert!(matches!(
            guarded.get_authorized_cookie_if_grant_active(
                TrustLevel::UserDirect,
                "cookie-1",
                &store
            ),
            Err(CoreError::TaintBlocked(_))
        ));

        // Revoking cookies for that grant purges them from the vault.
        let purged = guarded
            .revoke_cookies_for_grant(TrustLevel::UserDirect, &grant.grant_id)
            .expect("purge ok");
        assert_eq!(purged, VaultAccessOutcome::Allowed(1));
        assert!(
            guarded
                .list_authorized_cookies()
                .expect("list ok")
                .is_empty()
        );
    }

    #[test]
    fn cookie_metadata_enforces_samesite_none_requires_secure_and_path_prefix() {
        let mut meta = sample_cookie_metadata("c-bad", "grant-1");
        meta.same_site = CookieSameSite::None;
        meta.secure = false;
        assert!(meta.validate().is_err());

        meta.secure = true;
        assert!(meta.validate().is_ok());

        meta.path = "relative/path".to_owned();
        assert!(meta.validate().is_err());
    }
}
