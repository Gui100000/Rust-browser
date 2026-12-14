//! Granular human pre-authorizations with risk/trust scoring and dedicated agent OAuth
//! credential & authorized cookie storage.
//!
//! This module provides zero-dependency, `#![forbid(unsafe_code)]`, 100% Pure Rust primitives:
//! - [`RiskLevel`], [`TrustScore`] (clamped `0..=100`), and [`AuthorizationRiskAssessment`] for
//!   explicit, auditable risk and trust evaluation.
//! - [`PreAuthorizationScope`] (`AllowOnce`, `AllowNTimes`, `AllowForSession`, `AllowPermanently`),
//!   [`PreAuthorizationRule`], [`PreAuthorizationDecision`], and [`PreAuthorizationStore`] with
//!   atomic consumption, fail-closed taint-firewall enforcement (never allowing
//!   [`TrustLevel::UntrustedWebContent`] to silently bypass high/critical gates), rule/origin
//!   revocation, session clearing, and TOML/JSON persistence strictly for `AllowPermanently` rules.
//! - [`OAuthClientConfig`] (with redacted zero-on-drop [`SecretApiKey`] that is `!Serialize` and
//!   `!Clone`, optional [`VaultKeyHandle`] integration with [`ApiKeyVault`], HTTPS-only SSRF-checked
//!   `redirect_uri`, and validated `scopes`) and [`OAuthClientMetadata`] for safe non-secret
//!   serialization.
//! - [`CookieSameSite`], [`AuthorizedAgentCookie`], and [`AgentOAuthCookieJar`] for origin-,
//!   domain-, and path-scoped, taint-isolated agent cookies supporting persistent authorized
//!   cookies, session clearing (`clear_session_data`), and origin revocation.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::rights::{split_http_origin_and_path, wildcard_path_matches};
use crate::taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TrustLevel,
};
use crate::url_policy::NavigationPolicy;
use crate::vault::{ApiKeyVault, MAX_PROVIDER_ID_LEN, SecretApiKey, VaultKeyHandle};

/// Maximum permitted byte length for a pre-authorization rule identifier or action name.
pub const MAX_AUTH_IDENTIFIER_LEN: usize = 128;

/// Maximum nesting depth permitted by the built-in Pure-Rust JSON parser for rule snapshots.
const MAX_JSON_DEPTH: usize = 32;

/// Risk classification assigned to a candidate browser or agent action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Low-impact read-only or benign navigation action.
    Low,
    /// Moderate-impact state-mutating action such as form submission or insecure transport.
    Medium,
    /// High-impact action involving local file access, credentials, or privileged operations.
    High,
    /// Critical irreversible action such as financial payment or destructive mutation.
    Critical,
}

impl RiskLevel {
    /// Returns the canonical snake_case string representation of this risk tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Maps an [`ActionSensitivity`] to its baseline [`RiskLevel`].
    #[must_use]
    pub const fn from_sensitivity(sensitivity: ActionSensitivity) -> Self {
        match sensitivity {
            ActionSensitivity::ReadOnly | ActionSensitivity::Navigation => Self::Low,
            ActionSensitivity::FormSubmission => Self::Medium,
            ActionSensitivity::LocalFileUpload | ActionSensitivity::CredentialAccess => Self::High,
            ActionSensitivity::PaymentOrDestructive => Self::Critical,
        }
    }

    /// Returns `true` if this risk level is `High` or `Critical`.
    #[must_use]
    pub const fn is_high_or_critical(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    /// Elevates this risk level by one tier, saturating at [`Self::Critical`].
    #[must_use]
    pub const fn elevate(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }

    fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(CoreError::ConfigError(format!(
                "invalid RiskLevel value: '{raw}'"
            ))),
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Clamped `0..=100` trust score quantifying confidence in an action's provenance and transport.
///
/// Constructing or deserializing a [`TrustScore`] always clamps values above [`Self::MAX`] (`100`)
/// down to `100`.
///
/// # Examples
///
/// ```
/// use browser_core::{TrustLevel, TrustScore};
///
/// assert_eq!(TrustScore::new(150).value(), 100);
/// assert_eq!(TrustScore::new(72).value(), 72);
/// assert!(
///     TrustScore::from_trust_level(TrustLevel::UserDirect)
///         > TrustScore::from_trust_level(TrustLevel::UntrustedWebContent)
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "u8", into = "u8")]
pub struct TrustScore(u8);

impl TrustScore {
    /// Minimum possible trust score (`0`).
    pub const MIN: u8 = 0;

    /// Maximum possible trust score (`100`).
    pub const MAX: u8 = 100;

    /// Constructs a new [`TrustScore`], clamping `raw` to `0..=100`.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        if raw > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(raw)
        }
    }

    /// Returns the clamped numeric trust score in `0..=100`.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Derives a baseline [`TrustScore`] from a taint [`TrustLevel`].
    #[must_use]
    pub const fn from_trust_level(trust: TrustLevel) -> Self {
        match trust {
            TrustLevel::UntrustedWebContent => Self(10),
            TrustLevel::ExternalToolOutput => Self(40),
            TrustLevel::UserDirect => Self(90),
            TrustLevel::TrustedSystem => Self(100),
        }
    }

    /// Returns a new [`TrustScore`] reduced by `penalty`, saturating at [`Self::MIN`] (`0`).
    #[must_use]
    pub const fn saturating_sub(self, penalty: u8) -> Self {
        Self(self.0.saturating_sub(penalty))
    }

    /// Returns a new [`TrustScore`] increased by `bonus`, clamping at [`Self::MAX`] (`100`).
    #[must_use]
    pub const fn saturating_add(self, bonus: u8) -> Self {
        Self::new(self.0.saturating_add(bonus))
    }
}

impl From<u8> for TrustScore {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

impl From<TrustScore> for u8 {
    fn from(score: TrustScore) -> Self {
        score.0
    }
}

impl fmt::Display for TrustScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.0, Self::MAX)
    }
}

/// Explicit risk and trust evaluation rationale for a candidate action.
///
/// Combines [`ActionSensitivity`], [`TrustLevel`], and transport security (`is_https`) into an
/// auditable [`RiskLevel`], clamped [`TrustScore`], human-confirmation recommendation, and
/// human-readable `rationale`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRiskAssessment {
    /// Final evaluated risk tier after provenance and transport adjustments.
    pub risk_level: RiskLevel,
    /// Clamped `0..=100` trust score reflecting provenance and transport security.
    pub trust_score: TrustScore,
    /// Sensitivity tier of the evaluated action.
    pub sensitivity: ActionSensitivity,
    /// Taint provenance trust level of the caller/trigger.
    pub trust_level: TrustLevel,
    /// Whether explicit human confirmation is required absent a valid matching pre-authorization.
    pub requires_human_confirmation: bool,
    /// Human-readable explanation of how `risk_level` and `trust_score` were derived.
    pub rationale: String,
}

impl AuthorizationRiskAssessment {
    /// Evaluates risk and trust for an action with explicit sensitivity, provenance, optional
    /// normalized origin, and transport security flag (`is_https`).
    #[must_use]
    pub fn evaluate(
        sensitivity: ActionSensitivity,
        trust_level: TrustLevel,
        target_origin: Option<&str>,
        is_https: bool,
    ) -> Self {
        let mut risk_level = RiskLevel::from_sensitivity(sensitivity);
        let mut trust_score = TrustScore::from_trust_level(trust_level);
        let mut factors: Vec<String> = Vec::new();

        factors.push(format!(
            "baseline sensitivity {:?} -> risk {}",
            sensitivity, risk_level
        ));
        factors.push(format!(
            "provenance {:?} -> base trust {}",
            trust_level, trust_score
        ));

        if let Some(origin) = target_origin {
            factors.push(format!("origin {origin}"));
        }

        if !is_https {
            trust_score = trust_score.saturating_sub(20);
            if matches!(
                sensitivity,
                ActionSensitivity::Navigation
                    | ActionSensitivity::FormSubmission
                    | ActionSensitivity::LocalFileUpload
                    | ActionSensitivity::CredentialAccess
                    | ActionSensitivity::PaymentOrDestructive
            ) {
                risk_level = risk_level.elevate();
            }
            factors.push(format!(
                "non-HTTPS transport penalized trust to {} and elevated risk to {}",
                trust_score, risk_level
            ));
        }

        if trust_level == TrustLevel::UntrustedWebContent {
            if trust_score.value() > 20 {
                trust_score = TrustScore::new(20);
            }
            if sensitivity != ActionSensitivity::ReadOnly {
                risk_level = risk_level.elevate();
                factors.push(format!(
                    "untrusted web content elevated mutating/sensitive risk to {}",
                    risk_level
                ));
            }
        }

        let requires_human_confirmation = match trust_level {
            TrustLevel::TrustedSystem | TrustLevel::UserDirect => {
                risk_level == RiskLevel::Critical && !is_https
            }
            TrustLevel::ExternalToolOutput => risk_level >= RiskLevel::Medium,
            TrustLevel::UntrustedWebContent => sensitivity != ActionSensitivity::ReadOnly,
        };

        let rationale = factors.join("; ");

        Self {
            risk_level,
            trust_score,
            sensitivity,
            trust_level,
            requires_human_confirmation,
            rationale,
        }
    }
}

/// Lifetime and usage budget of a human-granted [`PreAuthorizationRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreAuthorizationScope {
    /// Permits a single matching action and expires atomically on first consumption.
    AllowOnce,
    /// Permits a bounded number of matching actions (`remaining >= 1`), decrementing atomically on
    /// each consumption and expiring once `remaining` reaches zero.
    AllowNTimes {
        /// Remaining permitted invocations (must be `>= 1`).
        remaining: u32,
    },
    /// Permits matching actions for the duration of the active browser session; cleared by
    /// [`PreAuthorizationStore::clear_session_rules`] and never persisted to disk.
    AllowForSession,
    /// Permits matching actions persistently across restarts and is included in TOML/JSON
    /// persistence exports.
    AllowPermanently,
}

impl PreAuthorizationScope {
    /// Constructs [`Self::AllowNTimes`], rejecting `count == 0`.
    pub fn allow_n_times(count: u32) -> Result<Self, CoreError> {
        if count == 0 {
            return Err(CoreError::ConfigError(
                "AllowNTimes scope requires remaining >= 1".to_owned(),
            ));
        }
        Ok(Self::AllowNTimes { remaining: count })
    }

    /// Validates scope invariants (specifically that `AllowNTimes { remaining }` has
    /// `remaining >= 1`).
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Self::AllowNTimes { remaining } = *self
            && remaining == 0
        {
            return Err(CoreError::ConfigError(
                "AllowNTimes scope requires remaining >= 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `true` if this scope is [`Self::AllowPermanently`].
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        matches!(self, Self::AllowPermanently)
    }

    /// Returns `true` if this scope is [`Self::AllowForSession`].
    #[must_use]
    pub const fn is_session_scoped(&self) -> bool {
        matches!(self, Self::AllowForSession)
    }
}

/// Granular human pre-authorization rule scoping an allowed action to a validated origin,
/// optional resource pattern, risk ceiling, trust floor, and lifetime [`PreAuthorizationScope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthorizationRule {
    /// Unique non-empty identifier for this rule (used for targeted revocation).
    pub id: String,
    /// Canonical action name (e.g., `"form.submit"`, `"oauth.authorize"`, `"file.upload"`).
    pub action: String,
    /// Sensitivity tier of the action covered by this rule.
    pub sensitivity: ActionSensitivity,
    /// Validated, lowercase-normalized target origin (e.g., `"https://api.example.com"`).
    pub target_origin: String,
    /// Optional resource or path pattern (supports `*` and `$` via [`wildcard_path_matches`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pattern: Option<String>,
    /// Lifetime and usage budget of this pre-authorization rule.
    pub scope: PreAuthorizationScope,
    /// Maximum [`RiskLevel`] this rule is permitted to satisfy.
    pub max_risk: RiskLevel,
    /// Minimum [`TrustScore`] required for an action to consume this rule.
    pub min_trust_score: TrustScore,
    /// Provenance of the principal that granted this rule (must be `UserDirect` or
    /// `TrustedSystem`).
    pub granted_by: TrustLevel,
    /// Optional human-readable note explaining why this pre-authorization was granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PreAuthorizationRule {
    /// Validates all rule invariants and returns a normalized copy with canonical `target_origin`.
    pub fn validated(mut self) -> Result<Self, CoreError> {
        self.validate_and_normalize()?;
        Ok(self)
    }

    /// Validates all rule invariants without modifying `self`.
    pub fn validate(&self) -> Result<(), CoreError> {
        let mut copy = self.clone();
        copy.validate_and_normalize()
    }

    fn validate_and_normalize(&mut self) -> Result<(), CoreError> {
        if !matches!(
            self.granted_by,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "pre-authorization rules may only be granted by UserDirect or TrustedSystem"
                    .to_owned(),
            ));
        }

        validate_auth_identifier(&self.id, "rule id")?;
        validate_auth_identifier(&self.action, "action")?;
        self.scope.validate()?;

        let (normalized_origin, _path, _is_https) =
            normalize_and_validate_origin(&self.target_origin)?;
        self.target_origin = normalized_origin;

        if let Some(pattern) = &self.resource_pattern
            && (pattern.trim().is_empty() || pattern.chars().any(char::is_control))
        {
            return Err(CoreError::ConfigError(
                "resource_pattern must be non-empty and free of control characters".to_owned(),
            ));
        }

        Ok(())
    }

    fn matches_resource(&self, resource: Option<&str>) -> bool {
        match (&self.resource_pattern, resource) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(pattern), Some(actual)) => {
                actual == pattern
                    || wildcard_path_matches(pattern, actual)
                    || (pattern.ends_with('/') && actual.starts_with(pattern))
            }
        }
    }
}

/// Outcome of evaluating a candidate action against [`PreAuthorizationStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PreAuthorizationDecision {
    /// Action matched a valid pre-authorization rule and was atomically authorized.
    Allowed {
        /// Identifier of the rule that satisfied the action.
        rule_id: String,
        /// Remaining uses for finite scopes (`Some(0)` when expired on consumption), or `None`
        /// for session/permanent rules.
        remaining_uses: Option<u32>,
        /// Risk and trust assessment recorded for this decision.
        assessment: AuthorizationRiskAssessment,
    },
    /// No eligible pre-authorization rule satisfied the action; explicit human approval is needed.
    RequireHumanApproval {
        /// Explanation of why human approval is required.
        reason: String,
        /// Risk and trust assessment recorded for this decision.
        assessment: AuthorizationRiskAssessment,
    },
    /// Action was hard-denied by taint or security policy without consuming any rule.
    Denied {
        /// Explanation of why the action was denied.
        reason: String,
        /// Risk and trust assessment recorded for this decision.
        assessment: AuthorizationRiskAssessment,
    },
}

/// Serializable snapshot containing strictly [`PreAuthorizationScope::AllowPermanently`] rules.
///
/// Ephemeral (`AllowOnce`, `AllowNTimes`) and session (`AllowForSession`) rules are never included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentPreAuthorizationSnapshot {
    /// Permanent human pre-authorization rules eligible for durable persistence.
    #[serde(default)]
    pub rules: Vec<PreAuthorizationRule>,
}

impl PersistentPreAuthorizationSnapshot {
    /// Serializes this snapshot to TOML after verifying every entry is `AllowPermanently`.
    pub fn to_toml(&self) -> Result<String, CoreError> {
        self.validate_all_permanent()?;
        toml::to_string_pretty(self).map_err(|err| CoreError::ConfigError(err.to_string()))
    }

    /// Parses and validates a TOML snapshot, rejecting any non-permanent or untrusted rules.
    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let mut snapshot: Self =
            toml::from_str(raw).map_err(|err| CoreError::ConfigError(err.to_string()))?;
        snapshot.validate_and_normalize_all_permanent()?;
        Ok(snapshot)
    }

    /// Serializes this snapshot to JSON in 100% Pure Rust with zero external JSON crate
    /// dependencies, verifying every entry is `AllowPermanently`.
    pub fn to_json(&self) -> Result<String, CoreError> {
        self.validate_all_permanent()?;
        Ok(serialize_snapshot_json(self))
    }

    /// Parses and validates a JSON snapshot in 100% Pure Rust, rejecting any non-permanent or
    /// untrusted rules.
    pub fn from_json(raw: &str) -> Result<Self, CoreError> {
        let mut snapshot = parse_snapshot_json(raw)?;
        snapshot.validate_and_normalize_all_permanent()?;
        Ok(snapshot)
    }

    fn validate_all_permanent(&self) -> Result<(), CoreError> {
        for rule in &self.rules {
            rule.validate()?;
            if !rule.scope.is_persistent() {
                return Err(CoreError::ConfigError(format!(
                    "rule '{}' has non-permanent scope and cannot be persisted",
                    rule.id
                )));
            }
        }
        Ok(())
    }

    fn validate_and_normalize_all_permanent(&mut self) -> Result<(), CoreError> {
        for rule in &mut self.rules {
            rule.validate_and_normalize()?;
            if !rule.scope.is_persistent() {
                return Err(CoreError::ConfigError(format!(
                    "rule '{}' has non-permanent scope and cannot be loaded from persistent storage",
                    rule.id
                )));
            }
        }
        Ok(())
    }
}

/// Thread-safe store managing granular human pre-authorization rules with atomic consumption,
/// fail-closed taint-firewall enforcement, revocation, session clearing, and TOML/JSON
/// persistence for `AllowPermanently` rules.
#[derive(Default)]
pub struct PreAuthorizationStore {
    rules: RwLock<BTreeMap<String, PreAuthorizationRule>>,
    firewall: DefaultTaintFirewall,
}

impl fmt::Debug for PreAuthorizationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.rules.read().map(|g| g.len()).ok();
        f.debug_struct("PreAuthorizationStore")
            .field("rule_count", &count)
            .field("strict_firewall", &self.firewall.is_strict())
            .finish()
    }
}

impl PreAuthorizationStore {
    /// Creates an empty [`PreAuthorizationStore`] backed by a strict [`DefaultTaintFirewall`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            rules: RwLock::new(BTreeMap::new()),
            firewall: DefaultTaintFirewall::default(),
        }
    }

    /// Grants and registers a validated [`PreAuthorizationRule`], replacing any existing rule with
    /// the same `id`.
    pub fn grant_rule(&self, rule: PreAuthorizationRule) -> Result<(), CoreError> {
        let normalized = rule.validated()?;
        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        guard.insert(normalized.id.clone(), normalized);
        Ok(())
    }

    /// Revokes the rule identified by `rule_id`, returning `Ok(true)` if a rule was removed.
    pub fn revoke_rule(&self, rule_id: &str) -> Result<bool, CoreError> {
        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.remove(rule_id).is_some())
    }

    /// Revokes all rules targeting `origin`, returning the number of removed rules.
    pub fn revoke_origin(&self, origin: &str) -> Result<usize, CoreError> {
        let (normalized_origin, _, _) = normalize_and_validate_origin(origin)?;
        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let before = guard.len();
        guard.retain(|_, rule| rule.target_origin != normalized_origin);
        Ok(before - guard.len())
    }

    /// Clears all [`PreAuthorizationScope::AllowForSession`] rules while keeping
    /// [`PreAuthorizationScope::AllowPermanently`] rules intact.
    ///
    /// Returns the number of removed session rules.
    pub fn clear_session_rules(&self) -> Result<usize, CoreError> {
        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let before = guard.len();
        guard.retain(|_, rule| !rule.scope.is_session_scoped());
        Ok(before - guard.len())
    }

    /// Clears all non-permanent rules (`AllowOnce`, `AllowNTimes`, and `AllowForSession`),
    /// preserving only [`PreAuthorizationScope::AllowPermanently`] rules.
    pub fn clear_non_permanent_rules(&self) -> Result<usize, CoreError> {
        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let before = guard.len();
        guard.retain(|_, rule| rule.scope.is_persistent());
        Ok(before - guard.len())
    }

    /// Returns a cloned snapshot of a specific rule by `rule_id`, if present.
    pub fn get_rule(&self, rule_id: &str) -> Result<Option<PreAuthorizationRule>, CoreError> {
        let guard = self.rules.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.get(rule_id).cloned())
    }

    /// Returns all currently active rules in deterministic `id` order.
    pub fn list_rules(&self) -> Result<Vec<PreAuthorizationRule>, CoreError> {
        let guard = self.rules.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.values().cloned().collect())
    }

    /// Returns the total number of active rules currently stored.
    pub fn len(&self) -> Result<usize, CoreError> {
        let guard = self.rules.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        Ok(guard.len())
    }

    /// Returns `true` if no rules are currently stored.
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        Ok(self.len()? == 0)
    }

    /// Evaluates an action against risk/trust scoring, the taint firewall, and stored
    /// pre-authorization rules, atomically decrementing `AllowNTimes` or expiring `AllowOnce`
    /// upon consumption.
    ///
    /// # Security Invariants
    /// - [`TrustLevel::UntrustedWebContent`] can **never** silently bypass `High` or `Critical`
    ///   risk gates (nor `CredentialAccess` / `PaymentOrDestructive` actions), even if a matching
    ///   pre-authorization rule exists; such attempts return [`PreAuthorizationDecision::Denied`]
    ///   without consuming any rule.
    pub fn evaluate_and_consume(
        &self,
        action: &str,
        sensitivity: ActionSensitivity,
        trust_level: TrustLevel,
        target_url_or_origin: &str,
        resource_override: Option<&str>,
    ) -> Result<PreAuthorizationDecision, CoreError> {
        validate_auth_identifier(action, "action")?;
        let (origin, extracted_path, is_https) =
            normalize_and_validate_origin(target_url_or_origin)?;
        let effective_resource = resource_override.or(extracted_path.as_deref());

        let assessment = AuthorizationRiskAssessment::evaluate(
            sensitivity,
            trust_level,
            Some(&origin),
            is_https,
        );

        // Fail-closed taint firewall check: UntrustedWebContent can never silently bypass
        // high/critical gates or taint-denied actions, and must not burn a rule budget.
        if let TaintDecision::Deny { reason } = self.firewall.evaluate(trust_level, sensitivity) {
            return Ok(PreAuthorizationDecision::Denied { reason, assessment });
        }
        if trust_level == TrustLevel::UntrustedWebContent
            && assessment.risk_level.is_high_or_critical()
        {
            return Ok(PreAuthorizationDecision::Denied {
                reason: format!(
                    "untrusted web content cannot silently bypass {} risk gate for action '{action}'",
                    assessment.risk_level
                ),
                assessment,
            });
        }

        let mut guard = self.rules.write().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;

        let matched_id = guard
            .iter()
            .find(|(_, rule)| {
                rule.action == action
                    && rule.sensitivity == sensitivity
                    && rule.target_origin == origin
                    && rule.matches_resource(effective_resource)
                    && assessment.risk_level <= rule.max_risk
                    && assessment.trust_score >= rule.min_trust_score
            })
            .map(|(id, _)| id.clone());

        let Some(rule_id) = matched_id else {
            return Ok(PreAuthorizationDecision::RequireHumanApproval {
                reason: format!(
                    "no matching pre-authorization rule for action '{action}' on {origin} (risk={}, trust={})",
                    assessment.risk_level, assessment.trust_score
                ),
                assessment,
            });
        };

        let remaining_uses = match guard.get_mut(&rule_id) {
            Some(rule) => match &mut rule.scope {
                PreAuthorizationScope::AllowOnce => {
                    guard.remove(&rule_id);
                    Some(0)
                }
                PreAuthorizationScope::AllowNTimes { remaining } => {
                    if *remaining <= 1 {
                        guard.remove(&rule_id);
                        Some(0)
                    } else {
                        *remaining -= 1;
                        Some(*remaining)
                    }
                }
                PreAuthorizationScope::AllowForSession
                | PreAuthorizationScope::AllowPermanently => None,
            },
            None => None,
        };

        Ok(PreAuthorizationDecision::Allowed {
            rule_id,
            remaining_uses,
            assessment,
        })
    }

    /// Exports a [`PersistentPreAuthorizationSnapshot`] containing **only**
    /// [`PreAuthorizationScope::AllowPermanently`] rules.
    pub fn export_permanent_snapshot(
        &self,
    ) -> Result<PersistentPreAuthorizationSnapshot, CoreError> {
        let guard = self.rules.read().map_err(|_| {
            CoreError::ConfigError("pre-authorization store lock poisoned".to_owned())
        })?;
        let rules = guard
            .values()
            .filter(|rule| rule.scope.is_persistent())
            .cloned()
            .collect();
        Ok(PersistentPreAuthorizationSnapshot { rules })
    }

    /// Serializes **only** [`PreAuthorizationScope::AllowPermanently`] rules to TOML.
    pub fn to_toml(&self) -> Result<String, CoreError> {
        self.export_permanent_snapshot()?.to_toml()
    }

    /// Loads a [`PreAuthorizationStore`] from a TOML snapshot of permanent rules.
    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let snapshot = PersistentPreAuthorizationSnapshot::from_toml(raw)?;
        Self::from_snapshot(snapshot)
    }

    /// Serializes **only** [`PreAuthorizationScope::AllowPermanently`] rules to JSON.
    pub fn to_json(&self) -> Result<String, CoreError> {
        self.export_permanent_snapshot()?.to_json()
    }

    /// Loads a [`PreAuthorizationStore`] from a JSON snapshot of permanent rules.
    pub fn from_json(raw: &str) -> Result<Self, CoreError> {
        let snapshot = PersistentPreAuthorizationSnapshot::from_json(raw)?;
        Self::from_snapshot(snapshot)
    }

    fn from_snapshot(snapshot: PersistentPreAuthorizationSnapshot) -> Result<Self, CoreError> {
        let store = Self::new();
        for rule in snapshot.rules {
            store.grant_rule(rule)?;
        }
        Ok(store)
    }
}

/// Non-secret, TOML/JSON-serializable OAuth client metadata referencing any client secret strictly
/// via an opaque [`VaultKeyHandle`] rather than raw secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientMetadata {
    /// Lowercase ASCII slug identifying the OAuth provider (e.g., `"github"`, `"google"`).
    pub provider_id: String,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// Optional opaque [`VaultKeyHandle`] referencing the client secret in an [`ApiKeyVault`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_handle: Option<VaultKeyHandle>,
    /// HTTPS-validated, SSRF-checked OAuth callback redirect URI.
    pub redirect_uri: String,
    /// Validated OAuth permission scopes requested for the agent.
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl OAuthClientMetadata {
    /// Validates provider slug, client ID, optional vault handle, HTTPS redirect URI, and scopes.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_oauth_provider_id(&self.provider_id)?;
        validate_oauth_client_id(&self.client_id)?;
        validate_https_redirect_uri(&self.redirect_uri)?;
        validate_oauth_scopes(&self.scopes)?;
        Ok(())
    }
}

/// Dedicated agent OAuth client configuration with redacted zero-on-drop `client_secret` and
/// HTTPS-only `redirect_uri` validation.
///
/// [`OAuthClientConfig`] intentionally omits `Serialize`, `Deserialize`, and `Clone` because it
/// may hold a live [`SecretApiKey`]. Use [`Self::store_secret_in_vault`] and [`Self::to_metadata`]
/// to persist non-secret metadata safely via [`VaultKeyHandle`] and [`ApiKeyVault`].
///
/// # Compile-time safety guarantees
///
/// `OAuthClientConfig` cannot be serialized with `serde`:
///
/// ```compile_fail
/// use browser_core::OAuthClientConfig;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<OAuthClientConfig>();
/// ```
///
/// `OAuthClientConfig` cannot be cloned:
///
/// ```compile_fail
/// use browser_core::OAuthClientConfig;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<OAuthClientConfig>();
/// ```
pub struct OAuthClientConfig {
    provider_id: String,
    client_id: String,
    client_secret: Option<SecretApiKey>,
    client_secret_handle: Option<VaultKeyHandle>,
    redirect_uri: String,
    scopes: Vec<String>,
}

impl fmt::Debug for OAuthClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClientConfig")
            .field("provider_id", &self.provider_id)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_secret_handle", &self.client_secret_handle)
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl OAuthClientConfig {
    /// Creates a validated [`OAuthClientConfig`] with an optional in-memory zero-on-drop
    /// [`SecretApiKey`] and/or an opaque [`VaultKeyHandle`].
    pub fn new(
        provider_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<SecretApiKey>,
        client_secret_handle: Option<VaultKeyHandle>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Result<Self, CoreError> {
        let provider_id = provider_id.into();
        let client_id = client_id.into();
        let redirect_uri = validate_https_redirect_uri(&redirect_uri.into())?;

        validate_oauth_provider_id(&provider_id)?;
        validate_oauth_client_id(&client_id)?;
        validate_oauth_scopes(&scopes)?;

        Ok(Self {
            provider_id,
            client_id,
            client_secret,
            client_secret_handle,
            redirect_uri,
            scopes,
        })
    }

    /// Creates a validated [`OAuthClientConfig`] referencing its secret strictly via an opaque
    /// [`VaultKeyHandle`] stored in an [`ApiKeyVault`].
    pub fn with_vault_handle(
        provider_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret_handle: VaultKeyHandle,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Result<Self, CoreError> {
        Self::new(
            provider_id,
            client_id,
            None,
            Some(client_secret_handle),
            redirect_uri,
            scopes,
        )
    }

    /// Moves the in-memory `client_secret` into `vault` under `handle`, wiping the inline secret
    /// from this config and recording only the opaque [`VaultKeyHandle`].
    pub fn store_secret_in_vault<V: ApiKeyVault + ?Sized>(
        &mut self,
        vault: &V,
        handle: VaultKeyHandle,
    ) -> Result<(), CoreError> {
        let secret = self.client_secret.take().ok_or_else(|| {
            CoreError::ConfigError(
                "no in-memory client_secret present to store in vault".to_owned(),
            )
        })?;
        vault.store_key(&handle, secret)?;
        self.client_secret_handle = Some(handle);
        Ok(())
    }

    /// Resolves the active client secret, preferring an inline [`SecretApiKey`] if present, or
    /// loading from `vault` via `client_secret_handle`.
    pub fn resolve_secret_from_vault<V: ApiKeyVault + ?Sized>(
        &self,
        vault: &V,
    ) -> Result<Option<SecretApiKey>, CoreError> {
        if let Some(handle) = &self.client_secret_handle {
            return vault.get_key(handle);
        }
        Ok(None)
    }

    /// Returns a non-secret, serializable [`OAuthClientMetadata`] projection of this config.
    #[must_use]
    pub fn to_metadata(&self) -> OAuthClientMetadata {
        OAuthClientMetadata {
            provider_id: self.provider_id.clone(),
            client_id: self.client_id.clone(),
            client_secret_handle: self.client_secret_handle.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scopes: self.scopes.clone(),
        }
    }

    /// Returns the validated OAuth provider identifier.
    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Returns the public OAuth client identifier.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Returns a reference to the inline [`SecretApiKey`], if present.
    #[must_use]
    pub const fn client_secret(&self) -> Option<&SecretApiKey> {
        self.client_secret.as_ref()
    }

    /// Returns the opaque [`VaultKeyHandle`] referencing the client secret in an [`ApiKeyVault`].
    #[must_use]
    pub const fn client_secret_handle(&self) -> Option<&VaultKeyHandle> {
        self.client_secret_handle.as_ref()
    }

    /// Returns the validated HTTPS redirect URI.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Returns the validated OAuth permission scopes.
    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }
}

/// `SameSite` attribute governing cross-site transmission of an [`AuthorizedAgentCookie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieSameSite {
    /// Cookie is only sent in first-party contexts.
    Strict,
    /// Cookie is sent on top-level cross-site navigations and first-party requests.
    Lax,
    /// Cookie may be sent in cross-site requests (requires `secure = true`).
    None,
}

/// Origin-, domain-, and path-scoped authorized cookie stored in [`AgentOAuthCookieJar`].
///
/// The cookie `value` is private and redacted in [`fmt::Debug`] so authentication tokens never
/// leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedAgentCookie {
    /// Cookie name (validated RFC 6265 token).
    pub name: String,
    value: String,
    /// Validated lowercase-normalized origin that owns this cookie.
    pub origin: String,
    /// Lowercase-normalized domain scope (must match or be a valid parent domain of `origin`).
    pub domain: String,
    /// Path scope prefix (must start with `'/'`).
    pub path: String,
    /// Prevents client-side script access when `true`.
    pub http_only: bool,
    /// Restricts transmission to HTTPS origins when `true`.
    pub secure: bool,
    /// Cross-site transmission policy.
    pub same_site: CookieSameSite,
    /// Optional expiration timestamp in Unix epoch seconds (`None` = no explicit expiry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_secs: Option<u64>,
    /// Whether this authorized cookie persists across [`AgentOAuthCookieJar::clear_session_data`].
    pub persistent: bool,
    /// Provenance of the principal that authorized this cookie (`UserDirect` or `TrustedSystem`).
    pub authorized_by: TrustLevel,
}

impl fmt::Debug for AuthorizedAgentCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedAgentCookie")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("origin", &self.origin)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("http_only", &self.http_only)
            .field("secure", &self.secure)
            .field("same_site", &self.same_site)
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .field("persistent", &self.persistent)
            .field("authorized_by", &self.authorized_by)
            .finish()
    }
}

/// Construction parameters for [`AuthorizedAgentCookie::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCookieParams {
    /// Cookie name (non-empty RFC 6265 token).
    pub name: String,
    /// Cookie value (non-empty, free of control characters and `;`).
    pub value: String,
    /// Owning origin URL (validated via [`NavigationPolicy`]).
    pub origin: String,
    /// Domain scope (defaults to the origin's host when `None`).
    pub domain: Option<String>,
    /// Path scope prefix (must start with `'/'`; defaults to `"/"`).
    pub path: String,
    /// Whether the cookie is `HttpOnly`.
    pub http_only: bool,
    /// Whether the cookie requires HTTPS (`Secure`).
    pub secure: bool,
    /// `SameSite` policy.
    pub same_site: CookieSameSite,
    /// Optional Unix epoch expiration timestamp in seconds.
    pub expires_at_epoch_secs: Option<u64>,
    /// Whether this cookie survives [`AgentOAuthCookieJar::clear_session_data`].
    pub persistent: bool,
    /// Provenance authorizing this cookie (must be `UserDirect` or `TrustedSystem`).
    pub authorized_by: TrustLevel,
}

impl AuthorizedAgentCookie {
    /// Constructs and validates a new [`AuthorizedAgentCookie`].
    pub fn new(params: AuthorizedCookieParams) -> Result<Self, CoreError> {
        let (origin, _, _) = normalize_and_validate_origin(&params.origin)?;
        let origin_host = extract_host_from_origin(&origin)?;
        let domain = match params.domain {
            Some(raw_domain) => normalize_and_validate_cookie_domain(&raw_domain, &origin_host)?,
            None => origin_host,
        };

        let cookie = Self {
            name: params.name,
            value: params.value,
            origin,
            domain,
            path: params.path,
            http_only: params.http_only,
            secure: params.secure,
            same_site: params.same_site,
            expires_at_epoch_secs: params.expires_at_epoch_secs,
            persistent: params.persistent,
            authorized_by: params.authorized_by,
        };
        cookie.validate()?;
        Ok(cookie)
    }

    /// Validates all cookie security, scoping, and taint invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !matches!(
            self.authorized_by,
            TrustLevel::UserDirect | TrustLevel::TrustedSystem
        ) {
            return Err(CoreError::TaintBlocked(
                "authorized agent cookies may only be created by UserDirect or TrustedSystem"
                    .to_owned(),
            ));
        }

        validate_cookie_name(&self.name)?;
        validate_cookie_value(&self.value)?;

        let (normalized_origin, _, _) = normalize_and_validate_origin(&self.origin)?;
        let origin_host = extract_host_from_origin(&normalized_origin)?;
        normalize_and_validate_cookie_domain(&self.domain, &origin_host)?;

        if !self.path.starts_with('/') || self.path.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "cookie path must start with '/' and contain no control characters".to_owned(),
            ));
        }

        if self.same_site == CookieSameSite::None && !self.secure {
            return Err(CoreError::ConfigError(
                "SameSite=None cookies must set secure = true".to_owned(),
            ));
        }

        Ok(())
    }

    /// Exposes the underlying cookie value for outbound HTTP `Cookie` header assembly.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Returns `true` if this cookie has an expiry timestamp at or before `now_epoch_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_epoch_secs: u64) -> bool {
        match self.expires_at_epoch_secs {
            Some(expires_at) => now_epoch_secs >= expires_at,
            None => false,
        }
    }

    /// Returns `true` if this cookie is eligible to be sent to `request_origin` and
    /// `request_path` at `now_epoch_secs`.
    #[must_use]
    pub fn matches_request(
        &self,
        request_origin: &str,
        request_path: &str,
        is_https: bool,
        now_epoch_secs: u64,
    ) -> bool {
        if self.is_expired(now_epoch_secs) {
            return false;
        }
        if self.secure && !is_https {
            return false;
        }

        let Ok(request_host) = extract_host_from_origin(request_origin) else {
            return false;
        };
        if !domain_matches_host(&self.domain, &request_host) {
            return false;
        }

        cookie_path_matches(&self.path, request_path)
    }
}

type CookieKey = (String, String, String, String);

/// Thread-safe, taint-isolated cookie jar for dedicated agent OAuth and authorized session
/// cookies.
///
/// Enforces:
/// - **Taint isolation**: [`TrustLevel::UntrustedWebContent`] is unconditionally blocked from
///   storing or reading authorized agent cookies, and [`TrustLevel::ExternalToolOutput`] cannot
///   inject cookies.
/// - **Origin/domain/path & transport scoping**: only non-expired cookies matching the request's
///   domain, path, and HTTPS status are returned.
/// - **Session vs. persistent separation**: [`Self::clear_session_data`] wipes session cookies
///   while preserving persistent authorized cookies; [`Self::revoke_origin`] removes all cookies
///   for an origin regardless of persistence.
#[derive(Default)]
pub struct AgentOAuthCookieJar {
    cookies: RwLock<BTreeMap<CookieKey, AuthorizedAgentCookie>>,
}

impl fmt::Debug for AgentOAuthCookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.cookies.read().map(|g| g.len()).ok();
        f.debug_struct("AgentOAuthCookieJar")
            .field("cookie_count", &count)
            .finish()
    }
}

impl AgentOAuthCookieJar {
    /// Creates an empty [`AgentOAuthCookieJar`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores or updates a validated [`AuthorizedAgentCookie`], enforcing taint isolation.
    pub fn store_cookie(
        &self,
        trust: TrustLevel,
        cookie: AuthorizedAgentCookie,
    ) -> Result<(), CoreError> {
        if !matches!(trust, TrustLevel::UserDirect | TrustLevel::TrustedSystem) {
            return Err(CoreError::TaintBlocked(
                "only UserDirect or TrustedSystem may store authorized agent cookies".to_owned(),
            ));
        }
        cookie.validate()?;
        let key = (
            cookie.origin.clone(),
            cookie.domain.clone(),
            cookie.path.clone(),
            cookie.name.clone(),
        );
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        guard.insert(key, cookie);
        Ok(())
    }

    /// Returns all non-expired authorized cookies matching `request_url` at `now_epoch_secs`.
    ///
    /// Unconditionally blocks [`TrustLevel::UntrustedWebContent`] to preserve taint isolation.
    pub fn cookies_for_request(
        &self,
        trust: TrustLevel,
        request_url: &str,
        now_epoch_secs: u64,
    ) -> Result<Vec<AuthorizedAgentCookie>, CoreError> {
        if trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content cannot access authorized agent cookies".to_owned(),
            ));
        }

        let (origin, path_opt, is_https) = normalize_and_validate_origin(request_url)?;
        let request_path = path_opt.as_deref().unwrap_or("/");

        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;

        Ok(guard
            .values()
            .filter(|cookie| {
                cookie.matches_request(&origin, request_path, is_https, now_epoch_secs)
            })
            .cloned()
            .collect())
    }

    /// Clears all non-persistent (session) cookies while preserving persistent authorized cookies.
    ///
    /// Returns the number of session cookies removed.
    pub fn clear_session_data(&self) -> Result<usize, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, cookie| cookie.persistent);
        Ok(before - guard.len())
    }

    /// Revokes all cookies (both session and persistent) belonging to `origin` or matching its
    /// host, returning the number of removed cookies.
    pub fn revoke_origin(&self, origin: &str) -> Result<usize, CoreError> {
        let (normalized_origin, _, _) = normalize_and_validate_origin(origin)?;
        let host = extract_host_from_origin(&normalized_origin)?;
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, cookie| {
            cookie.origin != normalized_origin && !domain_matches_host(&cookie.domain, &host)
        });
        Ok(before - guard.len())
    }

    /// Revokes a specific cookie by `origin` and `name`, returning the number of removed entries.
    pub fn revoke_cookie(&self, origin: &str, name: &str) -> Result<usize, CoreError> {
        let (normalized_origin, _, _) = normalize_and_validate_origin(origin)?;
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, cookie| !(cookie.origin == normalized_origin && cookie.name == name));
        Ok(before - guard.len())
    }

    /// Removes all cookies expired at or before `now_epoch_secs`, returning the count removed.
    pub fn prune_expired(&self, now_epoch_secs: u64) -> Result<usize, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, cookie| !cookie.is_expired(now_epoch_secs));
        Ok(before - guard.len())
    }

    /// Removes all cookies (both session and persistent) from the jar.
    pub fn clear_all(&self) -> Result<(), CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        guard.clear();
        Ok(())
    }

    /// Returns the number of cookies currently stored in the jar.
    pub fn len(&self) -> Result<usize, CoreError> {
        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("agent cookie jar lock poisoned".to_owned()))?;
        Ok(guard.len())
    }

    /// Returns `true` if no cookies are currently stored in the jar.
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        Ok(self.len()? == 0)
    }
}

// ---------------------------------------------------------------------------
// Internal validation & normalization helpers
// ---------------------------------------------------------------------------

fn validate_auth_identifier(raw: &str, label: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_AUTH_IDENTIFIER_LEN {
        return Err(CoreError::ConfigError(format!(
            "{label} must be between 1 and {MAX_AUTH_IDENTIFIER_LEN} ASCII bytes"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(CoreError::ConfigError(format!(
            "{label} may only contain ASCII alphanumerics and '-', '_', '.', ':'"
        )));
    }
    Ok(())
}

fn validate_oauth_provider_id(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_PROVIDER_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "OAuth provider_id must be between 1 and {MAX_PROVIDER_ID_LEN} ASCII bytes"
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

fn validate_oauth_client_id(raw: &str) -> Result<(), CoreError> {
    if raw.trim().is_empty() || raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(
            "OAuth client_id must be 1..=256 non-control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_oauth_scopes(scopes: &[String]) -> Result<(), CoreError> {
    for scope in scopes {
        if scope.is_empty()
            || scope.len() > 128
            || scope.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(CoreError::ConfigError(
                "OAuth scopes must be non-empty tokens free of whitespace and control characters"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_https_redirect_uri(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let validated = NavigationPolicy::default()
        .validate_url(trimmed)
        .map_err(|err| match err {
            CoreError::NavigationBlocked(reason) => CoreError::ConfigError(reason),
            other => other,
        })?;
    let normalized = validated.as_str();
    let is_https = normalized
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must use the https:// scheme".to_owned(),
        ));
    }
    if normalized.contains('#') {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not contain a URI fragment ('#')".to_owned(),
        ));
    }
    Ok(normalized.to_owned())
}

fn normalize_and_validate_origin(raw: &str) -> Result<(String, Option<String>, bool), CoreError> {
    let trimmed = raw.trim();
    let validated = NavigationPolicy::default()
        .validate_url(trimmed)
        .map_err(|err| match err {
            CoreError::NavigationBlocked(reason) => CoreError::ConfigError(reason),
            other => other,
        })?;
    let (origin, path) = split_http_origin_and_path(validated.as_str()).ok_or_else(|| {
        CoreError::ConfigError("target origin must use http:// or https://".to_owned())
    })?;
    let is_https = origin.starts_with("https://");
    let has_explicit_path = validated
        .as_str()
        .strip_prefix("https://")
        .or_else(|| validated.as_str().strip_prefix("http://"))
        .is_some_and(|rest| rest.contains('/'));
    let path_opt = if has_explicit_path { Some(path) } else { None };
    Ok((origin, path_opt, is_https))
}

fn extract_host_from_origin(origin: &str) -> Result<String, CoreError> {
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .ok_or_else(|| {
            CoreError::ConfigError("origin must start with http:// or https://".to_owned())
        })?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| CoreError::ConfigError("malformed IPv6 origin host".to_owned()))?;
        &authority[..=end + 1]
    } else {
        authority
            .split_once(':')
            .map_or(authority, |(host_only, _)| host_only)
    };
    if host.is_empty() {
        return Err(CoreError::ConfigError(
            "origin host must not be empty".to_owned(),
        ));
    }
    Ok(host.to_ascii_lowercase())
}

fn normalize_and_validate_cookie_domain(
    raw_domain: &str,
    origin_host: &str,
) -> Result<String, CoreError> {
    let domain = raw_domain
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(CoreError::ConfigError(
            "cookie domain must be a valid multi-label lowercase DNS name".to_owned(),
        ));
    }
    if !domain_matches_host(&domain, origin_host) {
        return Err(CoreError::ConfigError(format!(
            "cookie domain '{domain}' is not valid for origin host '{origin_host}'"
        )));
    }
    Ok(domain)
}

fn domain_matches_host(cookie_domain: &str, request_host: &str) -> bool {
    let domain = cookie_domain.trim_start_matches('.');
    if request_host == domain {
        return true;
    }
    request_host
        .strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn cookie_path_matches(cookie_path: &str, request_path: &str) -> bool {
    let req_path = request_path
        .split_once('?')
        .map_or(request_path, |(before, _)| before);
    if req_path == cookie_path {
        return true;
    }
    if cookie_path.ends_with('/') {
        return req_path.starts_with(cookie_path);
    }
    req_path
        .strip_prefix(cookie_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn validate_cookie_name(name: &str) -> Result<(), CoreError> {
    if name.is_empty() || name.len() > 128 {
        return Err(CoreError::ConfigError(
            "cookie name must be between 1 and 128 bytes".to_owned(),
        ));
    }
    if !name.bytes().all(|b| {
        b.is_ascii_graphic() && !matches!(b, b';' | b'=' | b',' | b'"' | b'\\' | b'/' | b' ')
    }) {
        return Err(CoreError::ConfigError(
            "cookie name contains invalid RFC 6265 token characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_cookie_value(value: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.len() > 4096 {
        return Err(CoreError::ConfigError(
            "cookie value must be between 1 and 4096 bytes".to_owned(),
        ));
    }
    if value.chars().any(|c| c.is_control() || c == ';') {
        return Err(CoreError::ConfigError(
            "cookie value must not contain control characters or ';'".to_owned(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zero-dependency Pure-Rust JSON serialization & parsing for permanent rules
// ---------------------------------------------------------------------------

fn sensitivity_as_str(sensitivity: ActionSensitivity) -> &'static str {
    match sensitivity {
        ActionSensitivity::ReadOnly => "read_only",
        ActionSensitivity::Navigation => "navigation",
        ActionSensitivity::FormSubmission => "form_submission",
        ActionSensitivity::LocalFileUpload => "local_file_upload",
        ActionSensitivity::CredentialAccess => "credential_access",
        ActionSensitivity::PaymentOrDestructive => "payment_or_destructive",
    }
}

fn parse_sensitivity(raw: &str) -> Result<ActionSensitivity, CoreError> {
    match raw {
        "read_only" => Ok(ActionSensitivity::ReadOnly),
        "navigation" => Ok(ActionSensitivity::Navigation),
        "form_submission" => Ok(ActionSensitivity::FormSubmission),
        "local_file_upload" => Ok(ActionSensitivity::LocalFileUpload),
        "credential_access" => Ok(ActionSensitivity::CredentialAccess),
        "payment_or_destructive" => Ok(ActionSensitivity::PaymentOrDestructive),
        _ => Err(CoreError::ConfigError(format!(
            "invalid ActionSensitivity value: '{raw}'"
        ))),
    }
}

fn trust_level_as_str(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::UntrustedWebContent => "untrusted_web_content",
        TrustLevel::ExternalToolOutput => "external_tool_output",
        TrustLevel::UserDirect => "user_direct",
        TrustLevel::TrustedSystem => "trusted_system",
    }
}

fn parse_trust_level(raw: &str) -> Result<TrustLevel, CoreError> {
    match raw {
        "untrusted_web_content" => Ok(TrustLevel::UntrustedWebContent),
        "external_tool_output" => Ok(TrustLevel::ExternalToolOutput),
        "user_direct" => Ok(TrustLevel::UserDirect),
        "trusted_system" => Ok(TrustLevel::TrustedSystem),
        _ => Err(CoreError::ConfigError(format!(
            "invalid TrustLevel value: '{raw}'"
        ))),
    }
}

fn push_json_escaped_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn serialize_snapshot_json(snapshot: &PersistentPreAuthorizationSnapshot) -> String {
    let mut out = String::from("{\"rules\":[");
    for (idx, rule) in snapshot.rules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_escaped_str(&mut out, &rule.id);
        out.push_str(",\"action\":");
        push_json_escaped_str(&mut out, &rule.action);
        out.push_str(",\"sensitivity\":");
        push_json_escaped_str(&mut out, sensitivity_as_str(rule.sensitivity));
        out.push_str(",\"target_origin\":");
        push_json_escaped_str(&mut out, &rule.target_origin);
        if let Some(pattern) = &rule.resource_pattern {
            out.push_str(",\"resource_pattern\":");
            push_json_escaped_str(&mut out, pattern);
        }
        out.push_str(",\"scope\":");
        match rule.scope {
            PreAuthorizationScope::AllowOnce => out.push_str("{\"kind\":\"allow_once\"}"),
            PreAuthorizationScope::AllowNTimes { remaining } => {
                out.push_str(&format!(
                    "{{\"kind\":\"allow_n_times\",\"remaining\":{remaining}}}"
                ));
            }
            PreAuthorizationScope::AllowForSession => {
                out.push_str("{\"kind\":\"allow_for_session\"}");
            }
            PreAuthorizationScope::AllowPermanently => {
                out.push_str("{\"kind\":\"allow_permanently\"}");
            }
        }
        out.push_str(",\"max_risk\":");
        push_json_escaped_str(&mut out, rule.max_risk.as_str());
        out.push_str(",\"min_trust_score\":");
        out.push_str(&rule.min_trust_score.value().to_string());
        out.push_str(",\"granted_by\":");
        push_json_escaped_str(&mut out, trust_level_as_str(rule.granted_by));
        if let Some(note) = &rule.note {
            out.push_str(",\"note\":");
            push_json_escaped_str(&mut out, note);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[derive(Debug)]
enum MiniJson {
    Null,
    Bool,
    Number(u64),
    String(String),
    Array(Vec<MiniJson>),
    Object(BTreeMap<String, MiniJson>),
}

struct MiniJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> MiniJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<MiniJson, CoreError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CoreError::ConfigError(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(MiniJson::String),
            Some(b't') => self.parse_literal(b"true", MiniJson::Bool),
            Some(b'f') => self.parse_literal(b"false", MiniJson::Bool),
            Some(b'n') => self.parse_literal(b"null", MiniJson::Null),
            Some(b'0'..=b'9') => self.parse_u64().map(MiniJson::Number),
            _ => Err(CoreError::ConfigError(format!(
                "unexpected JSON token at byte offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: MiniJson) -> Result<MiniJson, CoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(CoreError::ConfigError(format!(
                "invalid JSON literal at byte offset {}",
                self.pos
            )))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, CoreError> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CoreError::ConfigError("invalid UTF-8 in JSON number".to_owned()))?;
        slice
            .parse::<u64>()
            .map_err(|_| CoreError::ConfigError(format!("invalid JSON integer '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        if self.peek() != Some(b'"') {
            return Err(CoreError::ConfigError(
                "expected '\"' at start of JSON string".to_owned(),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bytes.get(self.pos).copied().ok_or_else(|| {
                        CoreError::ConfigError("unterminated JSON string escape".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'u' => {
                            let hex_bytes =
                                self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
                                    CoreError::ConfigError("truncated \\uXXXX escape".to_owned())
                                })?;
                            self.pos += 4;
                            let hex_str = std::str::from_utf8(hex_bytes).map_err(|_| {
                                CoreError::ConfigError("invalid \\uXXXX escape".to_owned())
                            })?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                CoreError::ConfigError("invalid hex in \\uXXXX escape".to_owned())
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                CoreError::ConfigError(
                                    "invalid Unicode scalar in \\uXXXX".to_owned(),
                                )
                            })?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(CoreError::ConfigError(
                                "unsupported JSON escape sequence".to_owned(),
                            ));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(CoreError::ConfigError(
                        "unescaped control character in JSON string".to_owned(),
                    ));
                }
                _ => {
                    // Decode full UTF-8 character starting at `self.pos - 1`.
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        CoreError::ConfigError("invalid UTF-8 in JSON string".to_owned())
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        CoreError::ConfigError("unexpected EOF in JSON string".to_owned())
                    })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(CoreError::ConfigError(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_array(&mut self, depth: usize) -> Result<MiniJson, CoreError> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(MiniJson::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(MiniJson::Array(items));
                }
                _ => {
                    return Err(CoreError::ConfigError(
                        "expected ',' or ']' in JSON array".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<MiniJson, CoreError> {
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(MiniJson::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CoreError::ConfigError(
                    "expected ':' after JSON object key".to_owned(),
                ));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(MiniJson::Object(map));
                }
                _ => {
                    return Err(CoreError::ConfigError(
                        "expected ',' or '}' in JSON object".to_owned(),
                    ));
                }
            }
        }
    }
}

fn require_json_str<'a>(
    obj: &'a BTreeMap<String, MiniJson>,
    key: &str,
) -> Result<&'a str, CoreError> {
    match obj.get(key) {
        Some(MiniJson::String(value)) => Ok(value.as_str()),
        _ => Err(CoreError::ConfigError(format!(
            "missing or non-string JSON field '{key}'"
        ))),
    }
}

fn optional_json_str(
    obj: &BTreeMap<String, MiniJson>,
    key: &str,
) -> Result<Option<String>, CoreError> {
    match obj.get(key) {
        None | Some(MiniJson::Null) => Ok(None),
        Some(MiniJson::String(value)) => Ok(Some(value.clone())),
        _ => Err(CoreError::ConfigError(format!(
            "non-string JSON field '{key}'"
        ))),
    }
}

fn parse_snapshot_json(raw: &str) -> Result<PersistentPreAuthorizationSnapshot, CoreError> {
    let mut parser = MiniJsonParser::new(raw);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::ConfigError(
            "trailing non-whitespace characters after JSON value".to_owned(),
        ));
    }

    let MiniJson::Object(root_map) = root else {
        return Err(CoreError::ConfigError(
            "expected top-level JSON object".to_owned(),
        ));
    };

    let rules_val = match root_map.get("rules") {
        Some(MiniJson::Array(arr)) => arr,
        None => return Ok(PersistentPreAuthorizationSnapshot::default()),
        _ => {
            return Err(CoreError::ConfigError(
                "'rules' field must be a JSON array".to_owned(),
            ));
        }
    };

    let mut rules = Vec::with_capacity(rules_val.len());
    for entry in rules_val {
        let MiniJson::Object(obj) = entry else {
            return Err(CoreError::ConfigError(
                "each rule in 'rules' must be a JSON object".to_owned(),
            ));
        };

        let id = require_json_str(obj, "id")?.to_owned();
        let action = require_json_str(obj, "action")?.to_owned();
        let sensitivity = parse_sensitivity(require_json_str(obj, "sensitivity")?)?;
        let target_origin = require_json_str(obj, "target_origin")?.to_owned();
        let resource_pattern = optional_json_str(obj, "resource_pattern")?;

        let scope = match obj.get("scope") {
            Some(MiniJson::Object(scope_obj)) => match require_json_str(scope_obj, "kind")? {
                "allow_once" => PreAuthorizationScope::AllowOnce,
                "allow_n_times" => {
                    let Some(MiniJson::Number(remaining)) = scope_obj.get("remaining") else {
                        return Err(CoreError::ConfigError(
                            "allow_n_times scope requires numeric 'remaining'".to_owned(),
                        ));
                    };
                    let count = u32::try_from(*remaining).map_err(|_| {
                        CoreError::ConfigError("allow_n_times 'remaining' overflows u32".to_owned())
                    })?;
                    PreAuthorizationScope::AllowNTimes { remaining: count }
                }
                "allow_for_session" => PreAuthorizationScope::AllowForSession,
                "allow_permanently" => PreAuthorizationScope::AllowPermanently,
                other => {
                    return Err(CoreError::ConfigError(format!(
                        "invalid PreAuthorizationScope kind '{other}'"
                    )));
                }
            },
            _ => {
                return Err(CoreError::ConfigError(
                    "missing or invalid JSON object for 'scope'".to_owned(),
                ));
            }
        };

        let max_risk = RiskLevel::parse(require_json_str(obj, "max_risk")?)?;
        let min_trust_score = match obj.get("min_trust_score") {
            Some(MiniJson::Number(n)) => {
                let clamped = u8::try_from((*n).min(u64::from(TrustScore::MAX))).unwrap_or(100);
                TrustScore::new(clamped)
            }
            _ => {
                return Err(CoreError::ConfigError(
                    "missing or non-numeric JSON field 'min_trust_score'".to_owned(),
                ));
            }
        };
        let granted_by = parse_trust_level(require_json_str(obj, "granted_by")?)?;
        let note = optional_json_str(obj, "note")?;

        rules.push(PreAuthorizationRule {
            id,
            action,
            sensitivity,
            target_origin,
            resource_pattern,
            scope,
            max_risk,
            min_trust_score,
            granted_by,
            note,
        });
    }

    Ok(PersistentPreAuthorizationSnapshot { rules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ZeroizingMemoryVault;

    fn sample_rule(id: &str, scope: PreAuthorizationScope) -> PreAuthorizationRule {
        PreAuthorizationRule {
            id: id.to_owned(),
            action: "form.submit".to_owned(),
            sensitivity: ActionSensitivity::FormSubmission,
            target_origin: "https://app.example.com".to_owned(),
            resource_pattern: Some("/v1/forms/*".to_owned()),
            scope,
            max_risk: RiskLevel::High,
            min_trust_score: TrustScore::new(30),
            granted_by: TrustLevel::UserDirect,
            note: Some("pre-approved form workflow".to_owned()),
        }
    }

    #[test]
    fn trust_score_clamps_to_zero_through_hundred() {
        assert_eq!(TrustScore::new(0).value(), 0);
        assert_eq!(TrustScore::new(55).value(), 55);
        assert_eq!(TrustScore::new(100).value(), 100);
        assert_eq!(TrustScore::new(255).value(), 100);
        assert_eq!(TrustScore::new(10).saturating_sub(50).value(), 0);
        assert_eq!(TrustScore::new(90).saturating_add(50).value(), 100);

        let from_u8: TrustScore = 180_u8.into();
        assert_eq!(from_u8.value(), 100);
    }

    #[test]
    fn risk_and_trust_assessment_produces_explicit_rationale() {
        let low_direct = AuthorizationRiskAssessment::evaluate(
            ActionSensitivity::ReadOnly,
            TrustLevel::UserDirect,
            Some("https://docs.example.com"),
            true,
        );
        assert_eq!(low_direct.risk_level, RiskLevel::Low);
        assert_eq!(low_direct.trust_score.value(), 90);
        assert!(!low_direct.requires_human_confirmation);
        assert!(low_direct.rationale.contains("docs.example.com"));

        let insecure_form = AuthorizationRiskAssessment::evaluate(
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("http://legacy.example.com"),
            false,
        );
        assert_eq!(insecure_form.risk_level, RiskLevel::High);
        assert_eq!(insecure_form.trust_score.value(), 20);
        assert!(insecure_form.requires_human_confirmation);
        assert!(insecure_form.rationale.contains("non-HTTPS"));

        let critical_untrusted = AuthorizationRiskAssessment::evaluate(
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UntrustedWebContent,
            Some("https://shop.example.com"),
            true,
        );
        assert_eq!(critical_untrusted.risk_level, RiskLevel::Critical);
        assert!(critical_untrusted.trust_score.value() <= 20);
        assert!(critical_untrusted.requires_human_confirmation);
    }

    #[test]
    fn allow_once_expires_atomically_on_first_consumption() {
        let store = PreAuthorizationStore::new();
        store
            .grant_rule(sample_rule("once-1", PreAuthorizationScope::AllowOnce))
            .expect("grant allow_once succeeds");

        let first = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "https://app.example.com/v1/forms/contact",
                None,
            )
            .expect("first evaluation succeeds");
        assert!(matches!(
            first,
            PreAuthorizationDecision::Allowed {
                ref rule_id,
                remaining_uses: Some(0),
                ..
            } if rule_id == "once-1"
        ));
        assert!(store.get_rule("once-1").expect("lookup").is_none());

        let second = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "https://app.example.com/v1/forms/contact",
                None,
            )
            .expect("second evaluation succeeds");
        assert!(matches!(
            second,
            PreAuthorizationDecision::RequireHumanApproval { .. }
        ));
    }

    #[test]
    fn allow_n_times_rejects_zero_and_decrements_atomically() {
        assert!(matches!(
            PreAuthorizationScope::allow_n_times(0),
            Err(CoreError::ConfigError(_))
        ));

        let store = PreAuthorizationStore::new();
        assert!(matches!(
            store.grant_rule(sample_rule(
                "bad-n",
                PreAuthorizationScope::AllowNTimes { remaining: 0 }
            )),
            Err(CoreError::ConfigError(_))
        ));

        let scope = PreAuthorizationScope::allow_n_times(2).expect("valid count");
        store
            .grant_rule(sample_rule("n-2", scope))
            .expect("grant allow_n_times succeeds");

        let first = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "https://app.example.com/v1/forms/order",
                None,
            )
            .expect("first consumption");
        assert!(matches!(
            first,
            PreAuthorizationDecision::Allowed {
                remaining_uses: Some(1),
                ..
            }
        ));

        let second = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "https://app.example.com/v1/forms/order",
                None,
            )
            .expect("second consumption");
        assert!(matches!(
            second,
            PreAuthorizationDecision::Allowed {
                remaining_uses: Some(0),
                ..
            }
        ));
        assert!(store.get_rule("n-2").expect("lookup").is_none());

        let third = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "https://app.example.com/v1/forms/order",
                None,
            )
            .expect("third evaluation");
        assert!(matches!(
            third,
            PreAuthorizationDecision::RequireHumanApproval { .. }
        ));
    }

    #[test]
    fn allow_for_session_and_allow_permanently_lifecycle_and_revocation() {
        let store = PreAuthorizationStore::new();
        store
            .grant_rule(sample_rule(
                "sess-1",
                PreAuthorizationScope::AllowForSession,
            ))
            .expect("grant session rule");
        let mut perm = sample_rule("perm-1", PreAuthorizationScope::AllowPermanently);
        perm.action = "nav.open".to_owned();
        perm.sensitivity = ActionSensitivity::Navigation;
        perm.resource_pattern = None;
        store.grant_rule(perm).expect("grant permanent rule");

        for _ in 0..3 {
            let decision = store
                .evaluate_and_consume(
                    "form.submit",
                    ActionSensitivity::FormSubmission,
                    TrustLevel::ExternalToolOutput,
                    "https://app.example.com/v1/forms/a",
                    None,
                )
                .expect("session eval");
            assert!(matches!(
                decision,
                PreAuthorizationDecision::Allowed {
                    remaining_uses: None,
                    ..
                }
            ));
        }

        let cleared = store.clear_session_rules().expect("clear session rules");
        assert_eq!(cleared, 1);
        assert!(store.get_rule("sess-1").expect("lookup").is_none());
        assert!(store.get_rule("perm-1").expect("lookup").is_some());

        assert!(store.revoke_rule("perm-1").expect("revoke existing"));
        assert!(!store.revoke_rule("perm-1").expect("revoke absent"));
    }

    #[test]
    fn untrusted_web_content_never_bypasses_high_or_critical_gates_silently() {
        let store = PreAuthorizationStore::new();

        // Untrusted web content cannot mint rules.
        let mut bad_grant = sample_rule("evil", PreAuthorizationScope::AllowPermanently);
        bad_grant.granted_by = TrustLevel::UntrustedWebContent;
        assert!(matches!(
            store.grant_rule(bad_grant),
            Err(CoreError::TaintBlocked(_))
        ));

        // Even with a human-granted rule for a high/critical action, UntrustedWebContent is denied
        // without consuming the rule's budget.
        let payment_rule = PreAuthorizationRule {
            id: "pay-1".to_owned(),
            action: "checkout.pay".to_owned(),
            sensitivity: ActionSensitivity::PaymentOrDestructive,
            target_origin: "https://shop.example.com".to_owned(),
            resource_pattern: None,
            scope: PreAuthorizationScope::AllowOnce,
            max_risk: RiskLevel::Critical,
            min_trust_score: TrustScore::new(0),
            granted_by: TrustLevel::UserDirect,
            note: None,
        };
        store.grant_rule(payment_rule).expect("grant payment rule");

        let denied_payment = store
            .evaluate_and_consume(
                "checkout.pay",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::UntrustedWebContent,
                "https://shop.example.com/pay",
                None,
            )
            .expect("eval payment");
        assert!(matches!(
            denied_payment,
            PreAuthorizationDecision::Denied { .. }
        ));
        // Rule must NOT have been consumed by the denied untrusted attempt.
        assert!(store.get_rule("pay-1").expect("lookup").is_some());

        // High-risk form submission from UntrustedWebContent is also elevated to High and denied.
        store
            .grant_rule(PreAuthorizationRule {
                id: "form-high".to_owned(),
                action: "form.submit".to_owned(),
                sensitivity: ActionSensitivity::FormSubmission,
                target_origin: "https://app.example.com".to_owned(),
                resource_pattern: None,
                scope: PreAuthorizationScope::AllowOnce,
                max_risk: RiskLevel::Critical,
                min_trust_score: TrustScore::new(0),
                granted_by: TrustLevel::UserDirect,
                note: None,
            })
            .expect("grant form rule");
        let denied_form = store
            .evaluate_and_consume(
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::UntrustedWebContent,
                "https://app.example.com/submit",
                None,
            )
            .expect("eval form");
        assert!(matches!(
            denied_form,
            PreAuthorizationDecision::Denied { .. }
        ));
        assert!(store.get_rule("form-high").expect("lookup").is_some());
    }

    #[test]
    fn toml_and_json_persistence_include_only_permanent_rules() {
        let store = PreAuthorizationStore::new();
        store
            .grant_rule(sample_rule("once", PreAuthorizationScope::AllowOnce))
            .expect("grant once");
        store
            .grant_rule(sample_rule(
                "ntimes",
                PreAuthorizationScope::allow_n_times(3).expect("valid n"),
            ))
            .expect("grant ntimes");
        store
            .grant_rule(sample_rule(
                "session",
                PreAuthorizationScope::AllowForSession,
            ))
            .expect("grant session");
        store
            .grant_rule(sample_rule(
                "permanent",
                PreAuthorizationScope::AllowPermanently,
            ))
            .expect("grant permanent");

        let toml_text = store.to_toml().expect("export toml");
        assert!(toml_text.contains("permanent"));
        assert!(!toml_text.contains("once"));
        assert!(!toml_text.contains("ntimes"));
        assert!(!toml_text.contains("session"));

        let restored_toml = PreAuthorizationStore::from_toml(&toml_text).expect("import toml");
        assert_eq!(restored_toml.len().expect("len"), 1);
        assert!(restored_toml.get_rule("permanent").expect("get").is_some());

        let json_text = store.to_json().expect("export json");
        assert!(json_text.contains("permanent"));
        assert!(!json_text.contains("\"once\""));
        assert!(!json_text.contains("\"ntimes\""));
        assert!(!json_text.contains("\"session\""));

        let restored_json = PreAuthorizationStore::from_json(&json_text).expect("import json");
        assert_eq!(restored_json.len().expect("len"), 1);
        assert_eq!(
            restored_json.get_rule("permanent").expect("get"),
            store.get_rule("permanent").expect("get")
        );

        // Tampered JSON containing a non-permanent rule is rejected.
        let tampered = json_text.replace("allow_permanently", "allow_for_session");
        assert!(matches!(
            PreAuthorizationStore::from_json(&tampered),
            Err(CoreError::ConfigError(_))
        ));
    }

    #[test]
    fn oauth_client_config_validates_https_redirect_uri_and_redacts_secret_in_debug() {
        let secret = SecretApiKey::new("oauth-client-secret-xyz987").expect("valid secret");
        let mut cfg = OAuthClientConfig::new(
            "github",
            "Iv1.1234567890abcdef",
            Some(secret),
            None,
            "https://agent.example.com/oauth/callback",
            vec!["read:user".to_owned(), "repo:status".to_owned()],
        )
        .expect("valid oauth config");

        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("oauth-client-secret-xyz987"));
        assert_eq!(cfg.provider_id(), "github");
        assert_eq!(
            cfg.redirect_uri(),
            "https://agent.example.com/oauth/callback"
        );

        // Move secret into ApiKeyVault and verify metadata contains only handle.
        let vault = ZeroizingMemoryVault::new();
        let handle = VaultKeyHandle::new("oauth:github:agent").expect("valid handle");
        cfg.store_secret_in_vault(&vault, handle.clone())
            .expect("store in vault");
        assert!(cfg.client_secret().is_none());
        assert_eq!(cfg.client_secret_handle(), Some(&handle));

        let meta = cfg.to_metadata();
        let meta_toml = toml::to_string(&meta).expect("serialize metadata");
        assert!(!meta_toml.contains("oauth-client-secret-xyz987"));
        assert!(meta_toml.contains("oauth:github:agent"));

        let resolved = cfg
            .resolve_secret_from_vault(&vault)
            .expect("resolve from vault")
            .expect("secret exists");
        assert_eq!(resolved.expose_secret(), "oauth-client-secret-xyz987");

        // Reject HTTP, SSRF loopback/metadata, and fragment redirect URIs.
        for bad_uri in [
            "http://agent.example.com/callback",
            "https://127.0.0.1/callback",
            "https://169.254.169.254/callback",
            "https://agent.example.com/callback#frag",
            "javascript:alert(1)",
        ] {
            let res = OAuthClientConfig::new(
                "github",
                "client-1",
                None,
                None,
                bad_uri,
                vec!["openid".to_owned()],
            );
            assert!(res.is_err(), "expected redirect_uri '{bad_uri}' to fail");
        }
    }

    #[test]
    fn authorized_cookie_scoping_taint_isolation_session_clear_and_revocation() {
        let jar = AgentOAuthCookieJar::new();

        let persistent_cookie = AuthorizedAgentCookie::new(AuthorizedCookieParams {
            name: "agent_oauth_refresh".to_owned(),
            value: "tok-super-secret-persistent".to_owned(),
            origin: "https://api.example.com".to_owned(),
            domain: Some("example.com".to_owned()),
            path: "/v1".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Strict,
            expires_at_epoch_secs: Some(2_000_000_000),
            persistent: true,
            authorized_by: TrustLevel::UserDirect,
        })
        .expect("valid persistent cookie");

        // Debug must redact the cookie value.
        let dbg = format!("{persistent_cookie:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("tok-super-secret-persistent"));

        let session_cookie = AuthorizedAgentCookie::new(AuthorizedCookieParams {
            name: "agent_session".to_owned(),
            value: "tok-ephemeral-session".to_owned(),
            origin: "https://api.example.com".to_owned(),
            domain: None,
            path: "/".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Lax,
            expires_at_epoch_secs: None,
            persistent: false,
            authorized_by: TrustLevel::UserDirect,
        })
        .expect("valid session cookie");

        // SameSite=None without Secure must be rejected.
        assert!(matches!(
            AuthorizedAgentCookie::new(AuthorizedCookieParams {
                name: "bad".to_owned(),
                value: "v".to_owned(),
                origin: "https://api.example.com".to_owned(),
                domain: None,
                path: "/".to_owned(),
                http_only: true,
                secure: false,
                same_site: CookieSameSite::None,
                expires_at_epoch_secs: None,
                persistent: false,
                authorized_by: TrustLevel::UserDirect,
            }),
            Err(CoreError::ConfigError(_))
        ));

        // Cross-domain cookie injection must be rejected.
        assert!(matches!(
            AuthorizedAgentCookie::new(AuthorizedCookieParams {
                name: "bad_dom".to_owned(),
                value: "v".to_owned(),
                origin: "https://api.example.com".to_owned(),
                domain: Some("evil.org".to_owned()),
                path: "/".to_owned(),
                http_only: true,
                secure: true,
                same_site: CookieSameSite::Strict,
                expires_at_epoch_secs: None,
                persistent: false,
                authorized_by: TrustLevel::UserDirect,
            }),
            Err(CoreError::ConfigError(_))
        ));

        // Untrusted web content cannot store cookies.
        assert!(matches!(
            jar.store_cookie(TrustLevel::UntrustedWebContent, persistent_cookie.clone()),
            Err(CoreError::TaintBlocked(_))
        ));

        jar.store_cookie(TrustLevel::UserDirect, persistent_cookie)
            .expect("store persistent");
        jar.store_cookie(TrustLevel::UserDirect, session_cookie)
            .expect("store session");

        // Untrusted web content cannot read cookies.
        assert!(matches!(
            jar.cookies_for_request(
                TrustLevel::UntrustedWebContent,
                "https://api.example.com/v1/profile",
                1_700_000_000,
            ),
            Err(CoreError::TaintBlocked(_))
        ));

        // Matching HTTPS path returns both cookies; HTTP request returns neither (secure=true).
        let matched = jar
            .cookies_for_request(
                TrustLevel::UserDirect,
                "https://api.example.com/v1/profile",
                1_700_000_000,
            )
            .expect("match cookies");
        assert_eq!(matched.len(), 2);

        let insecure_matched = jar
            .cookies_for_request(
                TrustLevel::UserDirect,
                "http://api.example.com/v1/profile",
                1_700_000_000,
            )
            .expect("http match");
        assert!(insecure_matched.is_empty());

        // Path scoping: `/v2` does not match `/v1` persistent cookie, only `/` session cookie.
        let v2_matched = jar
            .cookies_for_request(
                TrustLevel::UserDirect,
                "https://api.example.com/v2/items",
                1_700_000_000,
            )
            .expect("v2 match");
        assert_eq!(v2_matched.len(), 1);
        assert_eq!(v2_matched[0].name, "agent_session");

        // Expiry check: after expiry timestamp, persistent cookie is not returned.
        let expired_check = jar
            .cookies_for_request(
                TrustLevel::UserDirect,
                "https://api.example.com/v1/profile",
                2_000_000_001,
            )
            .expect("expired check");
        assert_eq!(expired_check.len(), 1);
        assert_eq!(expired_check[0].name, "agent_session");

        // clear_session_data removes only session cookies, preserving persistent authorized cookie.
        let cleared = jar.clear_session_data().expect("clear session data");
        assert_eq!(cleared, 1);
        assert_eq!(jar.len().expect("len"), 1);

        // Origin revocation removes even persistent cookies for that origin.
        let revoked = jar
            .revoke_origin("https://api.example.com")
            .expect("revoke origin");
        assert_eq!(revoked, 1);
        assert!(jar.is_empty().expect("empty"));
    }
}
