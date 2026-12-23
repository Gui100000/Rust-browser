use serde::{Deserialize, Serialize};

use crate::authorization::risk::{ActionRiskLevel, AuthorizationRiskAssessment};
use crate::error::CoreError;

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

/// A human-approved pre-authorization grant stored in a [`super::PreAuthorizationStore`].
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
    /// Optional sanitized message from the human operator back to the agent (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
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

/// Fail-closed authorization outcome returned by
/// [`super::PreAuthorizationStore::evaluate_and_consume`].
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
