use std::fmt;

use serde::{Deserialize, Serialize};

use super::messages::sanitize_display_text;
use crate::taint::{ActionSensitivity, TrustLevel};

/// Maximum length in Unicode scalar values for sanitized `origin` and `action_kind` fields.
const MAX_RISK_FIELD_CHARS: usize = 256;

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
    let normalized_origin = sanitize_display_text(origin, MAX_RISK_FIELD_CHARS);
    let normalized_action = sanitize_display_text(action_kind, MAX_RISK_FIELD_CHARS);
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
