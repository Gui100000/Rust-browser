use serde::{Deserialize, Serialize};

/// Trust classification for data flowing through the AI hybrid browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Untrusted remote DOM, scripts, or page text (potential prompt injection).
    UntrustedWebContent,
    /// Data returned by external tools or third-party integrations.
    ExternalToolOutput,
    /// Explicit direct input from the local human user.
    UserDirect,
    /// Internal browser system policy or verified static configuration.
    TrustedSystem,
}

/// Sensitivity tier of an action an agent attempts to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSensitivity {
    ReadOnly,
    Navigation,
    FormSubmission,
    CredentialAccess,
    PaymentOrDestructive,
}

/// Wrapper attaching taint provenance to any value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintedValue<T> {
    pub value: T,
    pub trust: TrustLevel,
    pub provenance: String,
}

impl<T> TaintedValue<T> {
    /// Constructs a new tainted value with explicit trust level and provenance.
    #[must_use]
    pub fn new(value: T, trust: TrustLevel, provenance: impl Into<String>) -> Self {
        Self {
            value,
            trust,
            provenance: provenance.into(),
        }
    }
}

/// Decision returned by a [`TaintFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintDecision {
    Allow,
    RequireHumanApproval { reason: String },
    Deny { reason: String },
}

/// Interface for enforcing prompt-injection and data-exfiltration boundaries.
pub trait TaintFirewall: Send + Sync {
    fn evaluate(&self, trust: TrustLevel, sensitivity: ActionSensitivity) -> TaintDecision;
}

/// Default pure-Rust taint firewall protecting credentials and destructive actions.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultTaintFirewall {
    pub strict: bool,
}

impl DefaultTaintFirewall {
    /// Creates a new [`DefaultTaintFirewall`].
    #[must_use]
    pub const fn new(strict: bool) -> Self {
        Self { strict }
    }
}

impl TaintFirewall for DefaultTaintFirewall {
    fn evaluate(&self, trust: TrustLevel, sensitivity: ActionSensitivity) -> TaintDecision {
        match (trust, sensitivity) {
            (TrustLevel::TrustedSystem | TrustLevel::UserDirect, _) => TaintDecision::Allow,
            (_, ActionSensitivity::ReadOnly) => TaintDecision::Allow,
            (
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive,
            ) => TaintDecision::Deny {
                reason: "untrusted web content cannot trigger credential or payment actions"
                    .to_owned(),
            },
            (
                TrustLevel::UntrustedWebContent | TrustLevel::ExternalToolOutput,
                ActionSensitivity::FormSubmission,
            ) if self.strict => TaintDecision::RequireHumanApproval {
                reason: "strict taint firewall requires human approval for untrusted form input"
                    .to_owned(),
            },
            (
                TrustLevel::ExternalToolOutput,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive,
            ) => TaintDecision::RequireHumanApproval {
                reason: "external tool output requires human confirmation for sensitive actions"
                    .to_owned(),
            },
            _ => TaintDecision::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_untrusted_web_content_from_sensitive_actions() {
        let fw = DefaultTaintFirewall::new(true);
        let tainted = TaintedValue::new("pay now", TrustLevel::UntrustedWebContent, "dom:p#1");

        assert!(matches!(
            fw.evaluate(tainted.trust, ActionSensitivity::PaymentOrDestructive),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            fw.evaluate(tainted.trust, ActionSensitivity::FormSubmission),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert_eq!(
            fw.evaluate(TrustLevel::UserDirect, ActionSensitivity::PaymentOrDestructive),
            TaintDecision::Allow
        );
    }
}
