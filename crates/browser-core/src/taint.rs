//! Fail-closed taint tracking and anti-prompt-injection firewall abstractions.
//!
//! Attaches immutable [`TrustLevel`] provenance to values via [`TaintedValue`] and gates
//! sensitive browser actions through [`TaintFirewall`] / [`DefaultTaintFirewall`].

use std::fmt;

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

impl fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::UntrustedWebContent => "untrusted web content",
            Self::ExternalToolOutput => "external tool output",
            Self::UserDirect => "user direct",
            Self::TrustedSystem => "trusted system",
        };
        f.write_str(label)
    }
}

/// Sensitivity tier of an action an agent attempts to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSensitivity {
    /// Non-mutating read, inspection, or summarization action.
    ReadOnly,
    /// Navigating a tab or following a URL.
    Navigation,
    /// Submitting an HTML form or mutating remote state.
    FormSubmission,
    /// Uploading a file from the local device.
    LocalFileUpload,
    /// Accessing stored credentials, tokens, or authentication secrets.
    CredentialAccess,
    /// Submitting a financial payment or performing an irreversible destructive action.
    PaymentOrDestructive,
}

/// Wrapper attaching immutable taint provenance to any value.
///
/// Fields are private so callers cannot mutate trust levels directly after construction:
///
/// ```compile_fail
/// use browser_core::{TaintedValue, TrustLevel};
///
/// let mut tainted = TaintedValue::new("payload", TrustLevel::UntrustedWebContent, "dom:input#1");
/// tainted.trust = TrustLevel::UserDirect;
/// ```
///
/// Note: Deserializing `TaintedValue` via `serde` from untrusted JSON must not be used as a trust
/// boundary; callers parsing untrusted input should construct
/// `TaintedValue::new(..., TrustLevel::UntrustedWebContent, ...)` explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintedValue<T> {
    value: T,
    trust: TrustLevel,
    provenance: String,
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

    /// Returns a shared reference to the wrapped value.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Returns the immutable [`TrustLevel`] associated with this value.
    #[must_use]
    pub const fn trust(&self) -> TrustLevel {
        self.trust
    }

    /// Returns the provenance string describing where this value originated.
    #[must_use]
    pub fn provenance(&self) -> &str {
        &self.provenance
    }

    /// Consumes the wrapper and returns the inner value.
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }
}

/// Decision returned by a [`TaintFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintDecision {
    /// Action is permitted to proceed automatically.
    Allow,
    /// Action must pause for explicit human-in-the-loop confirmation.
    RequireHumanApproval {
        /// Explanation for why human approval is required.
        reason: String,
    },
    /// Action is unconditionally rejected by policy.
    Deny {
        /// Explanation for why the action was denied.
        reason: String,
    },
}

/// Interface for enforcing prompt-injection and data-exfiltration boundaries.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TaintedValue,
///     TrustLevel,
/// };
///
/// let firewall = DefaultTaintFirewall::default();
/// let tainted = TaintedValue::new("submit order", TrustLevel::UntrustedWebContent, "dom:btn#pay");
///
/// assert!(matches!(
///     firewall.evaluate(tainted.trust(), ActionSensitivity::PaymentOrDestructive),
///     TaintDecision::Deny { .. }
/// ));
/// assert_eq!(
///     firewall.evaluate(TrustLevel::UserDirect, ActionSensitivity::PaymentOrDestructive),
///     TaintDecision::Allow
/// );
/// ```
pub trait TaintFirewall: Send + Sync {
    /// Evaluates whether data at `trust` may trigger an action of `sensitivity`.
    fn evaluate(&self, trust: TrustLevel, sensitivity: ActionSensitivity) -> TaintDecision;
}

/// Default pure-Rust taint firewall protecting credentials, uploads, navigation, and destructive actions.
///
/// Fails closed for [`TrustLevel::UntrustedWebContent`] and [`TrustLevel::ExternalToolOutput`]
/// on mutating or sensitive actions, even when `strict` is `false`.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TrustLevel,
/// };
///
/// let firewall = DefaultTaintFirewall::default();
/// assert!(firewall.is_strict());
/// assert!(matches!(
///     firewall.evaluate(TrustLevel::UntrustedWebContent, ActionSensitivity::FormSubmission),
///     TaintDecision::RequireHumanApproval { .. }
/// ));
/// assert_eq!(
///     firewall.evaluate(TrustLevel::UntrustedWebContent, ActionSensitivity::ReadOnly),
///     TaintDecision::Allow
/// );
/// ```
#[derive(Debug, Clone, Copy)]
pub struct DefaultTaintFirewall {
    strict: bool,
}

impl Default for DefaultTaintFirewall {
    fn default() -> Self {
        Self { strict: true }
    }
}

impl DefaultTaintFirewall {
    /// Creates a new [`DefaultTaintFirewall`].
    #[must_use]
    pub const fn new(strict: bool) -> Self {
        Self { strict }
    }

    /// Returns whether the firewall was configured in strict mode.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }
}

impl TaintFirewall for DefaultTaintFirewall {
    fn evaluate(&self, trust: TrustLevel, sensitivity: ActionSensitivity) -> TaintDecision {
        match (trust, sensitivity) {
            (
                TrustLevel::TrustedSystem | TrustLevel::UserDirect,
                ActionSensitivity::ReadOnly
                | ActionSensitivity::Navigation
                | ActionSensitivity::FormSubmission
                | ActionSensitivity::LocalFileUpload
                | ActionSensitivity::CredentialAccess
                | ActionSensitivity::PaymentOrDestructive,
            ) => TaintDecision::Allow,
            (
                TrustLevel::UntrustedWebContent | TrustLevel::ExternalToolOutput,
                ActionSensitivity::ReadOnly,
            ) => TaintDecision::Allow,
            (
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive,
            ) => TaintDecision::Deny {
                reason: "untrusted web content cannot trigger credential or payment actions"
                    .to_owned(),
            },
            (
                TrustLevel::UntrustedWebContent | TrustLevel::ExternalToolOutput,
                ActionSensitivity::FormSubmission
                | ActionSensitivity::LocalFileUpload
                | ActionSensitivity::Navigation,
            ) => TaintDecision::RequireHumanApproval {
                reason: if self.strict {
                    "strict taint firewall requires human approval for untrusted navigation, form submission, or local file upload"
                        .to_owned()
                } else {
                    "taint firewall requires human approval for untrusted navigation, form submission, or local file upload"
                        .to_owned()
                },
            },
            (
                TrustLevel::ExternalToolOutput,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive,
            ) => TaintDecision::RequireHumanApproval {
                reason: "external tool output requires human confirmation for sensitive actions"
                    .to_owned(),
            },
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
            fw.evaluate(tainted.trust(), ActionSensitivity::PaymentOrDestructive),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            fw.evaluate(tainted.trust(), ActionSensitivity::CredentialAccess),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            fw.evaluate(tainted.trust(), ActionSensitivity::FormSubmission),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            fw.evaluate(tainted.trust(), ActionSensitivity::Navigation),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            fw.evaluate(tainted.trust(), ActionSensitivity::LocalFileUpload),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert_eq!(
            fw.evaluate(
                TrustLevel::UserDirect,
                ActionSensitivity::PaymentOrDestructive
            ),
            TaintDecision::Allow
        );
    }

    #[test]
    fn default_firewall_is_strict_and_fails_closed() {
        let default_fw = DefaultTaintFirewall::default();
        assert!(default_fw.is_strict());

        assert!(!matches!(
            default_fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::FormSubmission,
            ),
            TaintDecision::Allow
        ));
        assert!(matches!(
            default_fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::Navigation,
            ),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            default_fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::LocalFileUpload,
            ),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            default_fw.evaluate(
                TrustLevel::ExternalToolOutput,
                ActionSensitivity::LocalFileUpload,
            ),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            default_fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::CredentialAccess,
            ),
            TaintDecision::Deny { .. }
        ));
    }

    #[test]
    fn non_strict_mode_still_requires_approval_for_untrusted_mutating_actions() {
        let fw = DefaultTaintFirewall::new(false);
        assert!(!fw.is_strict());

        for trust in [
            TrustLevel::UntrustedWebContent,
            TrustLevel::ExternalToolOutput,
        ] {
            for sensitivity in [
                ActionSensitivity::Navigation,
                ActionSensitivity::FormSubmission,
                ActionSensitivity::LocalFileUpload,
            ] {
                assert!(matches!(
                    fw.evaluate(trust, sensitivity),
                    TaintDecision::RequireHumanApproval { .. }
                ));
            }
            assert_eq!(
                fw.evaluate(trust, ActionSensitivity::ReadOnly),
                TaintDecision::Allow
            );
        }

        assert!(matches!(
            fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::CredentialAccess,
            ),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            fw.evaluate(
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::PaymentOrDestructive,
            ),
            TaintDecision::Deny { .. }
        ));
        assert!(matches!(
            fw.evaluate(
                TrustLevel::ExternalToolOutput,
                ActionSensitivity::CredentialAccess,
            ),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            fw.evaluate(
                TrustLevel::ExternalToolOutput,
                ActionSensitivity::PaymentOrDestructive,
            ),
            TaintDecision::RequireHumanApproval { .. }
        ));
    }

    #[test]
    fn trusted_and_readonly_actions_remain_allowed() {
        let sensitivities = [
            ActionSensitivity::ReadOnly,
            ActionSensitivity::Navigation,
            ActionSensitivity::FormSubmission,
            ActionSensitivity::LocalFileUpload,
            ActionSensitivity::CredentialAccess,
            ActionSensitivity::PaymentOrDestructive,
        ];

        for fw in [
            DefaultTaintFirewall::default(),
            DefaultTaintFirewall::new(false),
        ] {
            for sensitivity in sensitivities {
                assert_eq!(
                    fw.evaluate(TrustLevel::TrustedSystem, sensitivity),
                    TaintDecision::Allow
                );
                assert_eq!(
                    fw.evaluate(TrustLevel::UserDirect, sensitivity),
                    TaintDecision::Allow
                );
            }
            assert_eq!(
                fw.evaluate(TrustLevel::UntrustedWebContent, ActionSensitivity::ReadOnly),
                TaintDecision::Allow
            );
            assert_eq!(
                fw.evaluate(TrustLevel::ExternalToolOutput, ActionSensitivity::ReadOnly),
                TaintDecision::Allow
            );
        }
    }

    #[test]
    fn tainted_value_accessors_expose_immutable_metadata() {
        let tainted = TaintedValue::new(
            "https://evil.example/exfil".to_owned(),
            TrustLevel::UntrustedWebContent,
            "dom:a#link",
        );

        assert_eq!(tainted.value(), "https://evil.example/exfil");
        assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
        assert_eq!(tainted.provenance(), "dom:a#link");
        assert_eq!(tainted.into_value(), "https://evil.example/exfil");
    }

    #[test]
    fn trust_level_display_uses_human_readable_lowercase_labels() {
        let cases = [
            (TrustLevel::UntrustedWebContent, "untrusted web content"),
            (TrustLevel::ExternalToolOutput, "external tool output"),
            (TrustLevel::UserDirect, "user direct"),
            (TrustLevel::TrustedSystem, "trusted system"),
        ];
        for (level, expected) in cases {
            let formatted = level.to_string();
            assert_eq!(formatted, expected);
            assert!(!formatted.contains("TrustLevel"));
            assert_eq!(formatted, formatted.to_ascii_lowercase());
        }
    }
}
