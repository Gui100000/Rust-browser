//! WebAuthn taint policy enforcement, provider trait seam, and fail-closed default provider.

use super::requests::{WebAuthnAssertionRequest, WebAuthnCreationRequest};
use super::responses::{WebAuthnAssertionResponse, WebAuthnCreationResponse};
use super::types::WebAuthnError;
use crate::taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TrustLevel,
};

/// Enforces fail-closed [`TaintFirewall`] checks with [`ActionSensitivity::CredentialAccess`]
/// before any WebAuthn credential ceremony.
///
/// [`TrustLevel::UntrustedWebContent`] is unconditionally denied even if a custom firewall
/// implementation would otherwise permit it.
pub fn enforce_webauthn_taint_policy(
    firewall: &dyn TaintFirewall,
    trust: TrustLevel,
) -> Result<(), WebAuthnError> {
    if trust == TrustLevel::UntrustedWebContent {
        return Err(WebAuthnError::TaintDenied {
            reason: "untrusted web content is unconditionally denied access to WebAuthn passkeys"
                .to_owned(),
        });
    }

    match firewall.evaluate(trust, ActionSensitivity::CredentialAccess) {
        TaintDecision::Allow => Ok(()),
        TaintDecision::RequireHumanApproval { reason } => {
            Err(WebAuthnError::HumanApprovalRequired { reason })
        }
        TaintDecision::Deny { reason } => Err(WebAuthnError::TaintDenied { reason }),
    }
}

/// Pure-Rust WebAuthn / Passkeys provider trait seam.
///
/// Downstream crates implementing a Pure-Rust authenticator (for example, `passkey`) or platform
/// bridge should implement this trait and call [`enforce_webauthn_taint_policy`] before every
/// credential ceremony.
pub trait WebAuthnProvider: Send + Sync {
    /// Returns `true` when this provider is enabled and able to service WebAuthn requests.
    fn is_available(&self) -> bool;

    /// Registers a new WebAuthn passkey credential after enforcing taint checks.
    fn create_credential(
        &self,
        trust: TrustLevel,
        request: &WebAuthnCreationRequest,
    ) -> Result<WebAuthnCreationResponse, WebAuthnError>;

    /// Authenticates with an existing WebAuthn passkey credential after enforcing taint checks.
    fn get_assertion(
        &self,
        trust: TrustLevel,
        request: &WebAuthnAssertionRequest,
    ) -> Result<WebAuthnAssertionResponse, WebAuthnError>;
}

/// Fail-closed default [`WebAuthnProvider`] used when passkey execution is not yet enabled.
///
/// Enforces [`TaintFirewall`] checks with [`ActionSensitivity::CredentialAccess`] first, then
/// returns a plain-language [`WebAuthnError::Unsupported`] explaining that passkeys are not yet
/// enabled and suggesting an alternative sign-in method or human handoff.
#[derive(Debug, Clone)]
pub struct DisabledWebAuthnProvider<F: TaintFirewall = DefaultTaintFirewall> {
    firewall: F,
}

impl Default for DisabledWebAuthnProvider<DefaultTaintFirewall> {
    fn default() -> Self {
        Self::new()
    }
}

impl DisabledWebAuthnProvider<DefaultTaintFirewall> {
    /// Creates a new [`DisabledWebAuthnProvider`] backed by [`DefaultTaintFirewall::default`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            firewall: DefaultTaintFirewall::default(),
        }
    }
}

impl<F: TaintFirewall> DisabledWebAuthnProvider<F> {
    /// Creates a [`DisabledWebAuthnProvider`] with a custom [`TaintFirewall`].
    #[must_use]
    pub const fn with_firewall(firewall: F) -> Self {
        Self { firewall }
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub const fn firewall(&self) -> &F {
        &self.firewall
    }
}

impl<F: TaintFirewall> WebAuthnProvider for DisabledWebAuthnProvider<F> {
    fn is_available(&self) -> bool {
        false
    }

    fn create_credential(
        &self,
        trust: TrustLevel,
        _request: &WebAuthnCreationRequest,
    ) -> Result<WebAuthnCreationResponse, WebAuthnError> {
        enforce_webauthn_taint_policy(&self.firewall, trust)?;
        Err(WebAuthnError::Unsupported {
            reason: "Passkeys and WebAuthn registration are not yet enabled in this browser. Use an alternative sign-in method or hand off registration to a human."
                .to_owned(),
        })
    }

    fn get_assertion(
        &self,
        trust: TrustLevel,
        _request: &WebAuthnAssertionRequest,
    ) -> Result<WebAuthnAssertionResponse, WebAuthnError> {
        enforce_webauthn_taint_policy(&self.firewall, trust)?;
        Err(WebAuthnError::Unsupported {
            reason: "Passkeys and WebAuthn sign-in are not yet enabled in this browser. Use an alternative sign-in method or hand off sign-in to a human."
                .to_owned(),
        })
    }
}
