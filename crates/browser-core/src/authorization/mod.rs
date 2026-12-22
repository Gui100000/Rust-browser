//! Granular human pre-authorization policies, deterministic risk/trust scoring, and dedicated
//! agent OAuth & persistent authorized cookie vault abstractions.
//!
//! This module extends `browser-core` with three strictly additive, 100% Pure-Rust security
//! primitives:
//!
//! - **Risk & Trust Scoring**: [`ActionRiskLevel`], [`AuthorizationRiskAssessment`], and
//!   [`assess_action_risk`] deterministically score proposed browser/agent actions from `0..=100`
//!   based on [`crate::taint::ActionSensitivity`], [`crate::taint::TrustLevel`], origin hygiene, and high-impact action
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
//!   credentials and grant-bound cookies behind fail-closed [`crate::taint::TaintFirewall`] checks while
//!   exposing metadata-only listings.
//! - **WebAuthn / Passkeys Provider Seam**: [`WebAuthnProvider`], sanitized request/response DTOs
//!   with redacted `Debug` output, [`enforce_webauthn_taint_policy`], and fail-closed
//!   [`DisabledWebAuthnProvider`] enforce [`crate::taint::ActionSensitivity::CredentialAccess`]
//!   before any passkey operation.

mod messages;
mod oauth_vault;
mod risk;
mod store;
mod webauthn;
#[cfg(feature = "webauthn")]
mod webauthn_passkey;
#[cfg(feature = "webauthn")]
mod webauthn_passkey_store;

#[cfg(test)]
mod tests;

pub use self::messages::{
    AuthorizationRequest, HumanAuthorizationDecision, HumanAuthorizationResponse,
    MAX_AUTH_MESSAGE_CHARS, is_bidi_or_zero_width, sanitize_auth_message, sanitize_display_text,
    sanitize_optional_auth_message,
};
pub use self::oauth_vault::{
    AgentOAuthCookieVault, AuthorizedCookieMetadata, CookieSameSite, MAX_COOKIE_IDENTIFIER_LEN,
    MAX_OAUTH_CLIENT_ID_LEN, MAX_OAUTH_PROVIDER_ID_LEN, OAuthClientRegistration,
    OAuthClientSummary, SecretCookieValue, SecretOAuthClientSecret, TaintGuardedOAuthAccess,
    ZeroizingOAuthCookieVault, validate_oauth_redirect_uri,
};
pub use self::risk::{ActionRiskLevel, AuthorizationRiskAssessment, assess_action_risk};
pub use self::store::{
    GrantDuration, PreAuthorizationDecision, PreAuthorizationGrant, PreAuthorizationScope,
    PreAuthorizationStore,
};
pub use self::webauthn::{
    DisabledWebAuthnProvider, MAX_WEBAUTHN_ALLOW_CREDENTIALS, MAX_WEBAUTHN_CHALLENGE_BYTES,
    MAX_WEBAUTHN_CREDENTIAL_ID_BYTES, MAX_WEBAUTHN_DISPLAY_LEN, MAX_WEBAUTHN_PAYLOAD_BYTES,
    MAX_WEBAUTHN_RP_ID_LEN, MAX_WEBAUTHN_USER_HANDLE_BYTES, MIN_WEBAUTHN_CHALLENGE_BYTES,
    WebAuthnAssertionRequest, WebAuthnAssertionResponse, WebAuthnCreationRequest,
    WebAuthnCreationResponse, WebAuthnError, WebAuthnProvider, WebAuthnUserVerification,
    enforce_webauthn_taint_policy,
};
#[cfg(feature = "webauthn")]
pub use self::webauthn_passkey::{PASSKEY_STORAGE_KEY_HANDLE, PasskeyWebAuthnProvider};
