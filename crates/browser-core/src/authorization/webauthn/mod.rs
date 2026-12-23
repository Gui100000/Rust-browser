//! Pure-Rust WebAuthn / Passkeys provider trait seam and fail-closed default implementation.
//!
//! Defines [`WebAuthnProvider`], sanitized request and response DTOs with redacted
//! [`std::fmt::Debug`] output and zero-on-drop byte buffers, [`enforce_webauthn_taint_policy`],
//! and the fail-closed [`DisabledWebAuthnProvider`].
//!
//! All credential operations are gated by [`crate::taint::TaintFirewall`] checks with
//! [`crate::taint::ActionSensitivity::CredentialAccess`], unconditionally denying
//! [`crate::taint::TrustLevel::UntrustedWebContent`] before any authenticator operation can run.

mod provider;
mod requests;
mod responses;
mod types;
mod validation;

pub use self::provider::{
    DisabledWebAuthnProvider, WebAuthnProvider, enforce_webauthn_taint_policy,
};
pub use self::requests::{WebAuthnAssertionRequest, WebAuthnCreationRequest};
pub use self::responses::{WebAuthnAssertionResponse, WebAuthnCreationResponse};
pub use self::types::{
    MAX_WEBAUTHN_ALLOW_CREDENTIALS, MAX_WEBAUTHN_CHALLENGE_BYTES, MAX_WEBAUTHN_CREDENTIAL_ID_BYTES,
    MAX_WEBAUTHN_DISPLAY_LEN, MAX_WEBAUTHN_PAYLOAD_BYTES, MAX_WEBAUTHN_RP_ID_LEN,
    MAX_WEBAUTHN_USER_HANDLE_BYTES, MIN_WEBAUTHN_CHALLENGE_BYTES, WebAuthnError,
    WebAuthnUserVerification,
};
