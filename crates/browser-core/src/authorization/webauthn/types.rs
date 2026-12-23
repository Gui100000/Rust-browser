//! Constants, user-verification policy, and error types for WebAuthn / Passkeys operations.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted byte length for a WebAuthn Relying Party identifier (`rp_id`).
pub const MAX_WEBAUTHN_RP_ID_LEN: usize = 253;

/// Minimum permitted byte length for a WebAuthn cryptographic challenge (W3C WebAuthn spec).
pub const MIN_WEBAUTHN_CHALLENGE_BYTES: usize = 16;

/// Maximum permitted byte length for a WebAuthn cryptographic challenge.
pub const MAX_WEBAUTHN_CHALLENGE_BYTES: usize = 256;

/// Maximum permitted byte length for a single WebAuthn credential identifier.
pub const MAX_WEBAUTHN_CREDENTIAL_ID_BYTES: usize = 1024;

/// Maximum permitted byte length for a WebAuthn user handle (W3C WebAuthn spec §5.4.3).
pub const MAX_WEBAUTHN_USER_HANDLE_BYTES: usize = 64;

/// Maximum permitted Unicode scalar length for sanitized WebAuthn user display fields.
pub const MAX_WEBAUTHN_DISPLAY_LEN: usize = 128;

/// Maximum number of entries permitted in `allow_credential_ids`.
pub const MAX_WEBAUTHN_ALLOW_CREDENTIALS: usize = 64;

/// Maximum permitted byte length for serialized `client_data_json`, `attestation_object`,
/// `authenticator_data`, or `signature` response payloads.
pub const MAX_WEBAUTHN_PAYLOAD_BYTES: usize = 16 * 1024;

/// User verification preference for a WebAuthn credential ceremony.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnUserVerification {
    /// Authenticator must verify the user (e.g., biometrics or device PIN).
    Required,
    /// Authenticator should verify the user when capable.
    #[default]
    Preferred,
    /// User verification is not required.
    Discouraged,
}

/// Errors returned by [`super::WebAuthnProvider`] operations and request/response validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    /// The taint firewall denied the WebAuthn credential request.
    #[error("Passkey operation was blocked by the security firewall: {reason}")]
    TaintDenied {
        /// Plain-language reason the taint firewall denied the operation.
        reason: String,
    },

    /// The taint firewall requires explicit human approval before proceeding.
    #[error("Passkey operation requires explicit human approval before continuing: {reason}")]
    HumanApprovalRequired {
        /// Plain-language reason human approval is required.
        reason: String,
    },

    /// The WebAuthn request or response failed input validation.
    #[error("Invalid passkey request: {reason}")]
    InvalidRequest {
        /// Plain-language validation failure reason (never echoes raw credential bytes).
        reason: String,
    },

    /// Passkeys / WebAuthn are not enabled in this browser or provider.
    #[error("{reason}")]
    Unsupported {
        /// Plain-language explanation and human-handoff guidance.
        reason: String,
    },

    /// The underlying authenticator or provider failed.
    #[error("Passkey operation failed: {reason}")]
    ProviderFailure {
        /// Plain-language provider error message (never includes secret bytes).
        reason: String,
    },
}
