//! Pure-Rust WebAuthn / Passkeys provider trait seam and fail-closed default implementation.
//!
//! Defines [`WebAuthnProvider`], sanitized request and response DTOs with redacted [`fmt::Debug`]
//! output and zero-on-drop byte buffers, [`enforce_webauthn_taint_policy`], and the fail-closed
//! [`DisabledWebAuthnProvider`].
//!
//! All credential operations are gated by [`TaintFirewall`] checks with
//! [`ActionSensitivity::CredentialAccess`], unconditionally denying
//! [`TrustLevel::UntrustedWebContent`] before any authenticator operation can run.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::messages::{is_bidi_or_zero_width, sanitize_display_text};
use super::oauth_vault::zeroize_slice;
use crate::config::validate_safe_url;
use crate::taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TrustLevel,
};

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

/// Errors returned by [`WebAuthnProvider`] operations and request/response validation.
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

/// Validates and normalizes a WebAuthn Relying Party identifier (`rp_id`) as a lowercase ASCII
/// hostname without whitespace, control characters, or path separators.
fn validate_rp_id(raw: &str) -> Result<String, WebAuthnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBAUTHN_RP_ID_LEN {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!(
                "relying party ID must be between 1 and {MAX_WEBAUTHN_RP_ID_LEN} ASCII bytes"
            ),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_zero_width(c))
    {
        return Err(WebAuthnError::InvalidRequest {
            reason:
                "relying party ID must not contain whitespace, control, or invisible characters"
                    .to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(WebAuthnError::InvalidRequest {
            reason: "relying party ID must be a valid domain hostname".to_owned(),
        });
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(WebAuthnError::InvalidRequest {
                reason: "relying party ID contains an invalid hostname label".to_owned(),
            });
        }
    }
    Ok(lower)
}

/// Validates that a WebAuthn `origin` passes SSRF validation and strictly uses `https://`.
fn validate_webauthn_origin(raw: &str) -> Result<String, WebAuthnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must not be empty".to_owned(),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_zero_width(c))
    {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must not contain whitespace, control, or invisible characters"
                .to_owned(),
        });
    }
    validate_safe_url(trimmed).map_err(|err| WebAuthnError::InvalidRequest {
        reason: format!("WebAuthn origin failed URL safety checks: {err}"),
    })?;
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must use the https:// scheme".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates a cryptographic challenge buffer length.
fn validate_challenge(challenge: &[u8]) -> Result<(), WebAuthnError> {
    if challenge.len() < MIN_WEBAUTHN_CHALLENGE_BYTES
        || challenge.len() > MAX_WEBAUTHN_CHALLENGE_BYTES
    {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!(
                "WebAuthn challenge must be between {MIN_WEBAUTHN_CHALLENGE_BYTES} and {MAX_WEBAUTHN_CHALLENGE_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

/// Validates a non-empty bounded binary field without echoing its contents.
fn validate_bounded_bytes(
    field_name: &str,
    bytes: &[u8],
    max_len: usize,
) -> Result<(), WebAuthnError> {
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!("WebAuthn {field_name} must be between 1 and {max_len} bytes"),
        });
    }
    Ok(())
}

/// Sanitized WebAuthn passkey registration request (`navigator.credentials.create`).
///
/// Redacts all sensitive fields in [`fmt::Debug`] and zeroes `challenge` and `user_handle`
/// memory buffers on drop.
pub struct WebAuthnCreationRequest {
    rp_id: String,
    origin: String,
    challenge: Vec<u8>,
    user_handle: Vec<u8>,
    user_name: String,
    user_display_name: String,
    user_verification: WebAuthnUserVerification,
}

impl WebAuthnCreationRequest {
    /// Validates and constructs a sanitized [`WebAuthnCreationRequest`].
    pub fn new(
        rp_id: impl AsRef<str>,
        origin: impl AsRef<str>,
        challenge: Vec<u8>,
        user_handle: Vec<u8>,
        user_name: impl AsRef<str>,
        user_display_name: impl AsRef<str>,
        user_verification: WebAuthnUserVerification,
    ) -> Result<Self, WebAuthnError> {
        let rp_id = validate_rp_id(rp_id.as_ref())?;
        let origin = validate_webauthn_origin(origin.as_ref())?;
        validate_challenge(&challenge)?;
        validate_bounded_bytes("user_handle", &user_handle, MAX_WEBAUTHN_USER_HANDLE_BYTES)?;

        let user_name = sanitize_display_text(user_name.as_ref(), MAX_WEBAUTHN_DISPLAY_LEN);
        if user_name.is_empty() {
            return Err(WebAuthnError::InvalidRequest {
                reason: "WebAuthn user_name must not be empty after sanitization".to_owned(),
            });
        }
        let user_display_name =
            sanitize_display_text(user_display_name.as_ref(), MAX_WEBAUTHN_DISPLAY_LEN);
        let user_display_name = if user_display_name.is_empty() {
            user_name.clone()
        } else {
            user_display_name
        };

        Ok(Self {
            rp_id,
            origin,
            challenge,
            user_handle,
            user_name,
            user_display_name,
            user_verification,
        })
    }

    /// Returns the validated Relying Party identifier.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Returns the validated `https://` origin.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Returns the cryptographic challenge bytes.
    #[must_use]
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Returns the opaque user handle bytes.
    #[must_use]
    pub fn user_handle(&self) -> &[u8] {
        &self.user_handle
    }

    /// Returns the sanitized user account name.
    #[must_use]
    pub fn user_name(&self) -> &str {
        &self.user_name
    }

    /// Returns the sanitized user display name.
    #[must_use]
    pub fn user_display_name(&self) -> &str {
        &self.user_display_name
    }

    /// Returns the requested user verification policy.
    #[must_use]
    pub const fn user_verification(&self) -> WebAuthnUserVerification {
        self.user_verification
    }
}

impl fmt::Debug for WebAuthnCreationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnCreationRequest")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("challenge", &"[REDACTED]")
            .field("user_handle", &"[REDACTED]")
            .field("user_name", &"[REDACTED]")
            .field("user_display_name", &"[REDACTED]")
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

impl Drop for WebAuthnCreationRequest {
    fn drop(&mut self) {
        zeroize_slice(&mut self.challenge);
        self.challenge.clear();
        zeroize_slice(&mut self.user_handle);
        self.user_handle.clear();
    }
}

/// Sanitized WebAuthn passkey authentication request (`navigator.credentials.get`).
///
/// Redacts `challenge` and `allow_credential_ids` in [`fmt::Debug`] and zeroes their memory
/// buffers on drop.
pub struct WebAuthnAssertionRequest {
    rp_id: String,
    origin: String,
    challenge: Vec<u8>,
    allow_credential_ids: Vec<Vec<u8>>,
    user_verification: WebAuthnUserVerification,
}

impl WebAuthnAssertionRequest {
    /// Validates and constructs a sanitized [`WebAuthnAssertionRequest`].
    pub fn new(
        rp_id: impl AsRef<str>,
        origin: impl AsRef<str>,
        challenge: Vec<u8>,
        allow_credential_ids: Vec<Vec<u8>>,
        user_verification: WebAuthnUserVerification,
    ) -> Result<Self, WebAuthnError> {
        let rp_id = validate_rp_id(rp_id.as_ref())?;
        let origin = validate_webauthn_origin(origin.as_ref())?;
        validate_challenge(&challenge)?;
        if allow_credential_ids.len() > MAX_WEBAUTHN_ALLOW_CREDENTIALS {
            return Err(WebAuthnError::InvalidRequest {
                reason: format!(
                    "WebAuthn allow_credential_ids exceeds maximum of {MAX_WEBAUTHN_ALLOW_CREDENTIALS} entries"
                ),
            });
        }
        for cred_id in &allow_credential_ids {
            validate_bounded_bytes("credential_id", cred_id, MAX_WEBAUTHN_CREDENTIAL_ID_BYTES)?;
        }

        Ok(Self {
            rp_id,
            origin,
            challenge,
            allow_credential_ids,
            user_verification,
        })
    }

    /// Returns the validated Relying Party identifier.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Returns the validated `https://` origin.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Returns the cryptographic challenge bytes.
    #[must_use]
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Returns the list of allowed credential identifiers (empty means discoverable credential).
    #[must_use]
    pub fn allow_credential_ids(&self) -> &[Vec<u8>] {
        &self.allow_credential_ids
    }

    /// Returns the requested user verification policy.
    #[must_use]
    pub const fn user_verification(&self) -> WebAuthnUserVerification {
        self.user_verification
    }
}

impl fmt::Debug for WebAuthnAssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnAssertionRequest")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("challenge", &"[REDACTED]")
            .field("allow_credential_count", &self.allow_credential_ids.len())
            .field("allow_credential_ids", &"[REDACTED]")
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

impl Drop for WebAuthnAssertionRequest {
    fn drop(&mut self) {
        zeroize_slice(&mut self.challenge);
        self.challenge.clear();
        for cred_id in &mut self.allow_credential_ids {
            zeroize_slice(cred_id);
            cred_id.clear();
        }
        self.allow_credential_ids.clear();
    }
}

/// Sanitized WebAuthn passkey registration response.
///
/// Redacts all credential and attestation bytes in [`fmt::Debug`] and zeroes them on drop.
pub struct WebAuthnCreationResponse {
    credential_id: Vec<u8>,
    client_data_json: Vec<u8>,
    attestation_object: Vec<u8>,
}

impl WebAuthnCreationResponse {
    /// Validates and constructs a [`WebAuthnCreationResponse`].
    pub fn new(
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        attestation_object: Vec<u8>,
    ) -> Result<Self, WebAuthnError> {
        validate_bounded_bytes(
            "credential_id",
            &credential_id,
            MAX_WEBAUTHN_CREDENTIAL_ID_BYTES,
        )?;
        validate_bounded_bytes(
            "client_data_json",
            &client_data_json,
            MAX_WEBAUTHN_PAYLOAD_BYTES,
        )?;
        validate_bounded_bytes(
            "attestation_object",
            &attestation_object,
            MAX_WEBAUTHN_PAYLOAD_BYTES,
        )?;
        Ok(Self {
            credential_id,
            client_data_json,
            attestation_object,
        })
    }

    /// Returns the created credential identifier bytes.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the UTF-8 JSON `clientDataJSON` bytes.
    #[must_use]
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }

    /// Returns the CBOR-encoded attestation object bytes.
    #[must_use]
    pub fn attestation_object(&self) -> &[u8] {
        &self.attestation_object
    }
}

impl fmt::Debug for WebAuthnCreationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnCreationResponse")
            .field("credential_id", &"[REDACTED]")
            .field("client_data_json", &"[REDACTED]")
            .field("attestation_object", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WebAuthnCreationResponse {
    fn drop(&mut self) {
        zeroize_slice(&mut self.credential_id);
        self.credential_id.clear();
        zeroize_slice(&mut self.client_data_json);
        self.client_data_json.clear();
        zeroize_slice(&mut self.attestation_object);
        self.attestation_object.clear();
    }
}

/// Sanitized WebAuthn passkey authentication response.
///
/// Redacts all credential, authenticator, signature, and user handle bytes in [`fmt::Debug`]
/// and zeroes them on drop.
pub struct WebAuthnAssertionResponse {
    credential_id: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
}

impl WebAuthnAssertionResponse {
    /// Validates and constructs a [`WebAuthnAssertionResponse`].
    pub fn new(
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        authenticator_data: Vec<u8>,
        signature: Vec<u8>,
        user_handle: Option<Vec<u8>>,
    ) -> Result<Self, WebAuthnError> {
        validate_bounded_bytes(
            "credential_id",
            &credential_id,
            MAX_WEBAUTHN_CREDENTIAL_ID_BYTES,
        )?;
        validate_bounded_bytes(
            "client_data_json",
            &client_data_json,
            MAX_WEBAUTHN_PAYLOAD_BYTES,
        )?;
        validate_bounded_bytes(
            "authenticator_data",
            &authenticator_data,
            MAX_WEBAUTHN_PAYLOAD_BYTES,
        )?;
        validate_bounded_bytes("signature", &signature, MAX_WEBAUTHN_PAYLOAD_BYTES)?;
        if let Some(ref handle) = user_handle {
            validate_bounded_bytes("user_handle", handle, MAX_WEBAUTHN_USER_HANDLE_BYTES)?;
        }

        Ok(Self {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
        })
    }

    /// Returns the asserted credential identifier bytes.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the UTF-8 JSON `clientDataJSON` bytes.
    #[must_use]
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }

    /// Returns the raw authenticator data bytes.
    #[must_use]
    pub fn authenticator_data(&self) -> &[u8] {
        &self.authenticator_data
    }

    /// Returns the cryptographic assertion signature bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Returns the optional opaque user handle bytes.
    #[must_use]
    pub fn user_handle(&self) -> Option<&[u8]> {
        self.user_handle.as_deref()
    }
}

impl fmt::Debug for WebAuthnAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnAssertionResponse")
            .field("credential_id", &"[REDACTED]")
            .field("client_data_json", &"[REDACTED]")
            .field("authenticator_data", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for WebAuthnAssertionResponse {
    fn drop(&mut self) {
        zeroize_slice(&mut self.credential_id);
        self.credential_id.clear();
        zeroize_slice(&mut self.client_data_json);
        self.client_data_json.clear();
        zeroize_slice(&mut self.authenticator_data);
        self.authenticator_data.clear();
        zeroize_slice(&mut self.signature);
        self.signature.clear();
        if let Some(ref mut handle) = self.user_handle {
            zeroize_slice(handle);
            handle.clear();
        }
    }
}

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
