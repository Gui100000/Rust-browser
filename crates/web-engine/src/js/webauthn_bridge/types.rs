//! Feature-independent WebAuthn / Passkeys host callback trait, request/response types,
//! structured error categories, and fail-closed default host implementation.

use std::fmt;

fn wipe_bytes(buf: &mut Vec<u8>) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf.as_slice());
    buf.clear();
}

/// Structured error category returned by [`JsWebAuthnHost`] and projected to JavaScript `Error`
/// rejections on `navigator.credentials.create` / `navigator.credentials.get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsWebAuthnErrorKind {
    /// Denied by the host taint firewall or security policy (`NotAllowedError`).
    NotAllowed,
    /// Requires explicit human approval / handoff before proceeding (`NotAllowedError` with
    /// `code = "human_approval_required"`).
    HumanApprovalRequired,
    /// WebAuthn / Passkeys are disabled or unsupported (`NotSupportedError`).
    NotSupported,
    /// Invalid WebAuthn request parameters (`InvalidStateError`).
    InvalidState,
    /// Origin or RP ID security check failed (`SecurityError`).
    Security,
    /// Underlying authenticator or storage failure (`UnknownError`).
    Unknown,
}

impl JsWebAuthnErrorKind {
    /// Returns the W3C DOMException-style error name for JavaScript rejections.
    #[must_use]
    pub const fn js_error_name(self) -> &'static str {
        match self {
            Self::NotAllowed | Self::HumanApprovalRequired => "NotAllowedError",
            Self::NotSupported => "NotSupportedError",
            Self::InvalidState => "InvalidStateError",
            Self::Security => "SecurityError",
            Self::Unknown => "UnknownError",
        }
    }

    /// Returns the structured machine-readable error code exposed on the rejected JS error.
    #[must_use]
    pub const fn js_error_code(self) -> &'static str {
        match self {
            Self::NotAllowed => "taint_denied",
            Self::HumanApprovalRequired => "human_approval_required",
            Self::NotSupported => "unsupported",
            Self::InvalidState => "invalid_request",
            Self::Security => "security_error",
            Self::Unknown => "provider_failure",
        }
    }
}

/// Structured error returned by [`JsWebAuthnHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsWebAuthnError {
    /// Error category used to populate the JS rejection `name` and `code`.
    pub kind: JsWebAuthnErrorKind,
    /// Plain-language error message (never echoes secret credential bytes).
    pub message: String,
}

impl JsWebAuthnError {
    /// Creates a new [`JsWebAuthnError`].
    #[must_use]
    pub fn new(kind: JsWebAuthnErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::NotSupported`].
    #[must_use]
    pub fn not_supported(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::NotSupported, message)
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::NotAllowed`].
    #[must_use]
    pub fn not_allowed(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::NotAllowed, message)
    }

    /// Convenience constructor for [`JsWebAuthnErrorKind::HumanApprovalRequired`].
    #[must_use]
    pub fn human_approval_required(message: impl Into<String>) -> Self {
        Self::new(JsWebAuthnErrorKind::HumanApprovalRequired, message)
    }
}

impl fmt::Display for JsWebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsWebAuthnError {}

/// WebAuthn credential creation request extracted from `navigator.credentials.create(options)`.
///
/// Redacts sensitive buffers in [`fmt::Debug`] and zeroes `challenge` and `user_handle` on drop.
pub struct JsWebAuthnCreationRequest {
    /// Relying Party identifier (`options.publicKey.rp.id` or active page host).
    pub rp_id: String,
    /// Active document origin (`https://...`).
    pub origin: String,
    /// Cryptographic challenge bytes.
    pub challenge: Vec<u8>,
    /// Opaque user handle bytes (`options.publicKey.user.id`).
    pub user_handle: Vec<u8>,
    /// User account name (`options.publicKey.user.name`).
    pub user_name: String,
    /// User display name (`options.publicKey.user.displayName`).
    pub user_display_name: String,
    /// Requested user verification preference (`"required"`, `"preferred"`, or `"discouraged"`).
    pub user_verification: String,
}

impl fmt::Debug for JsWebAuthnCreationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnCreationRequest")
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

impl Drop for JsWebAuthnCreationRequest {
    fn drop(&mut self) {
        wipe_bytes(&mut self.challenge);
        wipe_bytes(&mut self.user_handle);
    }
}

/// WebAuthn credential creation response returned to `navigator.credentials.create(options)`.
///
/// Redacts all credential and attestation buffers in [`fmt::Debug`] and zeroes them on drop.
pub struct JsWebAuthnCreationResponse {
    /// Created credential identifier bytes (`rawId`).
    pub credential_id: Vec<u8>,
    /// UTF-8 JSON `clientDataJSON` bytes.
    pub client_data_json: Vec<u8>,
    /// CBOR-encoded `attestationObject` bytes.
    pub attestation_object: Vec<u8>,
}

impl fmt::Debug for JsWebAuthnCreationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnCreationResponse")
            .field("credential_id", &"[REDACTED]")
            .field("client_data_json", &"[REDACTED]")
            .field("attestation_object", &"[REDACTED]")
            .finish()
    }
}

impl Drop for JsWebAuthnCreationResponse {
    fn drop(&mut self) {
        wipe_bytes(&mut self.credential_id);
        wipe_bytes(&mut self.client_data_json);
        wipe_bytes(&mut self.attestation_object);
    }
}

/// WebAuthn authentication request extracted from `navigator.credentials.get(options)`.
///
/// Redacts sensitive buffers in [`fmt::Debug`] and zeroes them on drop.
pub struct JsWebAuthnAssertionRequest {
    /// Relying Party identifier (`options.publicKey.rpId` or active page host).
    pub rp_id: String,
    /// Active document origin (`https://...`).
    pub origin: String,
    /// Cryptographic challenge bytes.
    pub challenge: Vec<u8>,
    /// Optional list of allowed credential identifiers (empty means discoverable credential).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Requested user verification preference (`"required"`, `"preferred"`, or `"discouraged"`).
    pub user_verification: String,
}

impl fmt::Debug for JsWebAuthnAssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnAssertionRequest")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .field("challenge", &"[REDACTED]")
            .field("allow_credential_count", &self.allow_credential_ids.len())
            .field("allow_credential_ids", &"[REDACTED]")
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

impl Drop for JsWebAuthnAssertionRequest {
    fn drop(&mut self) {
        wipe_bytes(&mut self.challenge);
        for cred_id in &mut self.allow_credential_ids {
            wipe_bytes(cred_id);
        }
        self.allow_credential_ids.clear();
    }
}

/// WebAuthn authentication response returned to `navigator.credentials.get(options)`.
///
/// Redacts all credential, authenticator, signature, and user handle buffers in [`fmt::Debug`]
/// and zeroes them on drop.
pub struct JsWebAuthnAssertionResponse {
    /// Asserted credential identifier bytes (`rawId`).
    pub credential_id: Vec<u8>,
    /// UTF-8 JSON `clientDataJSON` bytes.
    pub client_data_json: Vec<u8>,
    /// Raw `authenticatorData` bytes.
    pub authenticator_data: Vec<u8>,
    /// Cryptographic assertion `signature` bytes.
    pub signature: Vec<u8>,
    /// Optional opaque `userHandle` bytes.
    pub user_handle: Option<Vec<u8>>,
}

impl fmt::Debug for JsWebAuthnAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsWebAuthnAssertionResponse")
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

impl Drop for JsWebAuthnAssertionResponse {
    fn drop(&mut self) {
        wipe_bytes(&mut self.credential_id);
        wipe_bytes(&mut self.client_data_json);
        wipe_bytes(&mut self.authenticator_data);
        wipe_bytes(&mut self.signature);
        if let Some(ref mut handle) = self.user_handle {
            wipe_bytes(handle);
        }
    }
}

/// Optional host callback trait injected into the JavaScript runtime to handle WebAuthn ceremonies.
///
/// Keeping this trait in `web-engine` allows `browser-app` to bridge JavaScript
/// `navigator.credentials` calls to `browser-core`'s taint-gated `WebAuthnProvider` without
/// introducing a `web-engine -> browser-core` crate dependency.
pub trait JsWebAuthnHost: Send + Sync {
    /// Returns `true` when a live platform passkey authenticator is available.
    fn is_available(&self) -> bool;

    /// Handles `navigator.credentials.create({ publicKey })`.
    fn create_credential(
        &self,
        request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError>;

    /// Handles `navigator.credentials.get({ publicKey })`.
    fn get_assertion(
        &self,
        request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError>;
}

/// Fail-closed default [`JsWebAuthnHost`] used when no host callback is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledJsWebAuthnHost;

impl JsWebAuthnHost for DisabledJsWebAuthnHost {
    fn is_available(&self) -> bool {
        false
    }

    fn create_credential(
        &self,
        _request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        Err(JsWebAuthnError::not_supported(
            "Passkeys and WebAuthn registration are not enabled in this browser. Use an alternative sign-in method or hand off registration to a human.",
        ))
    }

    fn get_assertion(
        &self,
        _request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        Err(JsWebAuthnError::not_supported(
            "Passkeys and WebAuthn sign-in are not enabled in this browser. Use an alternative sign-in method or hand off sign-in to a human.",
        ))
    }
}
