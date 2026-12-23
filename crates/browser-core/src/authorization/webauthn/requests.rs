//! Sanitized WebAuthn registration and authentication request DTOs with redacted `Debug`
//! formatting and zero-on-drop sensitive buffers.

use std::fmt;

use super::super::messages::sanitize_display_text;
use super::super::oauth_vault::zeroize_slice;
use super::types::{
    MAX_WEBAUTHN_ALLOW_CREDENTIALS, MAX_WEBAUTHN_CREDENTIAL_ID_BYTES, MAX_WEBAUTHN_DISPLAY_LEN,
    MAX_WEBAUTHN_USER_HANDLE_BYTES, WebAuthnError, WebAuthnUserVerification,
};
use super::validation::{
    validate_bounded_bytes, validate_challenge, validate_rp_id, validate_webauthn_origin,
};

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
