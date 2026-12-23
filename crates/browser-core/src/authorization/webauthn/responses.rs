//! Sanitized WebAuthn registration and authentication response DTOs with redacted `Debug`
//! formatting and zero-on-drop sensitive buffers.

use std::fmt;

use super::super::oauth_vault::zeroize_slice;
use super::types::{
    MAX_WEBAUTHN_CREDENTIAL_ID_BYTES, MAX_WEBAUTHN_PAYLOAD_BYTES, MAX_WEBAUTHN_USER_HANDLE_BYTES,
    WebAuthnError,
};
use super::validation::validate_bounded_bytes;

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
