use zeroize::{Zeroize, ZeroizeOnDrop};

use super::super::types::MigrationError;
use super::kdf::ZeroizingVaultPayload;
use super::vault::{seal_vault_payload, unseal_vault_payload};

#[derive(serde::Serialize, serde::Deserialize, Zeroize, ZeroizeOnDrop)]
struct SealedOAuthClientWire {
    #[zeroize(skip)]
    registration: browser_core::OAuthClientRegistration,
    client_secret: String,
}

#[derive(serde::Serialize, serde::Deserialize, Zeroize, ZeroizeOnDrop)]
struct SealedAuthorizedCookieWire {
    #[zeroize(skip)]
    metadata: browser_core::AuthorizedCookieMetadata,
    cookie_value: String,
}

/// Seals an [`browser_core::OAuthClientRegistration`] and its
/// [`browser_core::SecretOAuthClientSecret`] into an `Argon2id` + `XChaCha20Poly1305` JSON
/// envelope bound to `record_aad_context`, zeroizing all transient plaintext buffers on drop.
pub fn seal_oauth_client_record(
    registration: &browser_core::OAuthClientRegistration,
    client_secret: &browser_core::SecretOAuthClientSecret,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<String, MigrationError> {
    let wire = SealedOAuthClientWire {
        registration: registration.clone(),
        client_secret: client_secret.expose_secret().to_owned(),
    };
    let encoded = serde_json::to_string(&wire)?;
    seal_vault_payload(
        ZeroizingVaultPayload::new(encoded),
        master_secret,
        record_aad_context,
    )
}

/// Unseals an `Argon2id` + `XChaCha20Poly1305` JSON envelope produced by
/// [`seal_oauth_client_record`], returning the validated [`browser_core::OAuthClientRegistration`]
/// and zero-on-drop [`browser_core::SecretOAuthClientSecret`].
pub fn unseal_oauth_client_record(
    envelope_json: &str,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<
    (
        browser_core::OAuthClientRegistration,
        browser_core::SecretOAuthClientSecret,
    ),
    MigrationError,
> {
    let plaintext = unseal_vault_payload(envelope_json, master_secret, record_aad_context)?;
    let wire: SealedOAuthClientWire = serde_json::from_str(plaintext.as_str())?;
    let secret = browser_core::SecretOAuthClientSecret::new(wire.client_secret.as_str())
        .map_err(|err| MigrationError::Decryption(err.to_string()))?;
    Ok((wire.registration.clone(), secret))
}

/// Seals an [`browser_core::AuthorizedCookieMetadata`] and its
/// [`browser_core::SecretCookieValue`] into an `Argon2id` + `XChaCha20Poly1305` JSON envelope
/// bound to `record_aad_context`, zeroizing all transient plaintext buffers on drop.
pub fn seal_authorized_cookie_record(
    metadata: &browser_core::AuthorizedCookieMetadata,
    cookie_value: &browser_core::SecretCookieValue,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<String, MigrationError> {
    let wire = SealedAuthorizedCookieWire {
        metadata: metadata.clone(),
        cookie_value: cookie_value.expose_secret().to_owned(),
    };
    let encoded = serde_json::to_string(&wire)?;
    seal_vault_payload(
        ZeroizingVaultPayload::new(encoded),
        master_secret,
        record_aad_context,
    )
}

/// Unseals an `Argon2id` + `XChaCha20Poly1305` JSON envelope produced by
/// [`seal_authorized_cookie_record`], returning the validated
/// [`browser_core::AuthorizedCookieMetadata`] and zero-on-drop [`browser_core::SecretCookieValue`].
pub fn unseal_authorized_cookie_record(
    envelope_json: &str,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<
    (
        browser_core::AuthorizedCookieMetadata,
        browser_core::SecretCookieValue,
    ),
    MigrationError,
> {
    let plaintext = unseal_vault_payload(envelope_json, master_secret, record_aad_context)?;
    let wire: SealedAuthorizedCookieWire = serde_json::from_str(plaintext.as_str())?;
    let secret = browser_core::SecretCookieValue::new(wire.cookie_value.as_str())
        .map_err(|err| MigrationError::Decryption(err.to_string()))?;
    Ok((wire.metadata.clone(), secret))
}
