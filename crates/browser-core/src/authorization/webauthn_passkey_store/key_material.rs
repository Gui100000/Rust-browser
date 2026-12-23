//! Zeroizing AEAD key material and XChaCha20-Poly1305 envelope encryption for passkey records.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::authorization::webauthn::WebAuthnError;
use crate::vault::{ApiKeyVault, SecretApiKey, VaultKeyHandle};

const ENVELOPE_VERSION_V1: u8 = 1;
const XNONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &[u8] = b"rust-browser-webauthn-passkey-v1:";
const MASTER_KEY_KDF_DOMAIN: &[u8] = b"rust-browser:webauthn-passkey-storage-key:v1:";

/// Zeroizing 32-byte AEAD key material with redacted [`fmt::Debug`] output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(in crate::authorization) struct PasskeyKeyMaterial([u8; KEY_LEN]);

impl fmt::Debug for PasskeyKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKeyMaterial([REDACTED])")
    }
}

impl PasskeyKeyMaterial {
    pub(in crate::authorization) fn generate_random() -> Result<Self, WebAuthnError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Failed to gather cryptographic randomness for passkey storage.".to_owned(),
        })?;
        Ok(Self(bytes))
    }

    /// Deterministically derives a domain-separated 32-byte passkey storage key from a
    /// caller-provided or platform-keystore-backed master secret.
    pub(in crate::authorization) fn derive_from_master_material(
        master_material: &[u8],
    ) -> Result<Self, WebAuthnError> {
        if master_material.is_empty() || master_material.iter().all(u8::is_ascii_whitespace) {
            return Err(WebAuthnError::ProviderFailure {
                reason: "Passkey storage master key must not be empty.".to_owned(),
            });
        }
        let mut hasher = Sha256::new();
        hasher.update(MASTER_KEY_KDF_DOMAIN);
        let len_u64 =
            u64::try_from(master_material.len()).map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Passkey storage master key length is unsupported.".to_owned(),
            })?;
        hasher.update(len_u64.to_be_bytes());
        hasher.update(master_material);
        let mut digest = hasher.finalize();
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&digest);
        digest.zeroize();
        Ok(Self(key))
    }

    pub(in crate::authorization) fn from_vault_or_create(
        vault: &dyn ApiKeyVault,
        handle: &VaultKeyHandle,
    ) -> Result<Self, WebAuthnError> {
        match vault.get_key(handle) {
            Ok(Some(existing)) => decode_key_from_secret(&existing),
            Ok(None) => {
                let fresh = Self::generate_random()?;
                let mut encoded = BASE64_STANDARD.encode(fresh.0);
                let secret = SecretApiKey::new(encoded.clone()).map_err(|_| {
                    encoded.zeroize();
                    WebAuthnError::ProviderFailure {
                        reason: "Failed to wrap passkey storage key for the credential vault."
                            .to_owned(),
                    }
                })?;
                encoded.zeroize();
                vault
                    .store_key(handle, secret)
                    .map_err(|_| WebAuthnError::ProviderFailure {
                        reason:
                            "Failed to persist the passkey storage key in the credential vault."
                                .to_owned(),
                    })?;
                Ok(fresh)
            }
            Err(_) => Err(WebAuthnError::ProviderFailure {
                reason: "Failed to read the passkey storage key from the credential vault."
                    .to_owned(),
            }),
        }
    }

    pub(super) fn seal(
        &self,
        credential_id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WebAuthnError> {
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let mut nonce_bytes = [0u8; XNONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Failed to generate an encryption nonce for passkey storage.".to_owned(),
        })?;
        let nonce = XNonce::from(nonce_bytes);
        let aad = build_aad(credential_id);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Failed to encrypt passkey record.".to_owned(),
            })?;

        let mut envelope = Vec::with_capacity(1 + XNONCE_LEN + ciphertext.len());
        envelope.push(ENVELOPE_VERSION_V1);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(envelope)
    }

    pub(super) fn unseal(
        &self,
        credential_id: &[u8],
        envelope: &[u8],
    ) -> Result<Vec<u8>, WebAuthnError> {
        if envelope.len() <= 1 + XNONCE_LEN || envelope[0] != ENVELOPE_VERSION_V1 {
            return Err(WebAuthnError::ProviderFailure {
                reason: "Stored passkey envelope is corrupted or uses an unsupported format."
                    .to_owned(),
            });
        }
        let cipher = XChaCha20Poly1305::new((&self.0).into());
        let nonce = XNonce::try_from(&envelope[1..=XNONCE_LEN]).map_err(|_| {
            WebAuthnError::ProviderFailure {
                reason: "Stored passkey nonce has an invalid length.".to_owned(),
            }
        })?;
        let aad = build_aad(credential_id);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &envelope[1 + XNONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| WebAuthnError::ProviderFailure {
                reason: "Failed to decrypt stored passkey record.".to_owned(),
            })
    }
}

fn build_aad(credential_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + credential_id.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(credential_id);
    aad
}

fn decode_key_from_secret(secret: &SecretApiKey) -> Result<PasskeyKeyMaterial, WebAuthnError> {
    let mut decoded = BASE64_STANDARD
        .decode(secret.expose_secret().as_bytes())
        .map_err(|_| WebAuthnError::ProviderFailure {
            reason: "Stored passkey encryption key is not valid base64.".to_owned(),
        })?;
    if decoded.len() != KEY_LEN {
        decoded.zeroize();
        return Err(WebAuthnError::ProviderFailure {
            reason: "Stored passkey encryption key has an invalid byte length.".to_owned(),
        });
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(PasskeyKeyMaterial(key))
}
