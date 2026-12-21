use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use getrandom::SysRng;
use rand_core::TryRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::types::{EncryptedPortableBundle, MigrationError};
use super::{ENCRYPTED_BUNDLE_VERSION, MAX_PORTABLE_BUNDLE_BYTES};

const KDF_ALGORITHM_ID: &str = "argon2id";
const CIPHER_ALGORITHM_ID: &str = "xchacha20poly1305";
const ENCRYPTED_BUNDLE_SALT_LEN: usize = 16;
const ENCRYPTED_BUNDLE_NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;
const DERIVED_KEY_LEN: usize = 32;

// OWASP-aligned Argon2id defaults and import DoS bounds.
const DEFAULT_KDF_MEMORY_KIB: u32 = Params::DEFAULT_M_COST;
const DEFAULT_KDF_ITERATIONS: u32 = Params::DEFAULT_T_COST;
const DEFAULT_KDF_PARALLELISM: u32 = Params::DEFAULT_P_COST;
const MIN_KDF_MEMORY_KIB: u32 = 8;
const MAX_KDF_MEMORY_KIB: u32 = 262_144;
const MIN_KDF_ITERATIONS: u32 = 1;
const MAX_KDF_ITERATIONS: u32 = 16;
const MIN_KDF_PARALLELISM: u32 = 1;
const MAX_KDF_PARALLELISM: u32 = 16;

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKey([u8; DERIVED_KEY_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct ZeroizingString(pub(super) String);

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct ZeroizingBytes(pub(super) Vec<u8>);

fn build_envelope_aad(
    version: u32,
    kdf: &str,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    cipher: &str,
) -> String {
    format!(
        "rust-browser-portable-v{version}:{kdf}:{kdf_memory_kib}:{kdf_iterations}:{kdf_parallelism}:{cipher}"
    )
}

fn random_u64_bytes() -> Result<[u8; 8], MigrationError> {
    SysRng
        .try_next_u64()
        .map(u64::to_le_bytes)
        .map_err(|_| MigrationError::Decryption("OS random number generator failed".to_owned()))
}

fn random_salt() -> Result<[u8; ENCRYPTED_BUNDLE_SALT_LEN], MigrationError> {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = random_u64_bytes()?;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = random_u64_bytes()?;
    Ok([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ])
}

fn random_nonce() -> Result<[u8; ENCRYPTED_BUNDLE_NONCE_LEN], MigrationError> {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = random_u64_bytes()?;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = random_u64_bytes()?;
    let [c0, c1, c2, c3, c4, c5, c6, c7] = random_u64_bytes()?;
    Ok([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3, c4, c5, c6,
        c7,
    ])
}

fn random_key_buffer() -> Result<DerivedKey, MigrationError> {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = random_u64_bytes()?;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = random_u64_bytes()?;
    let [c0, c1, c2, c3, c4, c5, c6, c7] = random_u64_bytes()?;
    let [d0, d1, d2, d3, d4, d5, d6, d7] = random_u64_bytes()?;
    Ok(DerivedKey([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3, c4, c5, c6,
        c7, d0, d1, d2, d3, d4, d5, d6, d7,
    ]))
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<DerivedKey, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }

    let params = Params::new(memory_kib, iterations, parallelism, Some(DERIVED_KEY_LEN))
        .map_err(|_| MigrationError::Decryption("invalid Argon2id KDF parameters".to_owned()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = random_key_buffer()?;
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key.0)
        .map_err(|_| MigrationError::Decryption("Argon2id key derivation failed".to_owned()))?;
    Ok(key)
}

pub(super) fn encrypt_plaintext_json(
    plaintext_json: ZeroizingString,
    passphrase: &str,
) -> Result<String, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }
    if plaintext_json.0.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: plaintext_json.0.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let salt = random_salt()?;
    let nonce_bytes = random_nonce()?;

    let key = derive_key(
        passphrase,
        &salt,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_envelope_aad(
        ENCRYPTED_BUNDLE_VERSION,
        KDF_ALGORITHM_ID,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
        CIPHER_ALGORITHM_ID,
    );

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_json.0.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| MigrationError::Decryption("authenticated encryption failed".to_owned()))?;

    let envelope = EncryptedPortableBundle {
        version: ENCRYPTED_BUNDLE_VERSION,
        kdf: KDF_ALGORITHM_ID.to_owned(),
        kdf_memory_kib: DEFAULT_KDF_MEMORY_KIB,
        kdf_iterations: DEFAULT_KDF_ITERATIONS,
        kdf_parallelism: DEFAULT_KDF_PARALLELISM,
        cipher: CIPHER_ALGORITHM_ID.to_owned(),
        salt_b64: BASE64_STANDARD.encode(salt),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    };

    let encoded = serde_json::to_string_pretty(&envelope)?;
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(encoded)
}

pub(super) fn decrypt_envelope_to_json(
    encoded: &str,
    passphrase: &str,
) -> Result<ZeroizingBytes, MigrationError> {
    if passphrase.is_empty() {
        return Err(MigrationError::Decryption(
            "passphrase must not be empty".to_owned(),
        ));
    }
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let envelope: EncryptedPortableBundle = serde_json::from_str(encoded).map_err(|_| {
        MigrationError::Decryption("malformed encrypted portable bundle envelope".to_owned())
    })?;

    if envelope.version != ENCRYPTED_BUNDLE_VERSION {
        return Err(MigrationError::Decryption(format!(
            "unsupported encrypted bundle version: {}",
            envelope.version
        )));
    }
    if envelope.kdf != KDF_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported KDF algorithm in encrypted bundle".to_owned(),
        ));
    }
    if envelope.cipher != CIPHER_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported cipher algorithm in encrypted bundle".to_owned(),
        ));
    }
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&envelope.kdf_memory_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf_iterations)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&envelope.kdf_parallelism)
    {
        return Err(MigrationError::Decryption(
            "encrypted bundle KDF parameters are outside allowed safety bounds".to_owned(),
        ));
    }

    let salt = BASE64_STANDARD
        .decode(&envelope.salt_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 salt in envelope".to_owned()))?;
    if salt.len() != ENCRYPTED_BUNDLE_SALT_LEN {
        return Err(MigrationError::Decryption(
            "unexpected salt length in encrypted bundle".to_owned(),
        ));
    }

    let nonce_vec = BASE64_STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 nonce in envelope".to_owned()))?;
    let nonce_bytes: [u8; ENCRYPTED_BUNDLE_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        MigrationError::Decryption("unexpected nonce length in encrypted bundle".to_owned())
    })?;

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| {
            MigrationError::Decryption("invalid Base64 ciphertext in envelope".to_owned())
        })?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(MigrationError::Decryption(
            "ciphertext is shorter than required authentication tag".to_owned(),
        ));
    }
    if ciphertext.len().saturating_sub(AEAD_TAG_LEN) > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: ciphertext.len().saturating_sub(AEAD_TAG_LEN),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let key = derive_key(
        passphrase,
        &salt,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_envelope_aad(
        envelope.version,
        &envelope.kdf,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
        &envelope.cipher,
    );

    let plaintext = ZeroizingBytes(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                MigrationError::Decryption(
                    "authentication failed: wrong passphrase or tampered ciphertext".to_owned(),
                )
            })?,
    );

    if plaintext.0.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: plaintext.0.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    Ok(plaintext)
}

/// Zero-on-drop wrapper for decrypted vault JSON or master secret material.
///
/// Redacts its contents in [`std::fmt::Debug`] and wipes its heap buffer on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroizingVaultPayload(String);

impl ZeroizingVaultPayload {
    /// Wraps a sensitive string so its buffer is wiped on drop.
    #[must_use]
    pub fn new(inner: String) -> Self {
        Self(inner)
    }

    /// Borrows the wrapped sensitive text without copying it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ZeroizingVaultPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ZeroizingVaultPayload(\"[REDACTED]\")")
    }
}

fn build_vault_aad(
    version: u32,
    kdf: &str,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    cipher: &str,
    record_aad_context: &str,
) -> String {
    format!(
        "rust-browser-oauth-vault-v{version}:{kdf}:{kdf_memory_kib}:{kdf_iterations}:{kdf_parallelism}:{cipher}:{record_aad_context}"
    )
}

/// Generates a fresh 256-bit cryptographically random master secret encoded as lowercase hex
/// inside a [`ZeroizingVaultPayload`].
pub fn generate_vault_master_secret_hex() -> Result<ZeroizingVaultPayload, MigrationError> {
    let key = random_key_buffer()?;
    let mut hex = String::with_capacity(DERIVED_KEY_LEN * 2);
    for byte in key.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(ZeroizingVaultPayload(hex))
}

fn encoded_ciphertext_b64_len(plaintext_len: usize) -> usize {
    plaintext_len
        .saturating_add(AEAD_TAG_LEN)
        .div_ceil(3)
        .saturating_mul(4)
}

/// Seals a sensitive JSON payload for `profile.redb` using `Argon2id` + `XChaCha20Poly1305`
/// with a fresh 24-byte CSPRNG nonce (`getrandom::SysRng`) and domain-separated AAD bound to
/// `record_aad_context`.
pub fn seal_vault_payload(
    plaintext_json: ZeroizingVaultPayload,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<String, MigrationError> {
    if master_secret.is_empty() {
        return Err(MigrationError::Decryption(
            "vault master secret must not be empty".to_owned(),
        ));
    }
    if record_aad_context.trim().is_empty() {
        return Err(MigrationError::Decryption(
            "vault record AAD context must not be empty".to_owned(),
        ));
    }
    let estimated_ciphertext_b64_len = encoded_ciphertext_b64_len(plaintext_json.0.len());
    if estimated_ciphertext_b64_len > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: estimated_ciphertext_b64_len,
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let salt = random_salt()?;
    let nonce_bytes = random_nonce()?;
    let key = derive_key(
        master_secret,
        &salt,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_vault_aad(
        ENCRYPTED_BUNDLE_VERSION,
        KDF_ALGORITHM_ID,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
        CIPHER_ALGORITHM_ID,
        record_aad_context,
    );

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_json.0.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            MigrationError::Decryption("vault authenticated encryption failed".to_owned())
        })?;

    let envelope = EncryptedPortableBundle {
        version: ENCRYPTED_BUNDLE_VERSION,
        kdf: KDF_ALGORITHM_ID.to_owned(),
        kdf_memory_kib: DEFAULT_KDF_MEMORY_KIB,
        kdf_iterations: DEFAULT_KDF_ITERATIONS,
        kdf_parallelism: DEFAULT_KDF_PARALLELISM,
        cipher: CIPHER_ALGORITHM_ID.to_owned(),
        salt_b64: BASE64_STANDARD.encode(salt),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    };

    let encoded = serde_json::to_string(&envelope)?;
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(encoded)
}

/// Unseals an `Argon2id` + `XChaCha20Poly1305` vault envelope produced by [`seal_vault_payload`],
/// verifying the domain-separated AAD bound to `record_aad_context` and returning a zero-on-drop
/// [`ZeroizingVaultPayload`].
pub fn unseal_vault_payload(
    encoded: &str,
    master_secret: &str,
    record_aad_context: &str,
) -> Result<ZeroizingVaultPayload, MigrationError> {
    if master_secret.is_empty() {
        return Err(MigrationError::Decryption(
            "vault master secret must not be empty".to_owned(),
        ));
    }
    if record_aad_context.trim().is_empty() {
        return Err(MigrationError::Decryption(
            "vault record AAD context must not be empty".to_owned(),
        ));
    }
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let envelope: EncryptedPortableBundle = serde_json::from_str(encoded)
        .map_err(|_| MigrationError::Decryption("malformed encrypted vault envelope".to_owned()))?;

    if envelope.version != ENCRYPTED_BUNDLE_VERSION {
        return Err(MigrationError::Decryption(format!(
            "unsupported encrypted vault version: {}",
            envelope.version
        )));
    }
    if envelope.kdf != KDF_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported KDF algorithm in encrypted vault".to_owned(),
        ));
    }
    if envelope.cipher != CIPHER_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            "unsupported cipher algorithm in encrypted vault".to_owned(),
        ));
    }
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&envelope.kdf_memory_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf_iterations)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&envelope.kdf_parallelism)
    {
        return Err(MigrationError::Decryption(
            "encrypted vault KDF parameters are outside allowed safety bounds".to_owned(),
        ));
    }

    let salt = BASE64_STANDARD
        .decode(&envelope.salt_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 salt in vault".to_owned()))?;
    if salt.len() != ENCRYPTED_BUNDLE_SALT_LEN {
        return Err(MigrationError::Decryption(
            "unexpected salt length in encrypted vault".to_owned(),
        ));
    }

    let nonce_vec = BASE64_STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 nonce in vault".to_owned()))?;
    let nonce_bytes: [u8; ENCRYPTED_BUNDLE_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        MigrationError::Decryption("unexpected nonce length in encrypted vault".to_owned())
    })?;

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| MigrationError::Decryption("invalid Base64 ciphertext in vault".to_owned()))?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(MigrationError::Decryption(
            "vault ciphertext is shorter than required authentication tag".to_owned(),
        ));
    }

    let key = derive_key(
        master_secret,
        &salt,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_vault_aad(
        envelope.version,
        &envelope.kdf,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
        &envelope.cipher,
        record_aad_context,
    );

    let mut plaintext = ZeroizingBytes(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                MigrationError::Decryption(
                    "vault authentication failed: wrong master secret, mismatched record key, or tampered ciphertext".to_owned(),
                )
            })?,
    );

    std::str::from_utf8(&plaintext.0).map_err(|_| {
        MigrationError::Decryption("decrypted vault payload is not valid UTF-8".to_owned())
    })?;
    let text = String::from_utf8(std::mem::take(&mut plaintext.0)).map_err(|err| {
        let mut raw = err.into_bytes();
        raw.zeroize();
        MigrationError::Decryption("decrypted vault payload is not valid UTF-8".to_owned())
    })?;
    Ok(ZeroizingVaultPayload(text))
}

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
