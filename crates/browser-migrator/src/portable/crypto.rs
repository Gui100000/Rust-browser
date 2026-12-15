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
