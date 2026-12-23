use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

use super::super::ENCRYPTED_BUNDLE_VERSION;
use super::super::types::{EncryptedPortableBundle, MigrationError};
use super::kdf::{
    AEAD_TAG_LEN, CIPHER_ALGORITHM_ID, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB,
    DEFAULT_KDF_PARALLELISM, ENCRYPTED_BUNDLE_NONCE_LEN, ENCRYPTED_BUNDLE_SALT_LEN,
    KDF_ALGORITHM_ID, MAX_KDF_ITERATIONS, MAX_KDF_MEMORY_KIB, MAX_KDF_PARALLELISM,
    MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB, MIN_KDF_PARALLELISM, ZeroizingBytes, derive_key,
    random_nonce, random_salt,
};

#[derive(Clone, Copy)]
pub(super) enum EnvelopeDomain {
    PortableBundle,
    Vault,
}

impl EnvelopeDomain {
    const fn malformed_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "malformed encrypted portable bundle envelope",
            Self::Vault => "malformed encrypted vault envelope",
        }
    }

    fn unsupported_version_err(self, version: u32) -> String {
        match self {
            Self::PortableBundle => format!("unsupported encrypted bundle version: {version}"),
            Self::Vault => format!("unsupported encrypted vault version: {version}"),
        }
    }

    const fn unsupported_kdf_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "unsupported KDF algorithm in encrypted bundle",
            Self::Vault => "unsupported KDF algorithm in encrypted vault",
        }
    }

    const fn unsupported_cipher_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "unsupported cipher algorithm in encrypted bundle",
            Self::Vault => "unsupported cipher algorithm in encrypted vault",
        }
    }

    const fn kdf_bounds_err(self) -> &'static str {
        match self {
            Self::PortableBundle => {
                "encrypted bundle KDF parameters are outside allowed safety bounds"
            }
            Self::Vault => "encrypted vault KDF parameters are outside allowed safety bounds",
        }
    }

    const fn invalid_salt_b64_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "invalid Base64 salt in envelope",
            Self::Vault => "invalid Base64 salt in vault",
        }
    }

    const fn unexpected_salt_len_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "unexpected salt length in encrypted bundle",
            Self::Vault => "unexpected salt length in encrypted vault",
        }
    }

    const fn invalid_nonce_b64_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "invalid Base64 nonce in envelope",
            Self::Vault => "invalid Base64 nonce in vault",
        }
    }

    const fn unexpected_nonce_len_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "unexpected nonce length in encrypted bundle",
            Self::Vault => "unexpected nonce length in encrypted vault",
        }
    }

    const fn invalid_ciphertext_b64_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "invalid Base64 ciphertext in envelope",
            Self::Vault => "invalid Base64 ciphertext in vault",
        }
    }

    const fn short_ciphertext_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "ciphertext is shorter than required authentication tag",
            Self::Vault => "vault ciphertext is shorter than required authentication tag",
        }
    }

    const fn encrypt_err(self) -> &'static str {
        match self {
            Self::PortableBundle => "authenticated encryption failed",
            Self::Vault => "vault authenticated encryption failed",
        }
    }

    const fn auth_failed_err(self) -> &'static str {
        match self {
            Self::PortableBundle => {
                "authentication failed: wrong passphrase or tampered ciphertext"
            }
            Self::Vault => {
                "vault authentication failed: wrong master secret, mismatched record key, or tampered ciphertext"
            }
        }
    }
}

pub(super) struct DecodedEnvelope {
    pub(super) header: EncryptedPortableBundle,
    pub(super) salt: Vec<u8>,
    pub(super) nonce: [u8; ENCRYPTED_BUNDLE_NONCE_LEN],
    pub(super) ciphertext: Vec<u8>,
}

pub(super) fn build_envelope_aad(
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

pub(super) fn build_vault_aad(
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

pub(super) fn encoded_ciphertext_b64_len(plaintext_len: usize) -> usize {
    plaintext_len
        .saturating_add(AEAD_TAG_LEN)
        .div_ceil(3)
        .saturating_mul(4)
}

pub(super) fn parse_and_validate_envelope(
    encoded: &str,
    domain: EnvelopeDomain,
) -> Result<DecodedEnvelope, MigrationError> {
    let envelope: EncryptedPortableBundle = serde_json::from_str(encoded)
        .map_err(|_| MigrationError::Decryption(domain.malformed_err().to_owned()))?;

    if envelope.version != ENCRYPTED_BUNDLE_VERSION {
        return Err(MigrationError::Decryption(
            domain.unsupported_version_err(envelope.version),
        ));
    }
    if envelope.kdf != KDF_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            domain.unsupported_kdf_err().to_owned(),
        ));
    }
    if envelope.cipher != CIPHER_ALGORITHM_ID {
        return Err(MigrationError::Decryption(
            domain.unsupported_cipher_err().to_owned(),
        ));
    }
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&envelope.kdf_memory_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf_iterations)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&envelope.kdf_parallelism)
    {
        return Err(MigrationError::Decryption(
            domain.kdf_bounds_err().to_owned(),
        ));
    }

    let salt = BASE64_STANDARD
        .decode(&envelope.salt_b64)
        .map_err(|_| MigrationError::Decryption(domain.invalid_salt_b64_err().to_owned()))?;
    if salt.len() != ENCRYPTED_BUNDLE_SALT_LEN {
        return Err(MigrationError::Decryption(
            domain.unexpected_salt_len_err().to_owned(),
        ));
    }

    let nonce_vec = BASE64_STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|_| MigrationError::Decryption(domain.invalid_nonce_b64_err().to_owned()))?;
    let nonce: [u8; ENCRYPTED_BUNDLE_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| MigrationError::Decryption(domain.unexpected_nonce_len_err().to_owned()))?;

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| MigrationError::Decryption(domain.invalid_ciphertext_b64_err().to_owned()))?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(MigrationError::Decryption(
            domain.short_ciphertext_err().to_owned(),
        ));
    }

    Ok(DecodedEnvelope {
        header: envelope,
        salt,
        nonce,
        ciphertext,
    })
}

pub(super) fn seal_aead_envelope(
    plaintext: &[u8],
    secret: &str,
    aad: &str,
    domain: EnvelopeDomain,
) -> Result<EncryptedPortableBundle, MigrationError> {
    let salt = random_salt()?;
    let nonce_bytes = random_nonce()?;

    let key = derive_key(
        secret,
        &salt,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| MigrationError::Decryption(domain.encrypt_err().to_owned()))?;

    Ok(EncryptedPortableBundle {
        version: ENCRYPTED_BUNDLE_VERSION,
        kdf: KDF_ALGORITHM_ID.to_owned(),
        kdf_memory_kib: DEFAULT_KDF_MEMORY_KIB,
        kdf_iterations: DEFAULT_KDF_ITERATIONS,
        kdf_parallelism: DEFAULT_KDF_PARALLELISM,
        cipher: CIPHER_ALGORITHM_ID.to_owned(),
        salt_b64: BASE64_STANDARD.encode(salt),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    })
}

pub(super) fn open_aead_envelope(
    decoded: &DecodedEnvelope,
    secret: &str,
    aad: &str,
    domain: EnvelopeDomain,
) -> Result<ZeroizingBytes, MigrationError> {
    let key = derive_key(
        secret,
        &decoded.salt,
        decoded.header.kdf_memory_kib,
        decoded.header.kdf_iterations,
        decoded.header.kdf_parallelism,
    )?;
    let cipher = XChaCha20Poly1305::new(&key.0.into());
    let nonce = XNonce::from(decoded.nonce);

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: decoded.ciphertext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| MigrationError::Decryption(domain.auth_failed_err().to_owned()))?;

    Ok(ZeroizingBytes(plaintext))
}
