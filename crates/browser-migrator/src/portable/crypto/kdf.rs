use argon2::{Algorithm, Argon2, Params, Version};
use getrandom::SysRng;
use rand_core::TryRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::super::types::MigrationError;

pub(super) const KDF_ALGORITHM_ID: &str = "argon2id";
pub(super) const CIPHER_ALGORITHM_ID: &str = "xchacha20poly1305";
pub(super) const ENCRYPTED_BUNDLE_SALT_LEN: usize = 16;
pub(super) const ENCRYPTED_BUNDLE_NONCE_LEN: usize = 24;
pub(super) const AEAD_TAG_LEN: usize = 16;
pub(super) const DERIVED_KEY_LEN: usize = 32;

// OWASP-aligned Argon2id defaults and import DoS bounds.
pub(super) const DEFAULT_KDF_MEMORY_KIB: u32 = Params::DEFAULT_M_COST;
pub(super) const DEFAULT_KDF_ITERATIONS: u32 = Params::DEFAULT_T_COST;
pub(super) const DEFAULT_KDF_PARALLELISM: u32 = Params::DEFAULT_P_COST;
pub(super) const MIN_KDF_MEMORY_KIB: u32 = 8;
pub(super) const MAX_KDF_MEMORY_KIB: u32 = 262_144;
pub(super) const MIN_KDF_ITERATIONS: u32 = 1;
pub(super) const MAX_KDF_ITERATIONS: u32 = 16;
pub(super) const MIN_KDF_PARALLELISM: u32 = 1;
pub(super) const MAX_KDF_PARALLELISM: u32 = 16;

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct DerivedKey(pub(super) [u8; DERIVED_KEY_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub(in crate::portable) struct ZeroizingString(pub(in crate::portable) String);

#[derive(Zeroize, ZeroizeOnDrop)]
pub(in crate::portable) struct ZeroizingBytes(pub(in crate::portable) Vec<u8>);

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

fn random_u64_bytes() -> Result<[u8; 8], MigrationError> {
    SysRng
        .try_next_u64()
        .map(u64::to_le_bytes)
        .map_err(|_| MigrationError::Decryption("OS random number generator failed".to_owned()))
}

pub(super) fn random_salt() -> Result<[u8; ENCRYPTED_BUNDLE_SALT_LEN], MigrationError> {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = random_u64_bytes()?;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = random_u64_bytes()?;
    Ok([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ])
}

pub(super) fn random_nonce() -> Result<[u8; ENCRYPTED_BUNDLE_NONCE_LEN], MigrationError> {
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

pub(super) fn derive_key(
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
