use zeroize::Zeroize;

use super::super::types::MigrationError;
use super::super::{ENCRYPTED_BUNDLE_VERSION, MAX_PORTABLE_BUNDLE_BYTES};
use super::envelope::{
    EnvelopeDomain, build_vault_aad, encoded_ciphertext_b64_len, open_aead_envelope,
    parse_and_validate_envelope, seal_aead_envelope,
};
use super::kdf::{
    CIPHER_ALGORITHM_ID, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_PARALLELISM,
    KDF_ALGORITHM_ID, ZeroizingVaultPayload,
};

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
    let estimated_ciphertext_b64_len = encoded_ciphertext_b64_len(plaintext_json.as_str().len());
    if estimated_ciphertext_b64_len > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: estimated_ciphertext_b64_len,
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let aad = build_vault_aad(
        ENCRYPTED_BUNDLE_VERSION,
        KDF_ALGORITHM_ID,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
        CIPHER_ALGORITHM_ID,
        record_aad_context,
    );
    let envelope = seal_aead_envelope(
        plaintext_json.as_str().as_bytes(),
        master_secret,
        &aad,
        EnvelopeDomain::Vault,
    )?;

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

    let decoded = parse_and_validate_envelope(encoded, EnvelopeDomain::Vault)?;
    let aad = build_vault_aad(
        decoded.header.version,
        &decoded.header.kdf,
        decoded.header.kdf_memory_kib,
        decoded.header.kdf_iterations,
        decoded.header.kdf_parallelism,
        &decoded.header.cipher,
        record_aad_context,
    );
    let mut plaintext = open_aead_envelope(&decoded, master_secret, &aad, EnvelopeDomain::Vault)?;

    std::str::from_utf8(&plaintext.0).map_err(|_| {
        MigrationError::Decryption("decrypted vault payload is not valid UTF-8".to_owned())
    })?;
    let text = String::from_utf8(std::mem::take(&mut plaintext.0)).map_err(|err| {
        let mut raw = err.into_bytes();
        raw.zeroize();
        MigrationError::Decryption("decrypted vault payload is not valid UTF-8".to_owned())
    })?;
    Ok(ZeroizingVaultPayload::new(text))
}
