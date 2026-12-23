use super::super::types::MigrationError;
use super::super::{ENCRYPTED_BUNDLE_VERSION, MAX_PORTABLE_BUNDLE_BYTES};
use super::envelope::{
    EnvelopeDomain, build_envelope_aad, open_aead_envelope, parse_and_validate_envelope,
    seal_aead_envelope,
};
use super::kdf::{
    AEAD_TAG_LEN, CIPHER_ALGORITHM_ID, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB,
    DEFAULT_KDF_PARALLELISM, KDF_ALGORITHM_ID, ZeroizingBytes, ZeroizingString,
};

pub(in crate::portable) fn encrypt_plaintext_json(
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

    let aad = build_envelope_aad(
        ENCRYPTED_BUNDLE_VERSION,
        KDF_ALGORITHM_ID,
        DEFAULT_KDF_MEMORY_KIB,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_PARALLELISM,
        CIPHER_ALGORITHM_ID,
    );
    let envelope = seal_aead_envelope(
        plaintext_json.0.as_bytes(),
        passphrase,
        &aad,
        EnvelopeDomain::PortableBundle,
    )?;

    let encoded = serde_json::to_string_pretty(&envelope)?;
    if encoded.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(encoded)
}

pub(in crate::portable) fn decrypt_envelope_to_json(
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

    let decoded = parse_and_validate_envelope(encoded, EnvelopeDomain::PortableBundle)?;
    if decoded.ciphertext.len().saturating_sub(AEAD_TAG_LEN) > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: decoded.ciphertext.len().saturating_sub(AEAD_TAG_LEN),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let aad = build_envelope_aad(
        decoded.header.version,
        &decoded.header.kdf,
        decoded.header.kdf_memory_kib,
        decoded.header.kdf_iterations,
        decoded.header.kdf_parallelism,
        &decoded.header.cipher,
    );
    let plaintext = open_aead_envelope(&decoded, passphrase, &aad, EnvelopeDomain::PortableBundle)?;

    if plaintext.0.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: plaintext.0.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    Ok(plaintext)
}
