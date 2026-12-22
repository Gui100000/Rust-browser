#![forbid(unsafe_code)]
//! Pure-Rust FIPS 180-4 SHA-256 verification for WASI module integrity,
//! delegating hashing to the workspace `sha2` crate via `file-normalizer`.

use browser_core::CoreError;

/// Computes the FIPS 180-4 SHA-256 digest of `data` via `file_normalizer::sha256_bytes`.
#[must_use]
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    file_normalizer::sha256_bytes(data)
}

/// Formats a 32-byte SHA-256 digest as lowercase hexadecimal.
#[cfg(test)]
#[must_use]
pub(crate) fn encode_sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

/// Parses a 64-character hexadecimal SHA-256 string (case-insensitive) into 32 raw bytes.
fn parse_sha256_hex(expected_hex: &str) -> Result<[u8; 32], CoreError> {
    let trimmed = expected_hex.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::ConfigError(
            "WASI module SHA-256 digest must be exactly 64 hexadecimal characters".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| {
            CoreError::ConfigError(
                "WASI module SHA-256 digest contains a non-hexadecimal character".to_owned(),
            )
        })?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| {
            CoreError::ConfigError(
                "WASI module SHA-256 digest contains a non-hexadecimal character".to_owned(),
            )
        })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Verifies `module_bytes` against an optional expected SHA-256 hex digest fail-closed.
///
/// Rejects malformed hex strings and digest mismatches before WebAssembly compilation begins.
pub(crate) fn verify_optional_module_sha256(
    module_bytes: &[u8],
    expected_sha256: Option<&str>,
) -> Result<(), CoreError> {
    let Some(expected_hex) = expected_sha256 else {
        return Ok(());
    };
    let expected = parse_sha256_hex(expected_hex)?;
    let actual = sha256_bytes(module_bytes);

    // Constant-time byte comparison to avoid timing side channels.
    let mut diff = 0u8;
    for (&lhs, &rhs) in actual.iter().zip(expected.iter()) {
        diff |= lhs ^ rhs;
    }
    if diff != 0 {
        return Err(CoreError::ConfigError(
            "WASI module SHA-256 verification failed: module bytes do not match expected digest"
                .to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_standard_vectors() {
        assert_eq!(
            encode_sha256_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_sha256_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            encode_sha256_hex(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn verify_optional_module_sha256_fails_closed_on_malformed_or_mismatch() {
        let wasm = b"\0asm\x01\0\0\0";
        let expected = encode_sha256_hex(&sha256_bytes(wasm));
        assert!(verify_optional_module_sha256(wasm, Some(&expected)).is_ok());
        assert!(verify_optional_module_sha256(wasm, Some(&expected.to_uppercase())).is_ok());
        assert!(verify_optional_module_sha256(wasm, None).is_ok());

        assert!(verify_optional_module_sha256(wasm, Some("not-hex")).is_err());
        assert!(verify_optional_module_sha256(wasm, Some(&"z".repeat(64))).is_err());
        assert!(verify_optional_module_sha256(wasm, Some(&"0".repeat(64))).is_err());
    }
}
