//! 100% Pure-Rust FIPS 180-4 SHA-256 digest helpers (`#![forbid(unsafe_code)]`)
//! backed by the workspace `sha2` crate.

use sha2::{Digest, Sha256};

/// Computes the 32-byte SHA-256 digest of `data` in 100% Pure Rust.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    out
}
