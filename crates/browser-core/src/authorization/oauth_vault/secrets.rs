use std::fmt;

use crate::error::CoreError;

/// Overwrites all bytes in `buf` with zeros in safe Pure Rust using `black_box` to inhibit
/// dead-store elimination.
pub(in crate::authorization) fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Zero-on-drop, redacted in-memory wrapper for an OAuth `client_secret`.
///
/// Intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display` to prevent accidental
/// leakage into configuration files, logs, or uncontrolled memory copies.
///
/// # Compile-time safety guarantees
///
/// ```compile_fail
/// use browser_core::SecretOAuthClientSecret;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretOAuthClientSecret>();
/// ```
///
/// ```compile_fail
/// use browser_core::SecretOAuthClientSecret;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SecretOAuthClientSecret>();
/// ```
pub struct SecretOAuthClientSecret {
    pub(super) bytes: Vec<u8>,
}

impl SecretOAuthClientSecret {
    /// Wraps a non-empty, non-whitespace-only OAuth `client_secret`.
    ///
    /// Rejects empty or whitespace-only inputs without echoing the input in the error message.
    pub fn new(secret: impl Into<String>) -> Result<Self, CoreError> {
        let raw = secret.into();
        if raw.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "OAuth client_secret must not be empty or whitespace-only".to_owned(),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "OAuth client_secret must not contain control characters".to_owned(),
            ));
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    pub(super) fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Temporarily exposes the underlying OAuth `client_secret` for an immediate token exchange.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns the byte length of the wrapped secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the wrapped secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretOAuthClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretOAuthClientSecret(\"[REDACTED]\")")
    }
}

impl Drop for SecretOAuthClientSecret {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

/// Zero-on-drop, redacted in-memory wrapper for a raw authorized HTTP cookie value.
///
/// Intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display` to prevent accidental
/// cookie exfiltration or serialization.
///
/// # Compile-time safety guarantees
///
/// ```compile_fail
/// use browser_core::SecretCookieValue;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretCookieValue>();
/// ```
///
/// ```compile_fail
/// use browser_core::SecretCookieValue;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SecretCookieValue>();
/// ```
pub struct SecretCookieValue {
    pub(super) bytes: Vec<u8>,
}

impl SecretCookieValue {
    /// Wraps a non-empty, non-whitespace-only cookie value free of control characters.
    ///
    /// Rejects empty, whitespace-only, or CR/LF-containing inputs without echoing the input.
    pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
        let raw = value.into();
        if raw.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "cookie value must not be empty or whitespace-only".to_owned(),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "cookie value must not contain control characters".to_owned(),
            ));
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    pub(super) fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Temporarily exposes the underlying cookie value for an immediate outbound request header.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns the byte length of the wrapped cookie value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the wrapped cookie value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretCookieValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretCookieValue(\"[REDACTED]\")")
    }
}

impl Drop for SecretCookieValue {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

/// Private zero-on-drop byte buffer used inside [`super::ZeroizingOAuthCookieVault`].
pub(super) struct StoredSecretBytes {
    bytes: Vec<u8>,
}

impl StoredSecretBytes {
    pub(super) fn from_slice(src: &[u8]) -> Self {
        Self {
            bytes: src.to_vec(),
        }
    }

    pub(super) fn clone_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl Drop for StoredSecretBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}
