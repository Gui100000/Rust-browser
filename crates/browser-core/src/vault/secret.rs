use std::fmt;

use crate::error::CoreError;

/// Overwrites all bytes in `buf` with zeros in safe Pure Rust using `black_box` to inhibit
/// dead-store elimination.
pub(super) fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// In-memory wrapper for a raw BYOK API key with redacted `Debug` output and zero-on-drop wiping.
///
/// [`SecretApiKey`] intentionally does **not** implement `Serialize`, `Deserialize`, `Clone`, or
/// `Display` to prevent accidental serialization into config/log artifacts or uncontrolled copies
/// in memory.
///
/// # Compile-time safety guarantees
///
/// `SecretApiKey` cannot be serialized with `serde`:
///
/// ```compile_fail
/// use browser_core::SecretApiKey;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretApiKey>();
/// ```
///
/// `SecretApiKey` cannot be cloned:
///
/// ```compile_fail
/// use browser_core::SecretApiKey;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SecretApiKey>();
/// ```
///
/// # Examples
///
/// ```
/// use browser_core::SecretApiKey;
///
/// let secret = SecretApiKey::new("sk-live-example-1234").expect("non-empty key");
/// assert_eq!(format!("{secret:?}"), "SecretApiKey(\"[REDACTED]\")");
/// assert_eq!(secret.expose_secret(), "sk-live-example-1234");
/// assert_eq!(secret.len(), 20);
/// assert!(!secret.is_empty());
/// ```
pub struct SecretApiKey {
    pub(super) bytes: Vec<u8>,
}

impl SecretApiKey {
    /// Wraps a non-empty, non-whitespace-only API key string.
    ///
    /// Rejects empty or whitespace-only inputs without echoing the input in the error message.
    pub fn new(secret: impl Into<String>) -> Result<Self, CoreError> {
        let raw = secret.into();
        if raw.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "API key secret must not be empty or whitespace-only".to_owned(),
            ));
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    /// Constructs a [`SecretApiKey`] from already-validated UTF-8 bytes inside the vault module.
    pub(super) fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Temporarily exposes the underlying secret as a string slice for an immediate outbound
    /// authentication header or signing call.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns the byte length of the wrapped secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the wrapped secret has zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretApiKey(\"[REDACTED]\")")
    }
}

impl Drop for SecretApiKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}
