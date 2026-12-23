//! Zeroizing secret containers and ephemeral credential providers for live translation APIs.

use std::fmt;

use crate::backend::WebEngineError;

/// Pure-Rust zeroizing secret byte container (`#![forbid(unsafe_code)]`).
///
/// Overwrites all owned secret bytes with `0u8` on [`Drop`] (prevented from dead-store
/// elimination via [`std::hint::black_box`]) and always redacts its [`fmt::Debug`] output.
pub struct ZeroizingSecret {
    bytes: Vec<u8>,
}

impl ZeroizingSecret {
    /// Wraps an owned UTF-8 secret string; its underlying bytes are zeroized on drop.
    #[must_use]
    pub fn new(secret: String) -> Self {
        Self {
            bytes: secret.into_bytes(),
        }
    }

    /// Borrows the secret as a UTF-8 string slice for immediate scoped use.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([REDACTED])")
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(bytes);
}

pub(super) fn zeroize_string(s: String) {
    let mut bytes = s.into_bytes();
    zeroize_bytes(&mut bytes);
}

/// Scoped, zeroizing credential provider callback trait for live HTTP/LLM translation providers.
///
/// Decouples `crates/web-engine` from any external vault crate (zero dependency on `browser-core`)
/// while allowing callers to inject `Authorization` / `x-api-key` headers on demand without
/// retaining plaintext credentials in provider structs or logs.
pub trait TranslationCredentialProvider: Send + Sync {
    /// Invokes `apply_header(header_name, header_value)` with the ephemeral authentication header.
    ///
    /// Implementations should zeroize any temporary secret buffers immediately after `apply_header`
    /// returns.
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError>;
}

type CredentialFactoryFn =
    dyn Fn() -> Result<(String, ZeroizingSecret), WebEngineError> + Send + Sync;

/// Callback-based [`TranslationCredentialProvider`] that fetches ephemeral credentials on demand
/// (e.g., from an OS keyring or encrypted vault) and zeroizes the [`ZeroizingSecret`] immediately
/// after each request header is constructed.
pub struct CallbackCredentialProvider {
    factory: Box<CredentialFactoryFn>,
}

impl CallbackCredentialProvider {
    /// Creates a [`CallbackCredentialProvider`] from a `Send + Sync` closure returning
    /// `(header_name, ZeroizingSecret)`.
    #[must_use]
    pub fn new<F>(factory: F) -> Self
    where
        F: Fn() -> Result<(String, ZeroizingSecret), WebEngineError> + Send + Sync + 'static,
    {
        Self {
            factory: Box::new(factory),
        }
    }
}

impl fmt::Debug for CallbackCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackCredentialProvider([REDACTED])")
    }
}

impl TranslationCredentialProvider for CallbackCredentialProvider {
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError> {
        let (header_name, secret) = (self.factory)()?;
        if !header_name.is_empty() && !secret.is_empty() {
            apply_header(&header_name, secret.as_str());
        }
        // `secret` is dropped and zeroized here.
        Ok(())
    }
}

/// Self-zeroizing static header credential (redacted [`fmt::Debug`], zeroed on [`Drop`]).
pub struct ZeroizingHeaderCredential {
    header_name: String,
    header_value: ZeroizingSecret,
}

impl ZeroizingHeaderCredential {
    /// Creates an `Authorization: Bearer <token>` credential.
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        let mut raw = token.into();
        let value = format!("Bearer {raw}");
        zeroize_string(std::mem::take(&mut raw));
        Self {
            header_name: "Authorization".to_owned(),
            header_value: ZeroizingSecret::new(value),
        }
    }

    /// Creates a custom API key header credential (e.g. `("x-api-key", key)` or
    /// `("Authorization", "DeepL-Auth-Key ...")`).
    #[must_use]
    pub fn header(header_name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            header_name: header_name.into(),
            header_value: ZeroizingSecret::new(value.into()),
        }
    }
}

impl fmt::Debug for ZeroizingHeaderCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingHeaderCredential")
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
            .finish()
    }
}

impl TranslationCredentialProvider for ZeroizingHeaderCredential {
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError> {
        if !self.header_name.is_empty() && !self.header_value.is_empty() {
            apply_header(&self.header_name, self.header_value.as_str());
        }
        Ok(())
    }
}
