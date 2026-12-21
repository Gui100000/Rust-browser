//! Desktop OS keyring implementation of [`ApiKeyVault`].
//!
//! Compiled only when the opt-in `desktop-keyring` Cargo feature is enabled.
//! Stores BYOK API keys directly in the platform credential store (never in
//! plaintext files or `redb` tables):
//!
//! - **Linux**: Pure-Rust `oo7` (`native_crypto` over `zbus` 6), supporting both
//!   host D-Bus Secret Service and XDG Secret Portal, with legacy read/delete
//!   compatibility for entries stored under the `username` attribute.
//! - **macOS**: Native Keychain Services via `keyring`.
//! - **Windows**: Windows Credential Manager via `keyring`.

use std::fmt;

use crate::error::CoreError;
use crate::vault::{ApiKeyVault, SecretApiKey, VaultKeyHandle};

/// Default OS keyring service identifier for BYOK API keys.
pub const DEFAULT_KEYRING_SERVICE: &str = "pure-rust-ai-hybrid-browser";

/// Identifies which OS keyring backend handled an [`OsKeyringVault`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsKeyringBackendKind {
    /// Platform keyring (`keyring` v4: macOS Keychain / Windows Credential Manager).
    SystemKeyring,
    /// Linux Pure-Rust Secret Service & XDG Secret Portal backend (`oo7` with `native_crypto`).
    LinuxSecretPortal,
    /// Custom injected backend (used for deterministic testing without a live OS daemon).
    Custom,
}

#[derive(Debug)]
enum KeyringBackendError {
    Unavailable(String),
    Other(String),
}

impl fmt::Display for KeyringBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

trait KeyringStoreBackend: Send + Sync {
    fn kind(&self) -> OsKeyringBackendKind;
    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &str,
    ) -> Result<(), KeyringBackendError>;
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, KeyringBackendError>;
    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError>;
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
struct SystemKeyringBackend;

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl SystemKeyringBackend {
    fn map_err(err: keyring::Error) -> KeyringBackendError {
        match err {
            keyring::Error::NoDefaultStore
            | keyring::Error::PlatformFailure(_)
            | keyring::Error::NoStorageAccess(_) => {
                KeyringBackendError::Unavailable(err.to_string())
            }
            other => KeyringBackendError::Other(other.to_string()),
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl KeyringStoreBackend for SystemKeyringBackend {
    fn kind(&self) -> OsKeyringBackendKind {
        OsKeyringBackendKind::SystemKeyring
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &str,
    ) -> Result<(), KeyringBackendError> {
        let entry = keyring::Entry::new(service, account).map_err(Self::map_err)?;
        entry.set_password(secret).map_err(Self::map_err)
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, KeyringBackendError> {
        let entry = keyring::Entry::new(service, account).map_err(Self::map_err)?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(Self::map_err(err)),
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError> {
        let entry = keyring::Entry::new(service, account).map_err(Self::map_err)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(err) => Err(Self::map_err(err)),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
const OO7_PRIMARY_ACCOUNT_ATTR: &str = "account";

#[cfg(any(target_os = "linux", test))]
const OO7_LEGACY_USERNAME_ATTR: &str = "username";

#[cfg(any(target_os = "linux", test))]
fn oo7_search_attr_sets<'a>(service: &'a str, account: &'a str) -> [[(&'a str, &'a str); 2]; 2] {
    [
        [("service", service), (OO7_PRIMARY_ACCOUNT_ATTR, account)],
        [("service", service), (OO7_LEGACY_USERNAME_ATTR, account)],
    ]
}

#[cfg(target_os = "linux")]
struct Oo7PortalBackend;

#[cfg(target_os = "linux")]
impl KeyringStoreBackend for Oo7PortalBackend {
    fn kind(&self) -> OsKeyringBackendKind {
        OsKeyringBackendKind::LinuxSecretPortal
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &str,
    ) -> Result<(), KeyringBackendError> {
        futures_lite::future::block_on(async {
            let keyring = oo7::Keyring::new()
                .await
                .map_err(|err| KeyringBackendError::Unavailable(err.to_string()))?;
            let attrs = [("service", service), (OO7_PRIMARY_ACCOUNT_ATTR, account)];
            let label = format!("{service}:{account}");
            keyring
                .create_item(&label, &attrs, secret.as_bytes(), true)
                .await
                .map_err(|err| KeyringBackendError::Other(err.to_string()))
        })
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, KeyringBackendError> {
        futures_lite::future::block_on(async {
            let keyring = oo7::Keyring::new()
                .await
                .map_err(|err| KeyringBackendError::Unavailable(err.to_string()))?;
            for attrs in oo7_search_attr_sets(service, account) {
                let items = keyring
                    .search_items(&attrs)
                    .await
                    .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
                if let Some(item) = items.into_iter().next() {
                    let secret = item
                        .secret()
                        .await
                        .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
                    let text = std::str::from_utf8(secret.as_bytes())
                        .map(str::to_owned)
                        .map_err(|_| {
                            KeyringBackendError::Other(
                                "Stored credential is not valid UTF-8 text".to_owned(),
                            )
                        })?;
                    return Ok(Some(text));
                }
            }
            Ok(None)
        })
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError> {
        futures_lite::future::block_on(async {
            let keyring = oo7::Keyring::new()
                .await
                .map_err(|err| KeyringBackendError::Unavailable(err.to_string()))?;
            let mut deleted = false;
            for attrs in oo7_search_attr_sets(service, account) {
                let existing = keyring
                    .search_items(&attrs)
                    .await
                    .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
                if !existing.is_empty() {
                    keyring
                        .delete(&attrs)
                        .await
                        .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
                    deleted = true;
                }
            }
            Ok(deleted)
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct UnsupportedPlatformBackend;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl KeyringStoreBackend for UnsupportedPlatformBackend {
    fn kind(&self) -> OsKeyringBackendKind {
        OsKeyringBackendKind::SystemKeyring
    }

    fn set_secret(
        &self,
        _service: &str,
        _account: &str,
        _secret: &str,
    ) -> Result<(), KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "OS keyring is only supported on Linux, macOS, and Windows".to_owned(),
        ))
    }

    fn get_secret(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<String>, KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "OS keyring is only supported on Linux, macOS, and Windows".to_owned(),
        ))
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> Result<bool, KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "OS keyring is only supported on Linux, macOS, and Windows".to_owned(),
        ))
    }
}

/// Desktop OS keyring [`ApiKeyVault`] with zero plaintext API keys on disk.
///
/// Designed to be wrapped in [`crate::TaintGuardedVault`] so untrusted web
/// content can never read, overwrite, or delete OS-stored credentials.
pub struct OsKeyringVault {
    service_name: String,
    primary: Box<dyn KeyringStoreBackend>,
    fallback: Option<Box<dyn KeyringStoreBackend>>,
}

impl fmt::Debug for OsKeyringVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsKeyringVault")
            .field("service_name", &self.service_name)
            .field("primary_backend", &self.primary.kind())
            .field(
                "fallback_backend",
                &self.fallback.as_ref().map(|b| b.kind()),
            )
            .finish()
    }
}

impl OsKeyringVault {
    /// Creates an [`OsKeyringVault`] scoped to `service_name`.
    ///
    /// Rejects empty, whitespace-only, or control-character-bearing service names.
    pub fn new(service_name: impl Into<String>) -> Result<Self, CoreError> {
        let service_name = service_name.into();
        if service_name.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "OS keyring service name must not be empty".to_owned(),
            ));
        }
        if service_name.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "OS keyring service name must not contain control characters".to_owned(),
            ));
        }

        #[cfg(target_os = "linux")]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(Oo7PortalBackend), None);

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(SystemKeyringBackend), None);

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(UnsupportedPlatformBackend), None);

        Ok(Self {
            service_name,
            primary,
            fallback,
        })
    }

    /// Creates an [`OsKeyringVault`] using [`DEFAULT_KEYRING_SERVICE`].
    #[must_use]
    pub fn with_default_service() -> Self {
        #[cfg(target_os = "linux")]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(Oo7PortalBackend), None);

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(SystemKeyringBackend), None);

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let (primary, fallback): (
            Box<dyn KeyringStoreBackend>,
            Option<Box<dyn KeyringStoreBackend>>,
        ) = (Box::new(UnsupportedPlatformBackend), None);

        Self {
            service_name: DEFAULT_KEYRING_SERVICE.to_owned(),
            primary,
            fallback,
        }
    }

    /// Returns the OS keyring service name configured for this vault.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Returns whether a secondary fallback backend is configured.
    #[must_use]
    pub fn has_fallback(&self) -> bool {
        self.fallback.is_some()
    }

    #[cfg(test)]
    fn with_backends(
        service_name: impl Into<String>,
        primary: Box<dyn KeyringStoreBackend>,
        fallback: Option<Box<dyn KeyringStoreBackend>>,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            primary,
            fallback,
        }
    }

    fn execute_with_fallback<T, F>(&self, op_name: &str, f: F) -> Result<T, CoreError>
    where
        F: Fn(&dyn KeyringStoreBackend) -> Result<T, KeyringBackendError>,
    {
        match f(self.primary.as_ref()) {
            Ok(val) => Ok(val),
            Err(KeyringBackendError::Unavailable(primary_err)) => {
                if let Some(fallback) = &self.fallback {
                    f(fallback.as_ref()).map_err(|fallback_err| {
                        CoreError::ConfigError(format!(
                            "OS keyring {op_name} failed on primary ({primary_err}) and fallback ({fallback_err})"
                        ))
                    })
                } else {
                    Err(CoreError::ConfigError(format!(
                        "OS keyring {op_name} unavailable: {primary_err}"
                    )))
                }
            }
            Err(KeyringBackendError::Other(err)) => Err(CoreError::ConfigError(format!(
                "OS keyring {op_name} failed: {err}"
            ))),
        }
    }
}

impl ApiKeyVault for OsKeyringVault {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        let result = self.execute_with_fallback("store_key", |backend| {
            backend.set_secret(&self.service_name, handle.as_str(), secret.expose_secret())
        });
        drop(secret);
        result
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        let maybe_raw = self.execute_with_fallback("get_key", |backend| {
            backend.get_secret(&self.service_name, handle.as_str())
        })?;
        match maybe_raw {
            Some(raw) => Ok(Some(SecretApiKey::new(raw)?)),
            None => Ok(None),
        }
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        self.execute_with_fallback("delete_key", |backend| {
            backend.delete_secret(&self.service_name, handle.as_str())
        })
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        let found = self.get_key(handle)?;
        let present = found.is_some();
        drop(found);
        Ok(present)
    }
}

#[cfg(test)]
#[path = "os_keyring_tests.rs"]
mod tests;
