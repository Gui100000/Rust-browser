//! Desktop OS keyring implementation of [`ApiKeyVault`].
//!
//! Compiled only when the opt-in `desktop-keyring` Cargo feature is enabled.
//! Stores BYOK API keys directly in the platform credential store (never in
//! plaintext files or `redb` tables):
//!
//! - **Linux**: Primary Pure-Rust `keyring` (`zbus-secret-service-keyring-store`
//!   with `crypto-rust`), automatically falling back to `oo7` (XDG Secret Portal
//!   with `native_crypto`) when Secret Service is unavailable.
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
    /// Primary platform keyring (`keyring` v4: ZBus Secret Service / Keychain / Credential Manager).
    SystemKeyring,
    /// Linux XDG Secret Portal fallback (`oo7` with Pure-Rust `native_crypto`).
    LinuxSecretPortal,
    /// Custom injected backend (used for deterministic testing without a live OS daemon).
    Custom,
}

#[derive(Debug)]
enum KeyringBackendError {
    Unavailable(String),
    Other(String),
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

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct SystemKeyringBackend;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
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

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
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
            let attrs = [("service", service), ("account", account)];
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
            let attrs = [("service", service), ("account", account)];
            let items = keyring
                .search_items(&attrs)
                .await
                .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
            let Some(item) = items.into_iter().next() else {
                return Ok(None);
            };
            let secret = item
                .secret()
                .await
                .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
            let text = std::str::from_utf8(secret.as_bytes())
                .map(str::to_owned)
                .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
            Ok(Some(text))
        })
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError> {
        futures_lite::future::block_on(async {
            let keyring = oo7::Keyring::new()
                .await
                .map_err(|err| KeyringBackendError::Unavailable(err.to_string()))?;
            let attrs = [("service", service), ("account", account)];
            let existing = keyring
                .search_items(&attrs)
                .await
                .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
            if existing.is_empty() {
                return Ok(false);
            }
            keyring
                .delete(&attrs)
                .await
                .map_err(|err| KeyringBackendError::Other(err.to_string()))?;
            Ok(true)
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
        ) = (
            Box::new(SystemKeyringBackend),
            Some(Box::new(Oo7PortalBackend)),
        );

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
        ) = (
            Box::new(SystemKeyringBackend),
            Some(Box::new(Oo7PortalBackend)),
        );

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

    /// Returns whether a fallback backend (such as Linux `oo7` Secret Portal) is configured.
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
                            "OS keyring {op_name} failed on primary ({primary_err}) and fallback ({fallback_err:?})"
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
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::taint::{DefaultTaintFirewall, TrustLevel};
    use crate::vault::{TaintGuardedVault, VaultAccessOutcome};

    struct UnavailableBackend;

    impl KeyringStoreBackend for UnavailableBackend {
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
                "D-Bus Secret Service daemon unavailable".to_owned(),
            ))
        }

        fn get_secret(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Option<String>, KeyringBackendError> {
            Err(KeyringBackendError::Unavailable(
                "D-Bus Secret Service daemon unavailable".to_owned(),
            ))
        }

        fn delete_secret(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<bool, KeyringBackendError> {
            Err(KeyringBackendError::Unavailable(
                "D-Bus Secret Service daemon unavailable".to_owned(),
            ))
        }
    }

    #[derive(Clone, Default)]
    struct MockPortalBackend {
        entries: Arc<RwLock<BTreeMap<(String, String), String>>>,
    }

    impl KeyringStoreBackend for MockPortalBackend {
        fn kind(&self) -> OsKeyringBackendKind {
            OsKeyringBackendKind::LinuxSecretPortal
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &str,
        ) -> Result<(), KeyringBackendError> {
            let mut guard = self
                .entries
                .write()
                .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
            guard.insert((service.to_owned(), account.to_owned()), secret.to_owned());
            Ok(())
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<String>, KeyringBackendError> {
            let guard = self
                .entries
                .read()
                .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
            Ok(guard
                .get(&(service.to_owned(), account.to_owned()))
                .cloned())
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError> {
            let mut guard = self
                .entries
                .write()
                .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
            Ok(guard
                .remove(&(service.to_owned(), account.to_owned()))
                .is_some())
        }
    }

    #[test]
    fn os_keyring_vault_falls_back_to_portal_and_supports_full_crud() {
        let portal = MockPortalBackend::default();
        let vault = OsKeyringVault::with_backends(
            "test-browser-service",
            Box::new(UnavailableBackend),
            Some(Box::new(portal)),
        );
        assert!(vault.has_fallback());
        assert_eq!(vault.service_name(), "test-browser-service");

        let handle = VaultKeyHandle::new("byok:anthropic:prod").expect("valid handle");
        assert!(!vault.contains_key(&handle).expect("contains false"));

        vault
            .store_key(
                &handle,
                SecretApiKey::new("sk-ant-test-12345").expect("valid key"),
            )
            .expect("store via fallback succeeds");
        assert!(vault.contains_key(&handle).expect("contains true"));

        let fetched = vault
            .get_key(&handle)
            .expect("get succeeds")
            .expect("secret present");
        assert_eq!(fetched.expose_secret(), "sk-ant-test-12345");
        assert_eq!(format!("{fetched:?}"), "SecretApiKey(\"[REDACTED]\")");

        assert!(vault.delete_key(&handle).expect("delete succeeds"));
        assert!(!vault.delete_key(&handle).expect("second delete is false"));
        assert!(
            !vault
                .contains_key(&handle)
                .expect("contains false after delete")
        );
    }

    #[test]
    fn os_keyring_vault_under_taint_guarded_vault_fails_closed_on_untrusted_web_content() {
        let portal = MockPortalBackend::default();
        let vault = OsKeyringVault::with_backends(
            DEFAULT_KEYRING_SERVICE,
            Box::new(UnavailableBackend),
            Some(Box::new(portal)),
        );
        let guarded = TaintGuardedVault::new(vault, DefaultTaintFirewall::new(false));
        let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");

        let user_store = guarded
            .store_key(
                TrustLevel::UserDirect,
                &handle,
                SecretApiKey::new("sk-live-user-key").expect("valid key"),
            )
            .expect("user direct store allowed");
        assert_eq!(user_store, VaultAccessOutcome::Allowed(()));

        // Untrusted web content MUST be denied fail-closed even when strict = false.
        let untrusted_get = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
        assert!(matches!(untrusted_get, Err(CoreError::TaintBlocked(_))));

        let untrusted_delete = guarded.delete_key(TrustLevel::UntrustedWebContent, &handle);
        assert!(matches!(untrusted_delete, Err(CoreError::TaintBlocked(_))));

        // UserDirect retrieval succeeds.
        let user_get = guarded
            .get_key(TrustLevel::UserDirect, &handle)
            .expect("user direct get succeeds");
        match user_get {
            VaultAccessOutcome::Allowed(Some(secret)) => {
                assert_eq!(secret.expose_secret(), "sk-live-user-key");
            }
            other => panic!("expected Allowed(Some(secret)), got {other:?}"),
        }
    }

    #[test]
    fn os_keyring_vault_rejects_empty_service_name() {
        assert!(matches!(
            OsKeyringVault::new("   "),
            Err(CoreError::ConfigError(_))
        ));
        let default_vault = OsKeyringVault::with_default_service();
        assert_eq!(default_vault.service_name(), DEFAULT_KEYRING_SERVICE);
        #[cfg(target_os = "linux")]
        assert!(default_vault.has_fallback());
    }
}
