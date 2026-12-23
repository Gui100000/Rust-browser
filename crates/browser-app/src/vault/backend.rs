//! Concrete [`ApiKeyVault`] backend variants backing [`crate::BrowserApp`]'s fail-closed BYOK vault.

use browser_core::{ApiKeyVault, CoreError, SecretApiKey, VaultKeyHandle, ZeroizingMemoryVault};

#[cfg(doc)]
use crate::BrowserApp;

/// Concrete [`ApiKeyVault`] backing [`BrowserApp`]'s fail-closed BYOK vault.
#[derive(Debug)]
pub enum ByokVaultBackend {
    /// Default in-memory zeroizing vault (available on all targets including `--no-default-features`).
    InMemory(ZeroizingMemoryVault),
    /// Desktop OS keyring vault backed by `keyring` / Linux `oo7` Secret Portal (requires
    /// opt-in `desktop-keyring` feature).
    #[cfg(feature = "desktop-keyring")]
    OsKeyring(browser_core::OsKeyringVault),
}

impl ByokVaultBackend {
    /// Returns `true` when backed by a desktop OS keyring (`browser_core::OsKeyringVault`).
    #[must_use]
    pub const fn is_os_keyring(&self) -> bool {
        match self {
            Self::InMemory(_) => false,
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(_) => true,
        }
    }
}

impl ApiKeyVault for ByokVaultBackend {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        match self {
            Self::InMemory(vault) => vault.store_key(handle, secret),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.store_key(handle, secret),
        }
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        match self {
            Self::InMemory(vault) => vault.get_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.get_key(handle),
        }
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        match self {
            Self::InMemory(vault) => vault.delete_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.delete_key(handle),
        }
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        match self {
            Self::InMemory(vault) => vault.contains_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.contains_key(handle),
        }
    }
}
