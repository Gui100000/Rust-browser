use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use super::models::VaultKeyHandle;
use super::secret::{SecretApiKey, zeroize_slice};
use crate::error::CoreError;

/// Platform-agnostic interface for storing, retrieving, and deleting BYOK API keys by opaque
/// [`VaultKeyHandle`].
///
/// Desktop hosts may implement this trait on top of OS keyrings, mobile hosts may inject
/// Android Keystore / iOS Keychain bridges, and tests or headless runtimes can use
/// [`ZeroizingMemoryVault`].
pub trait ApiKeyVault: Send + Sync {
    /// Stores or replaces `secret` under `handle`.
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError>;

    /// Retrieves the secret stored under `handle`, or `Ok(None)` if absent.
    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError>;

    /// Deletes the secret stored under `handle`, returning `Ok(true)` if an entry was removed.
    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError>;

    /// Returns `Ok(true)` if a secret is currently stored under `handle` without exposing it.
    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError>;
}

/// Private zero-on-drop byte buffer stored inside [`ZeroizingMemoryVault`].
struct StoredSecret {
    bytes: Vec<u8>,
}

impl StoredSecret {
    fn from_secret(secret: &SecretApiKey) -> Self {
        Self {
            bytes: secret.bytes.clone(),
        }
    }

    fn to_secret(&self) -> SecretApiKey {
        SecretApiKey::from_validated_utf8_bytes(self.bytes.clone())
    }
}

impl Drop for StoredSecret {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

/// Thread-safe, zero-on-drop in-memory [`ApiKeyVault`] for deterministic testing and
/// headless/mobile dependency injection.
///
/// All stored secret buffers are wiped in-place with zeros whenever entries are overwritten,
/// deleted, cleared, or when the vault is dropped.
///
/// # Examples
///
/// ```
/// use browser_core::{ApiKeyVault, SecretApiKey, VaultKeyHandle, ZeroizingMemoryVault};
///
/// let vault = ZeroizingMemoryVault::new();
/// let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");
///
/// vault
///     .store_key(&handle, SecretApiKey::new("sk-test-secret").expect("valid key"))
///     .expect("store succeeds");
/// assert!(vault.contains_key(&handle).expect("contains succeeds"));
///
/// let fetched = vault
///     .get_key(&handle)
///     .expect("get succeeds")
///     .expect("key exists");
/// assert_eq!(fetched.expose_secret(), "sk-test-secret");
///
/// assert!(vault.delete_key(&handle).expect("delete succeeds"));
/// assert!(!vault.contains_key(&handle).expect("contains succeeds"));
/// ```
#[derive(Default)]
pub struct ZeroizingMemoryVault {
    entries: RwLock<BTreeMap<VaultKeyHandle, StoredSecret>>,
}

impl ZeroizingMemoryVault {
    /// Creates an empty [`ZeroizingMemoryVault`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of keys currently stored in the vault.
    pub fn len(&self) -> Result<usize, CoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        Ok(guard.len())
    }

    /// Returns `true` if no keys are stored in the vault.
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        Ok(self.len()? == 0)
    }

    /// Removes and wipes all stored keys from the vault.
    pub fn clear(&self) -> Result<(), CoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        guard.clear();
        Ok(())
    }
}

impl fmt::Debug for ZeroizingMemoryVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map(|g| g.len()).ok();
        f.debug_struct("ZeroizingMemoryVault")
            .field("stored_keys", &count)
            .finish()
    }
}

impl ApiKeyVault for ZeroizingMemoryVault {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        let stored = StoredSecret::from_secret(&secret);
        // Any previously stored secret under `handle` is returned and immediately dropped/wiped.
        let _previous = guard.insert(handle.clone(), stored);
        drop(secret);
        Ok(())
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        Ok(guard.get(handle).map(StoredSecret::to_secret))
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        Ok(guard.remove(handle).is_some())
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| CoreError::ConfigError("memory vault lock poisoned".to_owned()))?;
        Ok(guard.contains_key(handle))
    }
}
