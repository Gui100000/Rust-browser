//! Pure-Rust BYOK LLM API key vault abstractions, zero-on-drop secrets, and taint-guarded access.
//!
//! This module defines the cross-device credential vault boundary for `browser-core`:
//!
//! - [`LlmProviderId`], [`VaultKeyHandle`], [`ByokProviderRef`], and [`VaultConfig`] are
//!   TOML/JSON-serializable metadata types that contain **only** opaque handles and validated
//!   HTTPS endpoints — never raw API keys.
//! - [`SecretApiKey`] wraps raw secret bytes with redacted [`fmt::Debug`], zero-on-drop memory
//!   wiping in safe Pure Rust, and intentionally omits `Serialize`, `Deserialize`, `Clone`, and
//!   `Display`.
//! - [`ApiKeyVault`] defines a platform-agnostic storage trait implemented by
//!   [`ZeroizingMemoryVault`] (for deterministic tests and headless/mobile injection) and future
//!   OS-keyring adapters.
//! - [`TaintGuardedVault`] enforces [`TaintFirewall::evaluate`] with
//!   [`ActionSensitivity::CredentialAccess`] before every vault operation, failing closed on
//!   untrusted web content and requiring human approval for external tool output.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::config::validate_safe_url;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TaintDecision, TaintFirewall, TrustLevel};

/// Maximum permitted byte length for an [`LlmProviderId`].
pub const MAX_PROVIDER_ID_LEN: usize = 64;

/// Maximum permitted byte length for a [`VaultKeyHandle`].
pub const MAX_VAULT_KEY_HANDLE_LEN: usize = 128;

/// Overwrites all bytes in `buf` with zeros in safe Pure Rust using `black_box` to inhibit
/// dead-store elimination.
fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Validates that `raw` is a non-empty lowercase ASCII provider slug.
fn validate_provider_id(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_PROVIDER_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "LLM provider ID must be between 1 and {MAX_PROVIDER_ID_LEN} ASCII bytes"
        )));
    }
    let bytes = raw.as_bytes();
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return Err(CoreError::ConfigError(
            "LLM provider ID must start and end with an ASCII lowercase letter or digit".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| is_alnum_lower(b) || b == b'-' || b == b'_')
    {
        return Err(CoreError::ConfigError(
            "LLM provider ID may only contain ASCII lowercase letters, digits, '-' or '_'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that `raw` is a safe, non-empty opaque vault key handle.
fn validate_vault_key_handle(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_VAULT_KEY_HANDLE_LEN {
        return Err(CoreError::ConfigError(format!(
            "vault key handle must be between 1 and {MAX_VAULT_KEY_HANDLE_LEN} ASCII bytes"
        )));
    }
    if raw.contains("..") {
        return Err(CoreError::ConfigError(
            "vault key handle must not contain '..' path traversal sequences".to_owned(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(CoreError::ConfigError(
            "vault key handle may only contain ASCII alphanumerics and '-', '_', '.', ':', '/'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that a BYOK provider endpoint URL passes SSRF validation and uses HTTPS.
fn validate_https_endpoint_url(raw: &str) -> Result<String, CoreError> {
    validate_safe_url(raw)?;
    let trimmed = raw.trim();
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(CoreError::ConfigError(
            "BYOK provider endpoint_url must use the https:// scheme".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validated non-empty lowercase ASCII slug identifying a BYOK LLM provider
/// (for example, `"openai"`, `"anthropic"`, or `"google-gemini"`).
///
/// # Examples
///
/// ```
/// use browser_core::LlmProviderId;
///
/// let id = LlmProviderId::new("anthropic").expect("valid ASCII slug");
/// assert_eq!(id.as_str(), "anthropic");
/// assert!(LlmProviderId::new("Invalid Provider!").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct LlmProviderId(String);

impl LlmProviderId {
    /// Constructs a validated [`LlmProviderId`] from a lowercase ASCII slug.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        validate_provider_id(&value)?;
        Ok(Self(value))
    }

    /// Returns the provider identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the identifier and returns the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl TryFrom<String> for LlmProviderId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl AsRef<str> for LlmProviderId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for LlmProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque handle referencing a secret stored in an [`ApiKeyVault`].
///
/// A [`VaultKeyHandle`] is safe to persist in [`crate::BrowserConfig`] TOML files and portable
/// migration bundles because it never contains raw API key material.
///
/// # Examples
///
/// ```
/// use browser_core::{LlmProviderId, VaultKeyHandle};
///
/// let provider = LlmProviderId::new("openai").expect("valid provider");
/// let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");
/// assert_eq!(handle.as_str(), "byok:openai:default");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct VaultKeyHandle(String);

impl VaultKeyHandle {
    /// Constructs a validated opaque [`VaultKeyHandle`].
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        validate_vault_key_handle(&value)?;
        Ok(Self(value))
    }

    /// Constructs a canonical handle of the form `"byok:<provider>:<slot>"`.
    pub fn for_provider(provider: &LlmProviderId, slot: &str) -> Result<Self, CoreError> {
        if slot.is_empty() {
            return Err(CoreError::ConfigError(
                "vault key handle slot must not be empty".to_owned(),
            ));
        }
        Self::new(format!("byok:{}:{slot}", provider.as_str()))
    }

    /// Returns the opaque handle as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the handle and returns the inner `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl TryFrom<String> for VaultKeyHandle {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl AsRef<str> for VaultKeyHandle {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for VaultKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Non-secret BYOK provider configuration entry stored inside [`VaultConfig`].
///
/// Pairs an [`LlmProviderId`] with an optional validated HTTPS API endpoint URL and an opaque
/// [`VaultKeyHandle`] referencing the secret stored in an [`ApiKeyVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokProviderRef {
    /// Identifier of the BYOK LLM provider (e.g., `"openai"` or `"anthropic"`).
    pub provider: LlmProviderId,
    /// Optional custom HTTPS endpoint URL; validated against SSRF and HTTPS-only policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// Opaque handle referencing the provider's API key in the active [`ApiKeyVault`].
    pub key_handle: VaultKeyHandle,
}

impl ByokProviderRef {
    /// Creates and validates a new [`ByokProviderRef`].
    pub fn new(
        provider: LlmProviderId,
        endpoint_url: Option<String>,
        key_handle: VaultKeyHandle,
    ) -> Result<Self, CoreError> {
        let normalized_endpoint = match endpoint_url {
            Some(url) => Some(validate_https_endpoint_url(&url)?),
            None => None,
        };
        Ok(Self {
            provider,
            endpoint_url: normalized_endpoint,
            key_handle,
        })
    }

    /// Validates this provider reference, including SSRF and HTTPS checks on `endpoint_url`.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_provider_id(self.provider.as_str())?;
        validate_vault_key_handle(self.key_handle.as_str())?;
        if let Some(url) = &self.endpoint_url {
            validate_https_endpoint_url(url)?;
        }
        Ok(())
    }
}

/// Non-secret vault metadata persisted in [`crate::BrowserConfig`].
///
/// Stores only [`ByokProviderRef`] entries containing opaque [`VaultKeyHandle`] values and
/// validated HTTPS endpoints — never raw API keys.
///
/// # Examples
///
/// ```
/// use browser_core::{ByokProviderRef, LlmProviderId, VaultConfig, VaultKeyHandle};
///
/// let provider = LlmProviderId::new("openai").expect("valid provider");
/// let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");
/// let entry = ByokProviderRef::new(
///     provider.clone(),
///     Some("https://api.openai.com/v1".to_owned()),
///     handle.clone(),
/// )
/// .expect("valid BYOK provider ref");
///
/// let cfg = VaultConfig {
///     providers: vec![entry],
/// };
/// cfg.validate().expect("vault config is valid");
/// assert_eq!(cfg.find_by_provider(&provider).map(|p| &p.key_handle), Some(&handle));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultConfig {
    /// Configured BYOK LLM provider references.
    #[serde(default)]
    pub providers: Vec<ByokProviderRef>,
}

impl VaultConfig {
    /// Validates all configured [`ByokProviderRef`] entries.
    pub fn validate(&self) -> Result<(), CoreError> {
        for provider_ref in &self.providers {
            provider_ref.validate()?;
        }
        Ok(())
    }

    /// Returns the first [`ByokProviderRef`] matching `provider`, if any.
    #[must_use]
    pub fn find_by_provider(&self, provider: &LlmProviderId) -> Option<&ByokProviderRef> {
        self.providers
            .iter()
            .find(|entry| &entry.provider == provider)
    }

    /// Returns the first [`ByokProviderRef`] matching `handle`, if any.
    #[must_use]
    pub fn find_by_handle(&self, handle: &VaultKeyHandle) -> Option<&ByokProviderRef> {
        self.providers
            .iter()
            .find(|entry| &entry.key_handle == handle)
    }

    /// Returns `true` if no BYOK provider references are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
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
    bytes: Vec<u8>,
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
    fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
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

/// Fail-closed outcome of a [`TaintGuardedVault`] operation.
///
/// Distinguishes between an allowed vault operation and a paused operation that requires explicit
/// human approval (for example, when triggered by [`TrustLevel::ExternalToolOutput`]). Hard
/// denials (such as [`TrustLevel::UntrustedWebContent`]) are returned as
/// `Err(CoreError::TaintBlocked(_))`.
#[derive(Debug, PartialEq, Eq)]
pub enum VaultAccessOutcome<T> {
    /// The [`TaintFirewall`] allowed credential access and the underlying vault returned `T`.
    Allowed(T),
    /// The [`TaintFirewall`] paused credential access pending explicit human approval.
    ///
    /// The underlying [`ApiKeyVault`] was not touched.
    RequireHumanApproval {
        /// Explanation from the [`TaintFirewall`] for why human approval is required.
        reason: String,
    },
}

impl<T> VaultAccessOutcome<T> {
    /// Returns `true` if the operation was allowed and executed against the underlying vault.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed(_))
    }

    /// Returns `true` if the operation was paused pending explicit human approval.
    #[must_use]
    pub const fn requires_human_approval(&self) -> bool {
        matches!(self, Self::RequireHumanApproval { .. })
    }

    /// Consumes this outcome and returns `Some(value)` if it was [`Self::Allowed`].
    #[must_use]
    pub fn into_allowed(self) -> Option<T> {
        match self {
            Self::Allowed(value) => Some(value),
            Self::RequireHumanApproval { .. } => None,
        }
    }
}

/// Fail-closed [`ApiKeyVault`] wrapper enforcing [`TaintFirewall`] checks before every operation.
///
/// Before delegating to the underlying vault `V`, every method evaluates
/// `firewall.evaluate(trust, ActionSensitivity::CredentialAccess)`:
/// - [`TaintDecision::Deny`] returns `Err(CoreError::TaintBlocked(reason))` without touching `V`.
/// - [`TaintDecision::RequireHumanApproval`] returns
///   `Ok(VaultAccessOutcome::RequireHumanApproval { reason })` without touching `V`.
/// - [`TaintDecision::Allow`] delegates to `V` and wraps the result in
///   `Ok(VaultAccessOutcome::Allowed(result))`.
///
/// # Examples
///
/// ```
/// use browser_core::{
///     CoreError, DefaultTaintFirewall, SecretApiKey, TaintGuardedVault, TrustLevel,
///     VaultAccessOutcome, VaultKeyHandle, ZeroizingMemoryVault,
/// };
///
/// let guarded = TaintGuardedVault::new(
///     ZeroizingMemoryVault::new(),
///     DefaultTaintFirewall::default(),
/// );
/// let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");
///
/// // Direct user action is allowed to store and read credentials.
/// let stored = guarded
///     .store_key(
///         TrustLevel::UserDirect,
///         &handle,
///         SecretApiKey::new("sk-user-key").expect("valid key"),
///     )
///     .expect("store succeeds");
/// assert_eq!(stored, VaultAccessOutcome::Allowed(()));
///
/// // Untrusted web content is unconditionally denied before touching the vault.
/// let denied = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
/// assert!(matches!(denied, Err(CoreError::TaintBlocked(_))));
///
/// // External tool output requires explicit human approval before touching the vault.
/// let pending = guarded
///     .get_key(TrustLevel::ExternalToolOutput, &handle)
///     .expect("fail-closed approval outcome");
/// assert!(pending.requires_human_approval());
/// ```
#[derive(Debug)]
pub struct TaintGuardedVault<V: ApiKeyVault, F: TaintFirewall> {
    vault: V,
    firewall: F,
}

impl<V: ApiKeyVault, F: TaintFirewall> TaintGuardedVault<V, F> {
    /// Wraps `vault` with `firewall` so every credential operation is taint-checked.
    #[must_use]
    pub const fn new(vault: V, firewall: F) -> Self {
        Self { vault, firewall }
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub const fn firewall(&self) -> &F {
        &self.firewall
    }

    fn guard<T, Op>(&self, trust: TrustLevel, op: Op) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&V) -> Result<T, CoreError>,
    {
        match self
            .firewall
            .evaluate(trust, ActionSensitivity::CredentialAccess)
        {
            TaintDecision::Allow => op(&self.vault).map(VaultAccessOutcome::Allowed),
            TaintDecision::RequireHumanApproval { reason } => {
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            TaintDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }

    /// Evaluates credential taint policy and, if allowed, stores `secret` under `handle`.
    ///
    /// If denied or paused for human approval, `secret` is dropped and wiped without touching the
    /// underlying vault.
    pub fn store_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        secret: SecretApiKey,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |vault| vault.store_key(handle, secret))
    }

    /// Evaluates credential taint policy and, if allowed, retrieves the secret for `handle`.
    pub fn get_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<Option<SecretApiKey>>, CoreError> {
        self.guard(trust, |vault| vault.get_key(handle))
    }

    /// Evaluates credential taint policy and, if allowed, deletes the secret for `handle`.
    pub fn delete_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |vault| vault.delete_key(handle))
    }

    /// Evaluates credential taint policy and, if allowed, checks whether `handle` exists.
    pub fn contains_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |vault| vault.contains_key(handle))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::taint::DefaultTaintFirewall;

    struct CountingSpyVault {
        inner: ZeroizingMemoryVault,
        calls: AtomicUsize,
    }

    impl CountingSpyVault {
        fn new() -> Self {
            Self {
                inner: ZeroizingMemoryVault::new(),
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ApiKeyVault for CountingSpyVault {
        fn store_key(
            &self,
            handle: &VaultKeyHandle,
            secret: SecretApiKey,
        ) -> Result<(), CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.store_key(handle, secret)
        }

        fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_key(handle)
        }

        fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_key(handle)
        }

        fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.contains_key(handle)
        }
    }

    #[test]
    fn provider_id_validation_accepts_slugs_and_rejects_invalid_values() {
        for valid in [
            "a",
            "openai",
            "anthropic",
            "google-gemini",
            "azure_openai_2",
        ] {
            let id = LlmProviderId::new(valid).expect("valid provider slug");
            assert_eq!(id.as_str(), valid);
            assert_eq!(id.to_string(), valid);
        }

        let too_long = "a".repeat(MAX_PROVIDER_ID_LEN + 1);
        for invalid in [
            "",
            " ",
            "-openai",
            "openai-",
            "_openai",
            "openai_",
            "OpenAI",
            "open ai",
            "open/ai",
            "open.ai",
            "open:ai",
            too_long.as_str(),
        ] {
            assert!(
                matches!(LlmProviderId::new(invalid), Err(CoreError::ConfigError(_))),
                "expected provider ID '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn vault_key_handle_validation_accepts_opaque_handles_and_rejects_unsafe_values() {
        let provider = LlmProviderId::new("openai").expect("valid provider");
        let canonical = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");
        assert_eq!(canonical.as_str(), "byok:openai:default");

        for valid in [
            "byok:anthropic:prod-1",
            "vault/openai/key_2.v1",
            "simple-handle",
        ] {
            let handle = VaultKeyHandle::new(valid).expect("valid handle");
            assert_eq!(handle.as_str(), valid);
            assert_eq!(handle.to_string(), valid);
        }

        let too_long = "k".repeat(MAX_VAULT_KEY_HANDLE_LEN + 1);
        for invalid in [
            "",
            "   ",
            "has space",
            "line\nbreak",
            "tab\there",
            "null\0byte",
            "../escape",
            "byok:openai:..:secret",
            too_long.as_str(),
        ] {
            assert!(
                matches!(VaultKeyHandle::new(invalid), Err(CoreError::ConfigError(_))),
                "expected handle '{invalid}' to be rejected"
            );
        }
        assert!(VaultKeyHandle::for_provider(&provider, "").is_err());
    }

    #[test]
    fn byok_provider_ref_enforces_https_and_ssrf_policy() {
        let provider = LlmProviderId::new("openai").expect("valid provider");
        let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");

        let ok_none = ByokProviderRef::new(provider.clone(), None, handle.clone())
            .expect("missing endpoint is allowed");
        ok_none.validate().expect("valid");

        let ok_https = ByokProviderRef::new(
            provider.clone(),
            Some("  https://api.openai.com/v1  ".to_owned()),
            handle.clone(),
        )
        .expect("public HTTPS endpoint is allowed");
        assert_eq!(
            ok_https.endpoint_url.as_deref(),
            Some("https://api.openai.com/v1")
        );
        ok_https.validate().expect("valid");

        for bad_endpoint in [
            "http://api.openai.com/v1",
            "about:blank",
            "file:///etc/passwd",
            "https://127.0.0.1/v1",
            "https://localhost/v1",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/v1",
            "https://[::1]/v1",
        ] {
            assert!(
                matches!(
                    ByokProviderRef::new(
                        provider.clone(),
                        Some(bad_endpoint.to_owned()),
                        handle.clone()
                    ),
                    Err(CoreError::ConfigError(_))
                ),
                "expected endpoint '{bad_endpoint}' to be rejected"
            );
        }
    }

    #[test]
    fn secret_api_key_redacts_debug_rejects_blank_and_wipes_bytes() {
        for blank in ["", "   ", "\t\r\n"] {
            assert!(matches!(
                SecretApiKey::new(blank),
                Err(CoreError::ConfigError(_))
            ));
        }

        let mut secret =
            SecretApiKey::new("sk-super-secret-value-987654321").expect("valid secret");
        assert_eq!(secret.expose_secret(), "sk-super-secret-value-987654321");
        assert_eq!(secret.len(), 31);
        assert!(!secret.is_empty());

        let debug_output = format!("{secret:?}");
        assert_eq!(debug_output, "SecretApiKey(\"[REDACTED]\")");
        assert!(!debug_output.contains("sk-super-secret"));
        assert!(std::mem::needs_drop::<SecretApiKey>());

        // Verify the exact safe-Rust wiping routine used by Drop zeroes every byte in-place.
        zeroize_slice(&mut secret.bytes);
        assert!(
            secret.bytes.iter().all(|&b| b == 0),
            "zeroize_slice must overwrite all secret bytes with zero"
        );
        assert_eq!(secret.bytes.len(), 31);
        drop(secret);
    }

    #[test]
    fn zeroizing_memory_vault_supports_crud_and_redacted_debug() {
        let vault = ZeroizingMemoryVault::new();
        assert!(vault.is_empty().expect("is_empty succeeds"));
        assert_eq!(vault.len().expect("len succeeds"), 0);

        let handle = VaultKeyHandle::new("byok:anthropic:primary").expect("valid handle");
        assert!(!vault.contains_key(&handle).expect("contains succeeds"));
        assert!(vault.get_key(&handle).expect("get succeeds").is_none());
        assert!(!vault.delete_key(&handle).expect("delete succeeds"));

        vault
            .store_key(
                &handle,
                SecretApiKey::new("sk-ant-initial").expect("valid secret"),
            )
            .expect("store succeeds");
        assert_eq!(vault.len().expect("len succeeds"), 1);
        assert!(vault.contains_key(&handle).expect("contains succeeds"));

        let vault_debug = format!("{vault:?}");
        assert!(!vault_debug.contains("sk-ant-initial"));
        assert!(vault_debug.contains("ZeroizingMemoryVault"));

        // Overwrite existing handle and verify new value is returned.
        vault
            .store_key(
                &handle,
                SecretApiKey::new("sk-ant-rotated").expect("valid secret"),
            )
            .expect("overwrite succeeds");
        assert_eq!(vault.len().expect("len succeeds"), 1);
        let fetched = vault
            .get_key(&handle)
            .expect("get succeeds")
            .expect("key exists");
        assert_eq!(fetched.expose_secret(), "sk-ant-rotated");

        assert!(vault.delete_key(&handle).expect("delete succeeds"));
        assert!(!vault.contains_key(&handle).expect("contains succeeds"));
        assert!(vault.is_empty().expect("is_empty succeeds"));

        vault
            .store_key(
                &handle,
                SecretApiKey::new("sk-ant-clearable").expect("valid secret"),
            )
            .expect("store succeeds");
        vault.clear().expect("clear succeeds");
        assert!(vault.is_empty().expect("is_empty succeeds"));
    }

    #[test]
    fn taint_guarded_vault_blocks_untrusted_and_pauses_external_without_touching_vault() {
        let spy = CountingSpyVault::new();
        let guarded = TaintGuardedVault::new(spy, DefaultTaintFirewall::default());
        let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");

        // UntrustedWebContent must be denied on all 4 operations with 0 underlying vault calls.
        assert!(matches!(
            guarded.store_key(
                TrustLevel::UntrustedWebContent,
                &handle,
                SecretApiKey::new("sk-injected").expect("valid key"),
            ),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.get_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.delete_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.contains_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));
        assert_eq!(
            guarded.vault.call_count(),
            0,
            "underlying vault must never be touched on TaintDecision::Deny"
        );

        // ExternalToolOutput must require human approval on all 4 operations with 0 vault calls.
        assert!(
            guarded
                .store_key(
                    TrustLevel::ExternalToolOutput,
                    &handle,
                    SecretApiKey::new("sk-from-tool").expect("valid key"),
                )
                .expect("fail-closed approval outcome")
                .requires_human_approval()
        );
        assert!(
            guarded
                .get_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("fail-closed approval outcome")
                .requires_human_approval()
        );
        assert!(
            guarded
                .delete_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("fail-closed approval outcome")
                .requires_human_approval()
        );
        assert!(
            guarded
                .contains_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("fail-closed approval outcome")
                .requires_human_approval()
        );
        assert_eq!(
            guarded.vault.call_count(),
            0,
            "underlying vault must never be touched on TaintDecision::RequireHumanApproval"
        );

        // UserDirect and TrustedSystem are allowed and delegate to the underlying vault.
        assert_eq!(
            guarded
                .store_key(
                    TrustLevel::UserDirect,
                    &handle,
                    SecretApiKey::new("sk-user-owned").expect("valid key"),
                )
                .expect("store succeeds"),
            VaultAccessOutcome::Allowed(())
        );
        assert_eq!(
            guarded
                .contains_key(TrustLevel::TrustedSystem, &handle)
                .expect("contains succeeds"),
            VaultAccessOutcome::Allowed(true)
        );
        let fetched = guarded
            .get_key(TrustLevel::TrustedSystem, &handle)
            .expect("get succeeds")
            .into_allowed()
            .expect("outcome allowed")
            .expect("key exists");
        assert_eq!(fetched.expose_secret(), "sk-user-owned");

        assert_eq!(
            guarded
                .delete_key(TrustLevel::UserDirect, &handle)
                .expect("delete succeeds"),
            VaultAccessOutcome::Allowed(true)
        );
        assert_eq!(guarded.vault.call_count(), 4);
    }
}
