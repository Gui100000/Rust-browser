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
    firewall: RwLock<F>,
}

impl<V: ApiKeyVault, F: TaintFirewall> TaintGuardedVault<V, F> {
    /// Wraps `vault` with `firewall` so every credential operation is taint-checked.
    #[must_use]
    pub const fn new(vault: V, firewall: F) -> Self {
        Self {
            vault,
            firewall: RwLock::new(firewall),
        }
    }

    /// Replaces the active [`TaintFirewall`] policy in place without disturbing stored keys or
    /// invalidating existing shared handles to this vault.
    pub fn set_firewall(&self, firewall: F) {
        match self.firewall.write() {
            Ok(mut guard) => *guard = firewall,
            Err(poisoned) => *poisoned.into_inner() = firewall,
        }
    }

    /// Evaluates `f` against a shared reference to the currently configured [`TaintFirewall`],
    /// returning `None` fail-closed if the internal lock is poisoned.
    pub fn with_firewall<R>(&self, f: impl FnOnce(&F) -> R) -> Option<R> {
        self.firewall.read().ok().map(|guard| f(&*guard))
    }

    /// Returns a cloned snapshot of the currently configured [`TaintFirewall`], or `None`
    /// fail-closed if the internal lock is poisoned.
    #[must_use]
    pub fn firewall_snapshot(&self) -> Option<F>
    where
        F: Clone,
    {
        self.with_firewall(Clone::clone)
    }

    /// Evaluates the currently configured [`TaintFirewall`] against `trust` and `sensitivity`,
    /// failing closed with [`TaintDecision::Deny`] if the internal lock is poisoned.
    #[must_use]
    pub fn evaluate_taint(
        &self,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
    ) -> TaintDecision {
        match self.firewall.read() {
            Ok(firewall) => firewall.evaluate(trust, sensitivity),
            Err(_) => TaintDecision::Deny {
                reason: "taint firewall state unavailable; failing closed".to_owned(),
            },
        }
    }

    fn guard<T, Op>(&self, trust: TrustLevel, op: Op) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&V) -> Result<T, CoreError>,
    {
        match self.evaluate_taint(trust, ActionSensitivity::CredentialAccess) {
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

/// Object-safe verifier for checking live BYOK key presence without exposing secret material.
///
/// Implemented for [`TaintGuardedVault`] so orchestration crates (such as `agent-mcp`) can verify
/// that a requested BYOK credential handle actually exists in the host vault while keeping
/// `secret_exposed: false` and enforcing [`TaintFirewall`] fail-closed invariants.
pub trait ByokCredentialVerifier: Send + Sync {
    /// Checks whether `handle` is currently present in the backing vault under `trust` without
    /// returning or exposing raw secret bytes.
    fn verify_key_present(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError>;
}

impl<V: ApiKeyVault, F: TaintFirewall> ByokCredentialVerifier for TaintGuardedVault<V, F> {
    fn verify_key_present(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.contains_key(trust, handle)
    }
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod tests;
