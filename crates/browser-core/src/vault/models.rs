use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::validate_safe_url;
use crate::error::CoreError;

/// Maximum permitted byte length for an [`LlmProviderId`].
pub const MAX_PROVIDER_ID_LEN: usize = 64;

/// Maximum permitted byte length for a [`VaultKeyHandle`].
pub const MAX_VAULT_KEY_HANDLE_LEN: usize = 128;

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

/// Opaque handle referencing a secret stored in an [`ApiKeyVault`](super::ApiKeyVault).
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
/// [`VaultKeyHandle`] referencing the secret stored in an [`ApiKeyVault`](super::ApiKeyVault).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokProviderRef {
    /// Identifier of the BYOK LLM provider (e.g., `"openai"` or `"anthropic"`).
    pub provider: LlmProviderId,
    /// Optional custom HTTPS endpoint URL; validated against SSRF and HTTPS-only policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// Opaque handle referencing the provider's API key in the active
    /// [`ApiKeyVault`](super::ApiKeyVault).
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
