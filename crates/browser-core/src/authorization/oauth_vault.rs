use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use super::store::PreAuthorizationStore;
use crate::config::validate_safe_url;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TaintDecision, TaintFirewall, TrustLevel};
use crate::vault::VaultAccessOutcome;

/// Maximum permitted byte length for an OAuth provider identifier slug.
pub const MAX_OAUTH_PROVIDER_ID_LEN: usize = 64;

/// Maximum permitted byte length for an OAuth client identifier.
pub const MAX_OAUTH_CLIENT_ID_LEN: usize = 256;

/// Maximum permitted byte length for an authorized cookie identifier or name.
pub const MAX_COOKIE_IDENTIFIER_LEN: usize = 128;

/// Overwrites all bytes in `buf` with zeros in safe Pure Rust using `black_box` to inhibit
/// dead-store elimination.
pub(super) fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Validates that `raw` is a non-empty lowercase ASCII slug (matching `LlmProviderId` rules).
fn validate_oauth_provider_id(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_OAUTH_PROVIDER_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "OAuth provider_id must be between 1 and {MAX_OAUTH_PROVIDER_ID_LEN} ASCII bytes"
        )));
    }
    let bytes = raw.as_bytes();
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return Err(CoreError::ConfigError(
            "OAuth provider_id must start and end with an ASCII lowercase letter or digit"
                .to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| is_alnum_lower(b) || b == b'-' || b == b'_')
    {
        return Err(CoreError::ConfigError(
            "OAuth provider_id may only contain ASCII lowercase letters, digits, '-' or '_'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that an OAuth endpoint URL (`auth_url` or `token_url`) passes SSRF validation and
/// strictly uses `https://`.
fn validate_oauth_https_url(field_name: &str, raw: &str) -> Result<String, CoreError> {
    validate_safe_url(raw)?;
    let trimmed = raw.trim();
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(CoreError::ConfigError(format!(
            "OAuth {field_name} must use the https:// scheme"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an OAuth `redirect_uri`:
///
/// - Permits SSRF-safe `https://` URLs.
/// - Permits RFC 8252 native-app loopback redirect URIs using `http://localhost`,
///   `http://127.0.0.1`, or `http://[::1]` (with optional valid port and path/query).
/// - Rejects all other `http://` hosts, private/metadata IPs, embedded userinfo (`@`),
///   backslashes, control characters, whitespace, and non-HTTP(S) schemes.
pub fn validate_oauth_redirect_uri(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not contain control characters or whitespace".to_owned(),
        ));
    }

    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return validate_oauth_https_url("redirect_uri", trimmed);
    }

    let is_http = trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"));
    if !is_http {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must use https:// or an RFC 8252 http:// loopback URI".to_owned(),
        ));
    }

    let rest = &trimmed[7..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid authority".to_owned(),
        ));
    }

    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_bracket.split_once(']') else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has an unclosed IPv6 literal".to_owned(),
            ));
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has invalid trailing characters after IPv6 literal"
                    .to_owned(),
            ));
        };
        (format!("[{ipv6_host}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if let Some(port_str) = port_opt
        && (port_str.is_empty() || port_str.parse::<u16>().is_err())
    {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid port".to_owned(),
        ));
    }

    let is_loopback_host = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]");
    if !is_loopback_host {
        return Err(CoreError::ConfigError(
            "HTTP OAuth redirect_uri is only permitted for RFC 8252 loopback hosts (localhost, 127.0.0.1, [::1])"
                .to_owned(),
        ));
    }

    Ok(trimmed.to_owned())
}

// ============================================================================
// 3. Dedicated Agent OAuth & Persistent Authorized Cookie Vault
// ============================================================================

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
    bytes: Vec<u8>,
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

    fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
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
    bytes: Vec<u8>,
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

    fn from_validated_utf8_bytes(bytes: Vec<u8>) -> Self {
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

/// Non-secret OAuth 2.0 client registration metadata for a dedicated agent identity.
///
/// The corresponding `client_secret` is never stored inside this struct; it is stored separately
/// as a [`SecretOAuthClientSecret`] inside an [`AgentOAuthCookieVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRegistration {
    /// Validated lowercase ASCII provider identifier slug (e.g., `"github"`, `"google"`).
    pub provider_id: String,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// HTTPS-validated authorization endpoint URL.
    pub auth_url: String,
    /// HTTPS-validated token exchange endpoint URL.
    pub token_url: String,
    /// Validated redirect URI (HTTPS or RFC 8252 loopback `http://localhost` / `http://127.0.0.1`
    /// / `http://[::1]`).
    pub redirect_uri: String,
    /// Requested OAuth scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl OAuthClientRegistration {
    /// Constructs and validates a new [`OAuthClientRegistration`].
    pub fn new(
        provider_id: impl Into<String>,
        client_id: impl Into<String>,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Result<Self, CoreError> {
        let registration = Self {
            provider_id: provider_id.into(),
            client_id: client_id.into().trim().to_owned(),
            auth_url: auth_url.into().trim().to_owned(),
            token_url: token_url.into().trim().to_owned(),
            redirect_uri: redirect_uri.into().trim().to_owned(),
            scopes,
        };
        registration.validate()?;
        Ok(registration)
    }

    /// Validates all registration fields, including HTTPS-only endpoint checks and RFC 8252
    /// loopback redirect URI rules.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_oauth_provider_id(&self.provider_id)?;
        if self.client_id.is_empty()
            || self.client_id.len() > MAX_OAUTH_CLIENT_ID_LEN
            || self.client_id.chars().any(char::is_control)
        {
            return Err(CoreError::ConfigError(format!(
                "OAuth client_id must be 1..={MAX_OAUTH_CLIENT_ID_LEN} bytes without control characters"
            )));
        }
        validate_oauth_https_url("auth_url", &self.auth_url)?;
        validate_oauth_https_url("token_url", &self.token_url)?;
        validate_oauth_redirect_uri(&self.redirect_uri)?;
        for scope in &self.scopes {
            if scope.is_empty() || scope.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(CoreError::ConfigError(
                    "OAuth scope entries must be non-empty tokens without whitespace or control characters"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Converts this registration into a metadata-only [`OAuthClientSummary`].
    #[must_use]
    pub fn summary(&self, has_client_secret: bool) -> OAuthClientSummary {
        OAuthClientSummary {
            provider_id: self.provider_id.clone(),
            client_id: self.client_id.clone(),
            auth_url: self.auth_url.clone(),
            token_url: self.token_url.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scopes: self.scopes.clone(),
            has_client_secret,
        }
    }
}

/// Metadata-only summary of a registered agent OAuth client (never contains `client_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientSummary {
    /// Validated lowercase ASCII provider identifier slug.
    pub provider_id: String,
    /// Public OAuth client identifier.
    pub client_id: String,
    /// HTTPS-validated authorization endpoint URL.
    pub auth_url: String,
    /// HTTPS-validated token exchange endpoint URL.
    pub token_url: String,
    /// Validated redirect URI.
    pub redirect_uri: String,
    /// Configured OAuth scopes.
    pub scopes: Vec<String>,
    /// Indicates whether a `client_secret` is stored in the vault without exposing it.
    pub has_client_secret: bool,
}

/// HTTP cookie `SameSite` policy attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieSameSite {
    /// Cookie is only sent in first-party contexts.
    Strict,
    /// Cookie is sent with top-level navigations and first-party requests.
    #[default]
    Lax,
    /// Cookie may be sent in cross-site contexts (requires `secure = true`).
    None,
}

/// Metadata for a persistent authorized cookie stored in an [`AgentOAuthCookieVault`].
///
/// Never contains the raw cookie value; pairs cookie attributes with the `bound_grant_id` that
/// authorized the agent to use this cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedCookieMetadata {
    /// Unique identifier for this cookie entry inside the vault.
    pub cookie_id: String,
    /// Target cookie domain (e.g., `"api.example.com"`).
    pub domain: String,
    /// Cookie path prefix (must start with `'/'`).
    pub path: String,
    /// Cookie name (e.g., `"__Host-agent_session"`).
    pub name: String,
    /// Whether the cookie is inaccessible to page JavaScript (`HttpOnly`).
    pub http_only: bool,
    /// Whether the cookie is restricted to HTTPS transport (`Secure`).
    pub secure: bool,
    /// `SameSite` cross-site transmission policy.
    pub same_site: CookieSameSite,
    /// Optional expiration timestamp in Unix epoch seconds (`None` for session-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_epoch_secs: Option<u64>,
    /// Identifier of the human [`super::PreAuthorizationGrant`] this cookie is bound to.
    pub bound_grant_id: String,
}

impl AuthorizedCookieMetadata {
    /// Validates all cookie metadata fields and security invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        let validate_token = |field: &str, val: &str| -> Result<(), CoreError> {
            if val.is_empty()
                || val.len() > MAX_COOKIE_IDENTIFIER_LEN
                || val.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(CoreError::ConfigError(format!(
                    "authorized cookie {field} must be 1..={MAX_COOKIE_IDENTIFIER_LEN} bytes without whitespace or control characters"
                )));
            }
            Ok(())
        };

        validate_token("cookie_id", &self.cookie_id)?;
        validate_token("domain", &self.domain)?;
        validate_token("name", &self.name)?;
        validate_token("bound_grant_id", &self.bound_grant_id)?;

        if !self.path.starts_with('/') || self.path.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "authorized cookie path must start with '/' and contain no control characters"
                    .to_owned(),
            ));
        }

        if self.same_site == CookieSameSite::None && !self.secure {
            return Err(CoreError::ConfigError(
                "authorized cookie with SameSite=None must set secure = true".to_owned(),
            ));
        }

        Ok(())
    }

    /// Returns `true` if this cookie has an expiration timestamp at or before `now_epoch_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_epoch_secs: u64) -> bool {
        match self.expires_epoch_secs {
            Some(exp) => now_epoch_secs >= exp,
            None => false,
        }
    }
}

/// Platform-agnostic vault trait for dedicated agent OAuth client registrations/secrets and
/// persistent grant-bound authorized cookies.
pub trait AgentOAuthCookieVault: Send + Sync {
    /// Registers or replaces an agent OAuth client and its zero-on-drop `client_secret`.
    fn register_oauth_client(
        &self,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<(), CoreError>;

    /// Retrieves the raw OAuth `client_secret` for `provider_id`, or `Ok(None)` if absent.
    fn get_oauth_client_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<SecretOAuthClientSecret>, CoreError>;

    /// Lists metadata-only summaries for all registered OAuth clients (no secrets).
    fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError>;

    /// Deletes the OAuth client registration and wipes its `client_secret`.
    fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError>;

    /// Stores or replaces a persistent authorized cookie and its zero-on-drop value.
    fn store_authorized_cookie(
        &self,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<(), CoreError>;

    /// Retrieves the raw cookie value for `cookie_id`, or `Ok(None)` if absent.
    fn get_authorized_cookie_value(
        &self,
        cookie_id: &str,
    ) -> Result<Option<SecretCookieValue>, CoreError>;

    /// Lists metadata-only records for all stored authorized cookies (no raw values).
    fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError>;

    /// Deletes an authorized cookie by `cookie_id` and wipes its value.
    fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError>;

    /// Deletes and wipes all authorized cookies bound to `grant_id`, returning the count removed.
    fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError>;
}

/// Private zero-on-drop byte buffer used inside [`ZeroizingOAuthCookieVault`].
struct StoredSecretBytes {
    bytes: Vec<u8>,
}

impl StoredSecretBytes {
    fn from_slice(src: &[u8]) -> Self {
        Self {
            bytes: src.to_vec(),
        }
    }

    fn clone_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl Drop for StoredSecretBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
        self.bytes.clear();
    }
}

struct StoredOAuthClient {
    registration: OAuthClientRegistration,
    secret: StoredSecretBytes,
}

struct StoredAuthorizedCookie {
    metadata: AuthorizedCookieMetadata,
    value: StoredSecretBytes,
}

/// Thread-safe, zero-on-drop in-memory implementation of [`AgentOAuthCookieVault`].
///
/// All stored `client_secret` and cookie value buffers are wiped in-place with zeros whenever
/// entries are overwritten, deleted, revoked, cleared, or when the vault is dropped.
#[derive(Default)]
pub struct ZeroizingOAuthCookieVault {
    oauth_clients: RwLock<BTreeMap<String, StoredOAuthClient>>,
    cookies: RwLock<BTreeMap<String, StoredAuthorizedCookie>>,
}

impl ZeroizingOAuthCookieVault {
    /// Creates an empty [`ZeroizingOAuthCookieVault`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes and wipes all stored OAuth client secrets and authorized cookies.
    pub fn clear(&self) -> Result<(), CoreError> {
        let mut oauth_guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        let mut cookie_guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        oauth_guard.clear();
        cookie_guard.clear();
        Ok(())
    }
}

impl fmt::Debug for ZeroizingOAuthCookieVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let oauth_count = self.oauth_clients.read().map(|g| g.len()).ok();
        let cookie_count = self.cookies.read().map(|g| g.len()).ok();
        f.debug_struct("ZeroizingOAuthCookieVault")
            .field("oauth_clients", &oauth_count)
            .field("authorized_cookies", &cookie_count)
            .finish()
    }
}

impl AgentOAuthCookieVault for ZeroizingOAuthCookieVault {
    fn register_oauth_client(
        &self,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<(), CoreError> {
        registration.validate()?;
        let mut guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        let stored = StoredOAuthClient {
            secret: StoredSecretBytes::from_slice(&client_secret.bytes),
            registration: registration.clone(),
        };
        let _previous = guard.insert(registration.provider_id, stored);
        drop(client_secret);
        Ok(())
    }

    fn get_oauth_client_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<SecretOAuthClientSecret>, CoreError> {
        let guard = self
            .oauth_clients
            .read()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard.get(provider_id).map(|entry| {
            SecretOAuthClientSecret::from_validated_utf8_bytes(entry.secret.clone_bytes())
        }))
    }

    fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        let guard = self
            .oauth_clients
            .read()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard
            .values()
            .map(|entry| entry.registration.summary(true))
            .collect())
    }

    fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError> {
        let mut guard = self
            .oauth_clients
            .write()
            .map_err(|_| CoreError::ConfigError("OAuth vault lock poisoned".to_owned()))?;
        Ok(guard.remove(provider_id).is_some())
    }

    fn store_authorized_cookie(
        &self,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<(), CoreError> {
        metadata.validate()?;
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        let stored = StoredAuthorizedCookie {
            value: StoredSecretBytes::from_slice(&value.bytes),
            metadata: metadata.clone(),
        };
        let _previous = guard.insert(metadata.cookie_id, stored);
        drop(value);
        Ok(())
    }

    fn get_authorized_cookie_value(
        &self,
        cookie_id: &str,
    ) -> Result<Option<SecretCookieValue>, CoreError> {
        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard
            .get(cookie_id)
            .map(|entry| SecretCookieValue::from_validated_utf8_bytes(entry.value.clone_bytes())))
    }

    fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        let guard = self
            .cookies
            .read()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard.values().map(|entry| entry.metadata.clone()).collect())
    }

    fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        Ok(guard.remove(cookie_id).is_some())
    }

    fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError> {
        let mut guard = self
            .cookies
            .write()
            .map_err(|_| CoreError::ConfigError("cookie vault lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|_, entry| entry.metadata.bound_grant_id != grant_id);
        Ok(before - guard.len())
    }
}

/// Fail-closed [`AgentOAuthCookieVault`] wrapper enforcing [`TaintFirewall`] checks before any
/// secret or mutating operation while exposing metadata-only listings.
///
/// Invariants:
/// - [`TrustLevel::UntrustedWebContent`] is **unconditionally denied** with
///   [`CoreError::TaintBlocked`] before touching the underlying vault `V`.
/// - [`TaintDecision::RequireHumanApproval`] returns
///   `Ok(VaultAccessOutcome::RequireHumanApproval { reason })` without touching `V`.
/// - Metadata-only listings (`list_oauth_clients`, `list_authorized_cookies`) never expose raw
///   `client_secret` or cookie values.
#[derive(Debug)]
pub struct TaintGuardedOAuthAccess<V: AgentOAuthCookieVault, F: TaintFirewall> {
    pub(super) vault: V,
    firewall: F,
}

impl<V: AgentOAuthCookieVault, F: TaintFirewall> TaintGuardedOAuthAccess<V, F> {
    /// Wraps `vault` with `firewall` so every secret/cookie access is taint-checked.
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
        if trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content is unconditionally denied access to OAuth secrets and authorized cookies"
                    .to_owned(),
            ));
        }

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

    /// Taint-checked registration of an OAuth client and its `client_secret`.
    pub fn register_oauth_client(
        &self,
        trust: TrustLevel,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |v| {
            v.register_oauth_client(registration, client_secret)
        })
    }

    /// Taint-checked retrieval of a raw OAuth `client_secret`.
    pub fn get_oauth_client_secret(
        &self,
        trust: TrustLevel,
        provider_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretOAuthClientSecret>>, CoreError> {
        self.guard(trust, |v| v.get_oauth_client_secret(provider_id))
    }

    /// Taint-checked deletion of an OAuth client registration and its secret.
    pub fn delete_oauth_client(
        &self,
        trust: TrustLevel,
        provider_id: &str,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |v| v.delete_oauth_client(provider_id))
    }

    /// Taint-checked storage of a persistent authorized cookie.
    pub fn store_authorized_cookie(
        &self,
        trust: TrustLevel,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard(trust, |v| v.store_authorized_cookie(metadata, value))
    }

    /// Taint-checked retrieval of a raw authorized cookie value.
    pub fn get_authorized_cookie_value(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard(trust, |v| v.get_authorized_cookie_value(cookie_id))
    }

    /// Taint-checked retrieval of a raw authorized cookie value that additionally verifies its
    /// `bound_grant_id` is still active in `store` (failing closed with `Ok(Allowed(None))` or
    /// `Err(CoreError::TaintBlocked(_))` if the bound grant was revoked or exhausted).
    pub fn get_authorized_cookie_if_grant_active(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
        store: &PreAuthorizationStore,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard(trust, |v| {
            let cookies = v.list_authorized_cookies()?;
            let Some(meta) = cookies.into_iter().find(|c| c.cookie_id == cookie_id) else {
                return Ok(None);
            };
            if !store.is_grant_active(&meta.bound_grant_id)? {
                return Err(CoreError::TaintBlocked(format!(
                    "authorized cookie '{cookie_id}' is bound to inactive or revoked grant '{}'",
                    meta.bound_grant_id
                )));
            }
            v.get_authorized_cookie_value(cookie_id)
        })
    }

    /// Taint-checked deletion of an authorized cookie.
    pub fn delete_authorized_cookie(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.guard(trust, |v| v.delete_authorized_cookie(cookie_id))
    }

    /// Taint-checked revocation of all authorized cookies bound to `grant_id`.
    pub fn revoke_cookies_for_grant(
        &self,
        trust: TrustLevel,
        grant_id: &str,
    ) -> Result<VaultAccessOutcome<usize>, CoreError> {
        self.guard(trust, |v| v.revoke_cookies_for_grant(grant_id))
    }

    /// Exposes metadata-only OAuth client summaries without revealing any `client_secret`.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        self.vault.list_oauth_clients()
    }

    /// Exposes metadata-only authorized cookie records without revealing any cookie values.
    pub fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        self.vault.list_authorized_cookies()
    }
}
