use serde::{Deserialize, Serialize};

use super::validation::{
    MAX_COOKIE_IDENTIFIER_LEN, MAX_OAUTH_CLIENT_ID_LEN, validate_oauth_https_url,
    validate_oauth_provider_id, validate_oauth_redirect_uri,
};
use crate::error::CoreError;

/// Non-secret OAuth 2.0 client registration metadata for a dedicated agent identity.
///
/// The corresponding `client_secret` is never stored inside this struct; it is stored separately
/// as a [`super::SecretOAuthClientSecret`] inside an [`super::AgentOAuthCookieVault`].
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

/// Metadata for a persistent authorized cookie stored in an [`super::AgentOAuthCookieVault`].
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
    /// Identifier of the human [`crate::authorization::PreAuthorizationGrant`] this cookie is bound to.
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
