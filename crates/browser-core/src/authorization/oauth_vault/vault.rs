use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use super::models::{AuthorizedCookieMetadata, OAuthClientRegistration, OAuthClientSummary};
use super::secrets::{SecretCookieValue, SecretOAuthClientSecret, StoredSecretBytes};
use crate::error::CoreError;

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
