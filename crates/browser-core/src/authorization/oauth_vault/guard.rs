use super::models::{AuthorizedCookieMetadata, OAuthClientRegistration, OAuthClientSummary};
use super::secrets::{SecretCookieValue, SecretOAuthClientSecret};
use super::vault::AgentOAuthCookieVault;
use crate::authorization::store::PreAuthorizationStore;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, TaintDecision, TaintFirewall, TrustLevel};
use crate::vault::VaultAccessOutcome;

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
    pub(in crate::authorization) vault: V,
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
