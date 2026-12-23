//! Zeroizing agent OAuth/cookie vault wiring and fail-closed taint-firewall guards for
//! [`BrowserApp`].

use browser_core::authorization::{
    AgentOAuthCookieVault, AuthorizedCookieMetadata, OAuthClientRegistration, OAuthClientSummary,
    PreAuthorizationStore, SecretCookieValue, SecretOAuthClientSecret, ZeroizingOAuthCookieVault,
};
use browser_core::{ActionSensitivity, CoreError, TaintDecision, TrustLevel, VaultAccessOutcome};

use crate::BrowserApp;

impl BrowserApp {
    /// Returns a shared reference to the unified [`PreAuthorizationStore`] shared between
    /// [`BrowserApp`] and [`agent_mcp::SharedStateOrchestrator`].
    #[must_use]
    pub fn pre_authorization_store(&self) -> &PreAuthorizationStore {
        self.orchestrator.pre_authorization_store()
    }

    /// Returns a shared reference to the dedicated zero-on-drop [`ZeroizingOAuthCookieVault`].
    #[must_use]
    pub const fn oauth_cookie_vault(&self) -> &ZeroizingOAuthCookieVault {
        &self.oauth_cookie_vault
    }

    fn guard_oauth_vault<T, Op>(
        &self,
        trust: TrustLevel,
        op: Op,
    ) -> Result<VaultAccessOutcome<T>, CoreError>
    where
        Op: FnOnce(&ZeroizingOAuthCookieVault) -> Result<T, CoreError>,
    {
        if trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content is unconditionally denied access to OAuth secrets and authorized cookies"
                    .to_owned(),
            ));
        }

        match self
            .orchestrator
            .taint_firewall()
            .evaluate(trust, ActionSensitivity::CredentialAccess)
        {
            TaintDecision::Allow => op(&self.oauth_cookie_vault).map(VaultAccessOutcome::Allowed),
            TaintDecision::RequireHumanApproval { reason } => {
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            TaintDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }

    /// Registers an OAuth client and its zeroizing `client_secret` in [`Self::oauth_cookie_vault`]
    /// behind fail-closed [`Self::taint_firewall`] enforcement.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access, or
    /// [`CoreError::ConfigError`] if registration validation fails.
    pub fn register_oauth_client(
        &self,
        trust: TrustLevel,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            #[cfg(feature = "persistence")]
            self.persist_oauth_client_if_attached(&registration, &client_secret)?;
            vault.register_oauth_client(registration, client_secret)
        })
    }

    /// Stores a grant-bound authorized cookie in [`Self::oauth_cookie_vault`] behind fail-closed
    /// [`Self::taint_firewall`] enforcement.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access, or
    /// [`CoreError::ConfigError`] if cookie metadata fails validation.
    pub fn store_authorized_cookie(
        &self,
        trust: TrustLevel,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            #[cfg(feature = "persistence")]
            self.persist_authorized_cookie_if_attached(&metadata, &value)?;
            vault.store_authorized_cookie(metadata, value)
        })
    }

    /// Retrieves a grant-bound authorized cookie value only if `trust` passes
    /// [`Self::taint_firewall`] AND its associated grant in [`Self::pre_authorization_store`] is
    /// still active.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `trust` is denied credential access or the bound
    /// grant is no longer active.
    pub fn get_authorized_cookie_if_grant_active(
        &self,
        trust: TrustLevel,
        cookie_id: &str,
    ) -> Result<VaultAccessOutcome<Option<SecretCookieValue>>, CoreError> {
        self.guard_oauth_vault(trust, |vault| {
            let Some(meta) = vault
                .list_authorized_cookies()?
                .into_iter()
                .find(|entry| entry.cookie_id == cookie_id)
            else {
                return Ok(None);
            };
            if !self
                .orchestrator
                .pre_authorization_store()
                .is_grant_active(&meta.bound_grant_id)?
            {
                return Err(CoreError::TaintBlocked(format!(
                    "authorized cookie '{cookie_id}' is bound to inactive or revoked grant '{}'",
                    meta.bound_grant_id
                )));
            }
            vault.get_authorized_cookie_value(cookie_id)
        })
    }

    /// Lists metadata-only [`OAuthClientSummary`] entries from [`Self::oauth_cookie_vault`]
    /// without exposing raw `client_secret` bytes.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the vault lock is poisoned.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        self.oauth_cookie_vault.list_oauth_clients()
    }

    /// Lists metadata-only [`AuthorizedCookieMetadata`] entries from [`Self::oauth_cookie_vault`]
    /// without exposing raw cookie value bytes.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the vault lock is poisoned.
    pub fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        self.oauth_cookie_vault.list_authorized_cookies()
    }
}
