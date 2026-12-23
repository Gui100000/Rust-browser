//! Zero-on-drop AEAD cipher state for sealing and unsealing persisted OAuth client secrets and
//! authorized cookies inside `profile.redb`.

use browser_core::{
    AgentOAuthCookieVault, ApiKeyVault, AuthorizedCookieMetadata, CoreError,
    OAuthClientRegistration, RedbProfileStore, SecretCookieValue, SecretOAuthClientSecret,
};
use browser_migrator::{
    ZeroizingVaultPayload, seal_authorized_cookie_record, seal_oauth_client_record,
    unseal_authorized_cookie_record, unseal_oauth_client_record,
};

use super::key_migration::resolve_or_migrate_master_key;
use crate::BrowserApp;

const OAUTH_RECORD_PREFIX: &str = "oauth:";
const COOKIE_RECORD_PREFIX: &str = "cookie:";
const OAUTH_AAD_PREFIX: &str = "profile-oauth-client:";
const COOKIE_AAD_PREFIX: &str = "profile-auth-cookie:";

/// Internal state of [`OAuthVaultCipher`].
enum OAuthVaultCipherState {
    /// Active zero-on-drop master secret ready for sealing and unsealing `profile.redb` records.
    Active {
        master_secret: ZeroizingVaultPayload,
        keyring_backed: bool,
    },
    /// Deferred isolated internal OS keyring vault (`<service_name>.profile-master`) configured
    /// before `profile.redb` is attached, avoiding OS keyring daemon IPC until profile hydration.
    #[cfg(feature = "desktop-keyring")]
    PendingOsKeyring {
        internal_vault: browser_core::OsKeyringVault,
    },
}

/// Zero-on-drop AEAD cipher state for sealing and unsealing
/// [`browser_core::authorization::ZeroizingOAuthCookieVault`] entries inside `profile.redb`'s
/// `profile_oauth_vault` table.
pub(crate) struct OAuthVaultCipher {
    state: OAuthVaultCipherState,
    skipped_unreadable_records: usize,
}

impl OAuthVaultCipher {
    /// Constructs a cipher from an explicit caller-provided or platform-keystore-backed zeroizing
    /// master key.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the supplied master key is empty or whitespace-only.
    pub(crate) fn from_explicit_master_key(
        master_secret: ZeroizingVaultPayload,
    ) -> Result<Self, CoreError> {
        if master_secret.as_str().trim().is_empty() {
            return Err(CoreError::ConfigError(
                "OAuth vault master key must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            state: OAuthVaultCipherState::Active {
                master_secret,
                keyring_backed: false,
            },
            skipped_unreadable_records: 0,
        })
    }

    /// Constructs a deferred cipher backed by a dedicated internal [`browser_core::OsKeyringVault`]
    /// scoped to `<service_name>.profile-master`, resolved on profile attachment or rehydration.
    #[cfg(feature = "desktop-keyring")]
    pub(crate) const fn pending_os_keyring(internal_vault: browser_core::OsKeyringVault) -> Self {
        Self {
            state: OAuthVaultCipherState::PendingOsKeyring { internal_vault },
            skipped_unreadable_records: 0,
        }
    }

    /// Returns `true` when this cipher already holds an active resolved master key.
    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        matches!(self.state, OAuthVaultCipherState::Active { .. })
    }

    /// Returns how many persisted `profile.redb` OAuth/cookie envelopes could not be unsealed
    /// during the most recent hydration pass (for example, legacy records sealed with an older
    /// key).
    #[must_use]
    pub(crate) const fn skipped_unreadable_records(&self) -> usize {
        self.skipped_unreadable_records
    }

    pub(super) fn active_master_secret(&self) -> Result<(&str, bool), CoreError> {
        match &self.state {
            OAuthVaultCipherState::Active {
                master_secret,
                keyring_backed,
            } => Ok((master_secret.as_str(), *keyring_backed)),
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingOsKeyring { .. } => Err(CoreError::ConfigError(
                "OAuth vault master key has not been resolved from the isolated OS keyring yet"
                    .to_owned(),
            )),
        }
    }

    /// Resolves (or generates) the profile AEAD master key exclusively in `isolated_vault`,
    /// performing a one-time legacy migration from `app.byok_vault` under
    /// `profile/oauth-vault-master-key` when `isolated_vault` does not yet hold a key.
    pub(crate) fn resolve_from_isolated_vault(
        app: &BrowserApp,
        isolated_vault: &dyn ApiKeyVault,
    ) -> Result<Self, CoreError> {
        let master_secret = resolve_or_migrate_master_key(
            isolated_vault,
            app.byok_vault.as_ref(),
            app.orchestrator.audit_sink(),
        )?;
        Ok(Self {
            state: OAuthVaultCipherState::Active {
                master_secret,
                keyring_backed: true,
            },
            skipped_unreadable_records: 0,
        })
    }

    /// Resolves a pending isolated OS keyring cipher into an active cipher, or returns an already
    /// active explicit cipher unchanged.
    pub(super) fn resolve_if_pending(self, app: &BrowserApp) -> Result<Option<Self>, CoreError> {
        #[cfg(not(feature = "desktop-keyring"))]
        let _ = app;
        match self.state {
            OAuthVaultCipherState::Active { .. } => Ok(Some(self)),
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingOsKeyring { internal_vault } => {
                let master_secret = resolve_or_migrate_master_key(
                    &internal_vault,
                    app.byok_vault.as_ref(),
                    app.orchestrator.audit_sink(),
                )?;
                Ok(Some(Self {
                    state: OAuthVaultCipherState::Active {
                        master_secret,
                        keyring_backed: true,
                    },
                    skipped_unreadable_records: 0,
                }))
            }
        }
    }

    /// Resolves the vault master secret for this profile from an isolated internal
    /// [`browser_core::OsKeyringVault`] (`<service_name>.profile-master`) when `desktop-keyring`
    /// is active.
    ///
    /// - When `desktop-keyring` is active (`app.os_keyring_vault_active`), reads from the isolated
    ///   internal keyring service first, performs a safe one-time migration from any legacy
    ///   `profile/oauth-vault-master-key` entry in `app.byok_vault` (deleting the legacy entry
    ///   after read-back confirmation), or generates a fresh high-entropy key stored exclusively
    ///   in the isolated internal keyring service.
    /// - Fails closed with an explicit [`CoreError::ConfigError`] on any keyring lookup, approval,
    ///   confirmation, or storage failure instead of silently downgrading to a predictable key.
    /// - When no OS keyring is active (headless, CI, or mobile without a platform keystore),
    ///   returns `Ok(None)` so `BrowserApp::oauth_cookie_vault` stays strictly in-memory and
    ///   refuses to persist OAuth secrets or authorized cookies to `profile.redb`.
    pub(super) fn resolve(app: &BrowserApp) -> Result<Option<Self>, CoreError> {
        #[cfg(feature = "desktop-keyring")]
        if app.os_keyring_vault_active {
            let service_name = crate::vault::profile_master_keyring_service_name(
                browser_core::DEFAULT_KEYRING_SERVICE,
            );
            let internal_vault = browser_core::OsKeyringVault::new(service_name)?;
            let master_secret = resolve_or_migrate_master_key(
                &internal_vault,
                app.byok_vault.as_ref(),
                app.orchestrator.audit_sink(),
            )?;
            return Ok(Some(Self {
                state: OAuthVaultCipherState::Active {
                    master_secret,
                    keyring_backed: true,
                },
                skipped_unreadable_records: 0,
            }));
        }

        #[cfg(not(feature = "desktop-keyring"))]
        let _ = app;

        Ok(None)
    }

    pub(super) fn seal_oauth_client(
        &self,
        registration: &OAuthClientRegistration,
        client_secret: &SecretOAuthClientSecret,
    ) -> Result<(String, String), CoreError> {
        let (master_secret, _) = self.active_master_secret()?;
        let key = format!("{OAUTH_RECORD_PREFIX}{}", registration.provider_id);
        let aad = format!("{OAUTH_AAD_PREFIX}{}", registration.provider_id);
        let envelope = seal_oauth_client_record(registration, client_secret, master_secret, &aad)
            .map_err(|err| {
            CoreError::ConfigError(format!("failed to seal OAuth client record: {err}"))
        })?;
        Ok((key, envelope))
    }

    pub(super) fn seal_authorized_cookie(
        &self,
        metadata: &AuthorizedCookieMetadata,
        cookie_value: &SecretCookieValue,
    ) -> Result<(String, String), CoreError> {
        let (master_secret, _) = self.active_master_secret()?;
        let key = format!("{COOKIE_RECORD_PREFIX}{}", metadata.cookie_id);
        let aad = format!("{COOKIE_AAD_PREFIX}{}", metadata.cookie_id);
        let envelope = seal_authorized_cookie_record(metadata, cookie_value, master_secret, &aad)
            .map_err(|err| {
            CoreError::ConfigError(format!("failed to seal authorized cookie record: {err}"))
        })?;
        Ok((key, envelope))
    }

    pub(super) fn hydrate_into(
        &mut self,
        store: &RedbProfileStore,
        vault: &browser_core::authorization::ZeroizingOAuthCookieVault,
    ) -> Result<(usize, usize, usize), CoreError> {
        let (master_secret, _) = self.active_master_secret()?;
        let records = store.list_encrypted_oauth_records()?;
        let mut oauth_clients = 0usize;
        let mut cookies = 0usize;
        let mut skipped_unreadable = 0usize;

        for (record_key, envelope_json) in records {
            if let Some(provider_id) = record_key.strip_prefix(OAUTH_RECORD_PREFIX) {
                let aad = format!("{OAUTH_AAD_PREFIX}{provider_id}");
                match unseal_oauth_client_record(&envelope_json, master_secret, &aad) {
                    Ok((registration, secret)) => {
                        vault.register_oauth_client(registration, secret)?;
                        oauth_clients = oauth_clients.saturating_add(1);
                    }
                    Err(_) => {
                        skipped_unreadable = skipped_unreadable.saturating_add(1);
                    }
                }
            } else if let Some(cookie_id) = record_key.strip_prefix(COOKIE_RECORD_PREFIX) {
                let aad = format!("{COOKIE_AAD_PREFIX}{cookie_id}");
                match unseal_authorized_cookie_record(&envelope_json, master_secret, &aad) {
                    Ok((metadata, value)) => {
                        vault.store_authorized_cookie(metadata, value)?;
                        cookies = cookies.saturating_add(1);
                    }
                    Err(_) => {
                        skipped_unreadable = skipped_unreadable.saturating_add(1);
                    }
                }
            }
        }

        self.skipped_unreadable_records = skipped_unreadable;
        Ok((oauth_clients, cookies, skipped_unreadable))
    }
}
