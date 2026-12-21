//! Unified `profile.redb` governance persistence adapters and AEAD-encrypted OAuth/cookie vault
//! hydration & write-through helpers for [`BrowserApp`].
//!
//! Per Dual Supervision ruling `[T-20261219-01]`, all profile governance state (redacted action
//! logs, pre-authorization grants/revocations, looped-agent handoff packets, multi-agent bridge
//! bans, and `Argon2id` + `XChaCha20Poly1305` encrypted OAuth client secrets / authorized cookies)
//! lives inside the unified `profile.redb` database — never in a separate `governance.redb`.

use std::collections::BTreeMap;
use std::sync::Arc;

use agent_mcp::{BridgeBanPersistenceBackend, HandoffPersistenceBackend};
use browser_core::{
    ActorIdentity, AgentOAuthCookieVault, ApiKeyVault, AuditEventKind, AuditOutcome, AuditRecord,
    AuthorizedCookieMetadata, CoreError, OAuthClientRegistration, RedbProfileStore, SecretApiKey,
    SecretCookieValue, SecretOAuthClientSecret, TrustLevel, VaultAccessOutcome, VaultKeyHandle,
};
use browser_migrator::{
    ZeroizingVaultPayload, seal_authorized_cookie_record, seal_oauth_client_record,
    unseal_authorized_cookie_record, unseal_oauth_client_record,
};

use crate::BrowserApp;

const OAUTH_RECORD_PREFIX: &str = "oauth:";
const COOKIE_RECORD_PREFIX: &str = "cookie:";
const OAUTH_AAD_PREFIX: &str = "profile-oauth-client:";
const COOKIE_AAD_PREFIX: &str = "profile-auth-cookie:";
const OAUTH_MASTER_KEY_HANDLE: &str = "profile/oauth-vault-master-key";

/// Adapter bridging [`RedbProfileStore`] into [`agent_mcp::SessionHandoffWorkspace`].
struct RedbHandoffBackend {
    store: Arc<RedbProfileStore>,
}

impl HandoffPersistenceBackend for RedbHandoffBackend {
    fn put_packet_json(
        &self,
        handoff_id: &str,
        packet_json: &str,
        next_seq: u64,
    ) -> Result<(), String> {
        self.store
            .put_handoff_packet_json(handoff_id, packet_json, next_seq)
            .map_err(|err| err.to_string())
    }

    fn remove_packet(&self, handoff_id: &str) -> Result<bool, String> {
        self.store
            .remove_handoff_packet(handoff_id)
            .map_err(|err| err.to_string())
    }

    fn clear_packets(&self) -> Result<usize, String> {
        self.store
            .clear_handoff_packets()
            .map_err(|err| err.to_string())
    }

    fn load_packets_json(&self) -> Result<(Vec<String>, u64), String> {
        self.store
            .load_handoff_packets_json()
            .map_err(|err| err.to_string())
    }
}

/// Adapter bridging [`RedbProfileStore`] into [`agent_mcp::MultiAgentBridge`].
struct RedbBridgeBanBackend {
    store: Arc<RedbProfileStore>,
}

impl BridgeBanPersistenceBackend for RedbBridgeBanBackend {
    fn put_ban(&self, participant_id: &str, reason: &str) -> Result<(), String> {
        self.store
            .put_bridge_ban(participant_id, reason)
            .map_err(|err| err.to_string())
    }

    fn remove_ban(&self, participant_id: &str) -> Result<bool, String> {
        self.store
            .remove_bridge_ban(participant_id)
            .map_err(|err| err.to_string())
    }

    fn list_bans(&self) -> Result<BTreeMap<String, String>, String> {
        self.store.list_bridge_bans().map_err(|err| err.to_string())
    }
}

enum OAuthVaultCipherState {
    #[cfg(feature = "desktop-keyring")]
    PendingKeyring {
        profile_master_vault: browser_core::OsKeyringVault,
    },
    Active {
        master_secret: ZeroizingVaultPayload,
        keyring_backed: bool,
        skipped_unreadable_records: usize,
        #[cfg(feature = "desktop-keyring")]
        profile_master_vault: Option<browser_core::OsKeyringVault>,
    },
}

/// Zero-on-drop AEAD cipher state for sealing and unsealing [`ZeroizingOAuthCookieVault`]
/// entries inside `profile.redb`'s `profile_oauth_vault` table.
pub(crate) struct OAuthVaultCipher {
    state: OAuthVaultCipherState,
}

impl OAuthVaultCipher {
    /// Stores a dedicated internal desktop [`browser_core::OsKeyringVault`] scoped to
    /// `<service_name>.profile-master` until `profile.redb` is attached and hydrated.
    #[cfg(feature = "desktop-keyring")]
    pub(crate) const fn pending_keyring(
        profile_master_vault: browser_core::OsKeyringVault,
    ) -> Self {
        Self {
            state: OAuthVaultCipherState::PendingKeyring {
                profile_master_vault,
            },
        }
    }

    /// Returns `true` when this cipher holds a resolved master key ready to seal/unseal records.
    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        matches!(self.state, OAuthVaultCipherState::Active { .. })
    }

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
                skipped_unreadable_records: 0,
                #[cfg(feature = "desktop-keyring")]
                profile_master_vault: None,
            },
        })
    }

    /// Returns how many persisted `profile.redb` OAuth/cookie envelopes could not be unsealed
    /// during the most recent hydration pass (for example, legacy records sealed with an older
    /// key).
    #[must_use]
    pub(crate) const fn skipped_unreadable_records(&self) -> usize {
        match &self.state {
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingKeyring { .. } => 0,
            OAuthVaultCipherState::Active {
                skipped_unreadable_records,
                ..
            } => *skipped_unreadable_records,
        }
    }

    #[must_use]
    const fn keyring_backed(&self) -> bool {
        match &self.state {
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingKeyring { .. } => false,
            OAuthVaultCipherState::Active { keyring_backed, .. } => *keyring_backed,
        }
    }

    fn active_master_secret(&self) -> Result<&str, CoreError> {
        match &self.state {
            OAuthVaultCipherState::Active { master_secret, .. } => Ok(master_secret.as_str()),
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingKeyring { .. } => Err(CoreError::ConfigError(
                "OAuth vault cipher is not yet hydrated from the isolated OS keyring".to_owned(),
            )),
        }
    }

    /// Resolves (or generates) the profile AEAD master key exclusively in `isolated_vault`,
    /// performing a one-time legacy migration from `app.byok_vault` under
    /// `profile/oauth-vault-master-key` when `isolated_vault` does not yet hold a key.
    ///
    /// The legacy entry is removed from `app.byok_vault` only after the write to `isolated_vault`
    /// succeeds, preserving returning desktop users' saved OAuth registrations and authorized
    /// cookies.
    pub(crate) fn resolve_from_isolated_vault(
        app: &BrowserApp,
        isolated_vault: &dyn ApiKeyVault,
    ) -> Result<Self, CoreError> {
        let handle = VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE)?;

        match isolated_vault.get_key(&handle) {
            Ok(Some(existing)) => {
                return Ok(Self {
                    state: OAuthVaultCipherState::Active {
                        master_secret: ZeroizingVaultPayload::new(
                            existing.expose_secret().to_owned(),
                        ),
                        keyring_backed: true,
                        skipped_unreadable_records: 0,
                        #[cfg(feature = "desktop-keyring")]
                        profile_master_vault: None,
                    },
                });
            }
            Ok(None) => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to read OAuth vault master key from the isolated OS keyring: {err}"
                )));
            }
        }

        // One-time fallback migration: check the legacy BYOK slot before generating a fresh key.
        match app.byok_vault.get_key(TrustLevel::TrustedSystem, &handle) {
            Ok(VaultAccessOutcome::Allowed(Some(legacy))) => {
                let migrated_payload =
                    ZeroizingVaultPayload::new(legacy.expose_secret().to_owned());
                isolated_vault.store_key(&handle, legacy).map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to migrate OAuth vault master key into the isolated OS keyring: {err}"
                    ))
                })?;

                // Remove the legacy BYOK entry only after confirmed write to the isolated vault.
                let legacy_removed = matches!(
                    app.byok_vault
                        .delete_key(TrustLevel::TrustedSystem, &handle),
                    Ok(VaultAccessOutcome::Allowed(true))
                );
                app.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::TrustedSystem,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "migrated legacy profile OAuth master key into isolated vault (legacy_removed={legacy_removed})"
                    ),
                ));

                return Ok(Self {
                    state: OAuthVaultCipherState::Active {
                        master_secret: migrated_payload,
                        keyring_backed: true,
                        skipped_unreadable_records: 0,
                        #[cfg(feature = "desktop-keyring")]
                        profile_master_vault: None,
                    },
                });
            }
            Ok(VaultAccessOutcome::Allowed(None)) => {}
            Ok(VaultAccessOutcome::RequireHumanApproval { reason }) => {
                return Err(CoreError::ConfigError(format!(
                    "OS keyring requires approval before checking legacy OAuth vault master key: {reason}"
                )));
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to check legacy OAuth vault master key in the OS keyring: {err}"
                )));
            }
        }

        let generated = browser_migrator::generate_vault_master_secret_hex().map_err(|err| {
            CoreError::ConfigError(format!("failed to generate OAuth vault master key: {err}"))
        })?;
        let api_key = SecretApiKey::new(generated.as_str())?;
        isolated_vault.store_key(&handle, api_key).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to store OAuth vault master key in the isolated OS keyring: {err}"
            ))
        })?;

        Ok(Self {
            state: OAuthVaultCipherState::Active {
                master_secret: generated,
                keyring_backed: true,
                skipped_unreadable_records: 0,
                #[cfg(feature = "desktop-keyring")]
                profile_master_vault: None,
            },
        })
    }

    /// Resolves the vault master secret for this profile from the dedicated internal
    /// [`browser_core::OsKeyringVault`] (`<service_name>.profile-master`) when `desktop-keyring`
    /// is active.
    ///
    /// - When `desktop-keyring` is active (`app.os_keyring_vault_active`), reads/writes the
    ///   profile master key exclusively in the isolated internal keyring vault, migrating any
    ///   legacy key from `app.byok_vault` once and deleting the legacy entry only after confirmed
    ///   write. Fails closed with [`CoreError::ConfigError`] on any keyring error instead of
    ///   silently downgrading to a predictable key.
    /// - When no OS keyring is active (headless, CI, or mobile without a platform keystore),
    ///   returns `Ok(None)` so `BrowserApp::oauth_cookie_vault` stays strictly in-memory and
    ///   refuses to persist OAuth secrets or authorized cookies to `profile.redb`.
    fn resolve(app: &mut BrowserApp) -> Result<Option<Self>, CoreError> {
        #[cfg(feature = "desktop-keyring")]
        if app.os_keyring_vault_active {
            let isolated_vault = match app.oauth_vault_cipher.take() {
                Some(Self {
                    state:
                        OAuthVaultCipherState::PendingKeyring {
                            profile_master_vault,
                        },
                }) => profile_master_vault,
                Some(Self {
                    state:
                        OAuthVaultCipherState::Active {
                            profile_master_vault: Some(profile_master_vault),
                            ..
                        },
                }) => profile_master_vault,
                _ => browser_core::OsKeyringVault::new(
                    crate::vault::profile_master_keyring_service_name(
                        browser_core::DEFAULT_KEYRING_SERVICE,
                    ),
                )?,
            };

            let mut resolved = Self::resolve_from_isolated_vault(app, &isolated_vault)?;
            if let OAuthVaultCipherState::Active {
                profile_master_vault,
                ..
            } = &mut resolved.state
            {
                *profile_master_vault = Some(isolated_vault);
            }
            return Ok(Some(resolved));
        }

        #[cfg(not(feature = "desktop-keyring"))]
        let _ = app;

        Ok(None)
    }

    fn seal_oauth_client(
        &self,
        registration: &OAuthClientRegistration,
        client_secret: &SecretOAuthClientSecret,
    ) -> Result<(String, String), CoreError> {
        let key = format!("{OAUTH_RECORD_PREFIX}{}", registration.provider_id);
        let aad = format!("{OAUTH_AAD_PREFIX}{}", registration.provider_id);
        let master_secret = self.active_master_secret()?;
        let envelope = seal_oauth_client_record(registration, client_secret, master_secret, &aad)
            .map_err(|err| {
            CoreError::ConfigError(format!("failed to seal OAuth client record: {err}"))
        })?;
        Ok((key, envelope))
    }

    fn seal_authorized_cookie(
        &self,
        metadata: &AuthorizedCookieMetadata,
        cookie_value: &SecretCookieValue,
    ) -> Result<(String, String), CoreError> {
        let key = format!("{COOKIE_RECORD_PREFIX}{}", metadata.cookie_id);
        let aad = format!("{COOKIE_AAD_PREFIX}{}", metadata.cookie_id);
        let master_secret = self.active_master_secret()?;
        let envelope = seal_authorized_cookie_record(metadata, cookie_value, master_secret, &aad)
            .map_err(|err| {
            CoreError::ConfigError(format!("failed to seal authorized cookie record: {err}"))
        })?;
        Ok((key, envelope))
    }

    fn hydrate_into(
        &mut self,
        store: &RedbProfileStore,
        vault: &browser_core::authorization::ZeroizingOAuthCookieVault,
    ) -> Result<(usize, usize, usize), CoreError> {
        let records = store.list_encrypted_oauth_records()?;
        let mut oauth_clients = 0usize;
        let mut cookies = 0usize;
        let mut skipped_unreadable = 0usize;

        let (master_secret, skipped_slot) = match &mut self.state {
            OAuthVaultCipherState::Active {
                master_secret,
                skipped_unreadable_records,
                ..
            } => (master_secret.as_str(), skipped_unreadable_records),
            #[cfg(feature = "desktop-keyring")]
            OAuthVaultCipherState::PendingKeyring { .. } => {
                return Err(CoreError::ConfigError(
                    "OAuth vault cipher is not yet hydrated from the isolated OS keyring"
                        .to_owned(),
                ));
            }
        };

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

        *skipped_slot = skipped_unreadable;
        Ok((oauth_clients, cookies, skipped_unreadable))
    }
}

/// Formats a plain-language warning for unreadable/legacy persisted OAuth or cookie envelopes.
#[must_use]
pub(crate) fn format_legacy_envelope_reauth_warning(skipped_unreadable: usize) -> String {
    format!(
        "Skipped {skipped_unreadable} saved OAuth or cookie record(s) in profile.redb that could not be unlocked with the current vault key (for example, legacy records saved before OS keyring protection). Please sign in again to re-authenticate."
    )
}

/// Plain-language notice emitted when no OS keyring or explicit vault master key is configured.
pub(crate) const EPHEMERAL_OAUTH_VAULT_WARNING: &str = "No OS keyring or explicit vault master key is configured; OAuth client secrets and authorized cookies will stay in memory for this session only and will not be saved to disk.";

fn hydrate_with_cipher_and_audit(
    app: &mut BrowserApp,
    store: &RedbProfileStore,
    mut cipher: OAuthVaultCipher,
) -> Result<(usize, usize, usize, bool), CoreError> {
    let (hydrated_oauth_clients, hydrated_cookies, skipped_unreadable) =
        cipher.hydrate_into(store, &app.oauth_cookie_vault)?;
    let keyring_backed = cipher.keyring_backed();
    app.oauth_vault_cipher = Some(cipher);

    if skipped_unreadable > 0 {
        app.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format_legacy_envelope_reauth_warning(skipped_unreadable),
        ));
    }

    Ok((
        hydrated_oauth_clients,
        hydrated_cookies,
        skipped_unreadable,
        keyring_backed,
    ))
}

/// Attaches the unified `profile.redb` store to all governance subsystems (`BrowserActionLogStore`,
/// `PreAuthorizationStore`, `SessionHandoffWorkspace`, `MultiAgentBridge`) and hydrates encrypted
/// OAuth client secrets & authorized cookies into [`BrowserApp::oauth_cookie_vault`] when a real
/// OS keyring or explicit caller-supplied vault master key is configured.
pub(crate) fn attach_governance_and_oauth_vault(
    app: &mut BrowserApp,
    store: Arc<RedbProfileStore>,
) -> Result<(), CoreError> {
    let hydrated_action_logs = app
        .orchestrator
        .action_log_store()
        .attach_profile_store(Arc::clone(&store))?;

    let (hydrated_grants, pruned_session_grants) = app
        .orchestrator
        .pre_authorization_store()
        .attach_profile_store(Arc::clone(&store))?;

    let hydrated_handoffs = app
        .orchestrator
        .session_handoff_workspace()
        .attach_persistence(Arc::new(RedbHandoffBackend {
            store: Arc::clone(&store),
        }))
        .map_err(CoreError::ConfigError)?;

    let hydrated_bans = app
        .orchestrator
        .multi_agent_bridge()
        .attach_ban_persistence(Arc::new(RedbBridgeBanBackend {
            store: Arc::clone(&store),
        }))
        .map_err(CoreError::ConfigError)?;

    let resolved_cipher = match app.oauth_vault_cipher.take() {
        Some(existing_cipher) if existing_cipher.is_active() => Some(existing_cipher),
        pending => {
            app.oauth_vault_cipher = pending;
            OAuthVaultCipher::resolve(app)?
        }
    };

    let (hydrated_oauth_clients, hydrated_cookies, skipped_unreadable, keyring_backed) =
        if let Some(cipher) = resolved_cipher {
            hydrate_with_cipher_and_audit(app, &store, cipher)?
        } else {
            app.oauth_vault_cipher = None;
            app.orchestrator.audit_sink().record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::TrustedSystem,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                EPHEMERAL_OAUTH_VAULT_WARNING,
            ));
            (0, 0, 0, false)
        };

    app.orchestrator.audit_sink().record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::TrustedSystem,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Allowed,
        format!(
            "attached unified profile.redb governance & OAuth vault (action_logs={hydrated_action_logs}, grants={hydrated_grants}, pruned_session_grants={pruned_session_grants}, handoffs={hydrated_handoffs}, bridge_bans={hydrated_bans}, oauth_clients={hydrated_oauth_clients}, cookies={hydrated_cookies}, skipped_unreadable={skipped_unreadable}, keyring_backed={keyring_backed}, persistence_enabled={})",
            app.oauth_vault_cipher.is_some()
        ),
    ));
    Ok(())
}

/// Re-resolves and hydrates [`BrowserApp::oauth_vault_cipher`] against an already-attached
/// `profile.redb` store after an OS keyring or explicit vault master key is configured.
pub(crate) fn rehydrate_oauth_vault_for_attached_store(
    app: &mut BrowserApp,
    store: Arc<RedbProfileStore>,
    explicit_cipher: Option<OAuthVaultCipher>,
) -> Result<(), CoreError> {
    let cipher = match explicit_cipher {
        Some(explicit) => Some(explicit),
        None => OAuthVaultCipher::resolve(app)?,
    };

    if let Some(cipher) = cipher {
        let (hydrated_oauth_clients, hydrated_cookies, skipped_unreadable, keyring_backed) =
            hydrate_with_cipher_and_audit(app, &store, cipher)?;
        app.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "hydrated encrypted OAuth vault for attached profile.redb (oauth_clients={hydrated_oauth_clients}, cookies={hydrated_cookies}, skipped_unreadable={skipped_unreadable}, keyring_backed={keyring_backed})"
            ),
        ));
    }

    Ok(())
}

impl BrowserApp {
    /// Seals and persists an OAuth client registration + secret into `profile.redb` when both a
    /// persistent profile store and a real vault master key cipher are attached.
    pub(crate) fn persist_oauth_client_if_attached(
        &self,
        registration: &OAuthClientRegistration,
        client_secret: &SecretOAuthClientSecret,
    ) -> Result<(), CoreError> {
        if let Some(store) = self.profile_store.as_ref() {
            if let Some(cipher) = self
                .oauth_vault_cipher
                .as_ref()
                .filter(|cipher| cipher.is_active())
            {
                registration.validate()?;
                let (key, envelope) = cipher.seal_oauth_client(registration, client_secret)?;
                store.put_encrypted_oauth_record(&key, &envelope)?;
            } else {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::TrustedSystem,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    "Kept OAuth client secret in memory only because no OS keyring or explicit vault master key is configured.",
                ));
            }
        }
        Ok(())
    }

    /// Seals and persists an authorized cookie metadata + value into `profile.redb` when both a
    /// persistent profile store and a real vault master key cipher are attached.
    pub(crate) fn persist_authorized_cookie_if_attached(
        &self,
        metadata: &AuthorizedCookieMetadata,
        cookie_value: &SecretCookieValue,
    ) -> Result<(), CoreError> {
        if let Some(store) = self.profile_store.as_ref() {
            if let Some(cipher) = self
                .oauth_vault_cipher
                .as_ref()
                .filter(|cipher| cipher.is_active())
            {
                metadata.validate()?;
                let (key, envelope) = cipher.seal_authorized_cookie(metadata, cookie_value)?;
                store.put_encrypted_oauth_record(&key, &envelope)?;
            } else {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::TrustedSystem,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    "Kept authorized cookie in memory only because no OS keyring or explicit vault master key is configured.",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{BrowserConfig, ViewportSize};

    use super::*;
    use crate::AppHostTarget;

    struct FailingStoreVault;

    impl ApiKeyVault for FailingStoreVault {
        fn store_key(
            &self,
            _handle: &VaultKeyHandle,
            _secret: SecretApiKey,
        ) -> Result<(), CoreError> {
            Err(CoreError::ConfigError(
                "simulated isolated keyring write error".to_owned(),
            ))
        }

        fn get_key(&self, _handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
            Ok(None)
        }

        fn delete_key(&self, _handle: &VaultKeyHandle) -> Result<bool, CoreError> {
            Ok(false)
        }

        fn contains_key(&self, _handle: &VaultKeyHandle) -> Result<bool, CoreError> {
            Ok(false)
        }
    }

    #[test]
    fn failed_isolated_write_does_not_delete_legacy_byok_master_key() {
        let app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 800, 1.0),
        );
        let handle = VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE).expect("valid master handle");
        let legacy_material =
            browser_migrator::generate_vault_master_secret_hex().expect("generate legacy key");
        app.byok_vault
            .store_key(
                TrustLevel::TrustedSystem,
                &handle,
                SecretApiKey::new(legacy_material.as_str()).expect("valid api key"),
            )
            .expect("seed legacy slot");

        let result = OAuthVaultCipher::resolve_from_isolated_vault(&app, &FailingStoreVault);
        assert!(matches!(result, Err(CoreError::ConfigError(_))));

        // Legacy entry must still be intact because the isolated write was not confirmed.
        assert!(matches!(
            app.byok_vault
                .contains_key(TrustLevel::TrustedSystem, &handle),
            Ok(VaultAccessOutcome::Allowed(true))
        ));
    }
}
