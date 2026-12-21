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
    AuthorizedCookieMetadata, CoreError, OAuthClientRegistration, RedbProfileStore,
    SecretCookieValue, SecretOAuthClientSecret, TrustLevel,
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

/// Zero-on-drop AEAD cipher state for sealing and unsealing [`ZeroizingOAuthCookieVault`]
/// entries inside `profile.redb`'s `profile_oauth_vault` table.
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

    fn active_master_secret(&self) -> Result<(&str, bool), CoreError> {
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
    fn resolve_if_pending(self, app: &BrowserApp) -> Result<Option<Self>, CoreError> {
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
    fn resolve(app: &BrowserApp) -> Result<Option<Self>, CoreError> {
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

    fn seal_oauth_client(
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

    fn seal_authorized_cookie(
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

    fn hydrate_into(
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

/// Resolves the profile AEAD master key from `internal_vault`, performing a safe one-time
/// migration from any legacy `profile/oauth-vault-master-key` entry in `legacy_byok_vault`.
///
/// Never logs raw key bytes in error messages or audit records.
fn resolve_or_migrate_master_key<V: browser_core::ApiKeyVault>(
    internal_vault: &dyn browser_core::ApiKeyVault,
    legacy_byok_vault: &browser_core::TaintGuardedVault<V, browser_core::DefaultTaintFirewall>,
    audit_sink: &dyn browser_core::AuditSink,
) -> Result<ZeroizingVaultPayload, CoreError> {
    let handle = browser_core::VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE)?;

    // 1. Check the isolated internal keyring namespace first.
    match internal_vault.get_key(&handle) {
        Ok(Some(existing)) => {
            return Ok(ZeroizingVaultPayload::new(
                existing.expose_secret().to_owned(),
            ));
        }
        Ok(None) => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to read OAuth vault master key from the isolated OS keyring: {err}"
            )));
        }
    }

    // 2. One-time legacy fallback migration from the shared BYOK vault namespace.
    match legacy_byok_vault.get_key(TrustLevel::TrustedSystem, &handle) {
        Ok(browser_core::VaultAccessOutcome::Allowed(Some(legacy_entry))) => {
            let to_store = browser_core::SecretApiKey::new(legacy_entry.expose_secret())?;
            internal_vault.store_key(&handle, to_store).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to migrate OAuth vault master key into the isolated OS keyring: {err}"
                ))
            })?;

            // Confirm the migrated entry is persisted and readable from the isolated vault
            // before removing the legacy entry from the user-facing BYOK namespace.
            let confirmed = match internal_vault.get_key(&handle) {
                Ok(Some(read_back))
                    if read_back.expose_secret() == legacy_entry.expose_secret() =>
                {
                    ZeroizingVaultPayload::new(read_back.expose_secret().to_owned())
                }
                Ok(_) => {
                    return Err(CoreError::ConfigError(
                        "failed to confirm migrated OAuth vault master key in the isolated OS keyring"
                            .to_owned(),
                    ));
                }
                Err(err) => {
                    return Err(CoreError::ConfigError(format!(
                        "failed to confirm migrated OAuth vault master key in the isolated OS keyring: {err}"
                    )));
                }
            };

            let legacy_removed = match legacy_byok_vault
                .delete_key(TrustLevel::TrustedSystem, &handle)
            {
                Ok(browser_core::VaultAccessOutcome::Allowed(deleted)) => deleted,
                Ok(browser_core::VaultAccessOutcome::RequireHumanApproval { .. }) | Err(_) => false,
            };

            audit_sink.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::TrustedSystem,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                format!(
                    "migrated profile OAuth vault master key to isolated OS keyring namespace (legacy_removed={legacy_removed})"
                ),
            ));

            Ok(confirmed)
        }
        Ok(browser_core::VaultAccessOutcome::Allowed(None)) => {
            let generated =
                browser_migrator::generate_vault_master_secret_hex().map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to generate OAuth vault master key: {err}"
                    ))
                })?;
            let api_key = browser_core::SecretApiKey::new(generated.as_str())?;
            internal_vault.store_key(&handle, api_key).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to store OAuth vault master key in the isolated OS keyring: {err}"
                ))
            })?;
            Ok(generated)
        }
        Ok(browser_core::VaultAccessOutcome::RequireHumanApproval { reason }) => {
            Err(CoreError::ConfigError(format!(
                "OS keyring requires approval before checking legacy OAuth vault master key: {reason}"
            )))
        }
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to check legacy OAuth vault master key in the OS keyring: {err}"
        ))),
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
    let (_, keyring_backed) = cipher.active_master_secret()?;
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
        Some(existing_cipher) => existing_cipher.resolve_if_pending(app)?,
        None => OAuthVaultCipher::resolve(app)?,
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
        None => match app.oauth_vault_cipher.take() {
            Some(existing) => existing.resolve_if_pending(app)?,
            None => OAuthVaultCipher::resolve(app)?,
        },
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
    use browser_core::{
        ApiKeyVault, AuditSink, BrowserConfig, DefaultTaintFirewall, InMemoryAuditSink,
        SecretApiKey, TaintGuardedVault, TrustLevel, VaultAccessOutcome, VaultKeyHandle,
        ViewportSize, ZeroizingMemoryVault,
    };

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

    #[test]
    fn resolve_or_migrate_generates_key_exclusively_in_isolated_internal_vault() {
        let internal_vault = ZeroizingMemoryVault::new();
        let legacy_byok_vault =
            TaintGuardedVault::new(ZeroizingMemoryVault::new(), DefaultTaintFirewall::new(true));
        let audit_sink = InMemoryAuditSink::new();
        let handle = VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE).expect("valid internal handle");

        let resolved =
            resolve_or_migrate_master_key(&internal_vault, &legacy_byok_vault, &audit_sink)
                .expect("generate master material in isolated vault");
        assert!(!resolved.as_str().is_empty());

        // Stored exclusively in internal_vault; legacy_byok_vault stays completely empty.
        assert!(
            internal_vault
                .contains_key(&handle)
                .expect("check internal vault")
        );
        assert_eq!(
            legacy_byok_vault
                .contains_key(TrustLevel::TrustedSystem, &handle)
                .expect("check legacy vault"),
            VaultAccessOutcome::Allowed(false)
        );
        assert!(matches!(
            legacy_byok_vault
                .get_key(TrustLevel::TrustedSystem, &handle)
                .expect("read legacy vault"),
            VaultAccessOutcome::Allowed(None)
        ));

        // Subsequent resolves return the exact same key from internal_vault.
        let resolved_again =
            resolve_or_migrate_master_key(&internal_vault, &legacy_byok_vault, &audit_sink)
                .expect("re-read isolated vault");
        assert!(resolved_again.as_str() == resolved.as_str());
    }

    #[test]
    fn resolve_or_migrate_performs_one_time_legacy_migration_and_removes_legacy_entry() {
        let internal_vault = ZeroizingMemoryVault::new();
        let legacy_byok_vault =
            TaintGuardedVault::new(ZeroizingMemoryVault::new(), DefaultTaintFirewall::new(true));
        let audit_sink = InMemoryAuditSink::new();
        let handle = VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE).expect("valid internal handle");

        let legacy_material = browser_migrator::generate_vault_master_secret_hex()
            .expect("generate legacy test material");
        let legacy_copy = legacy_material.as_str().to_owned();
        legacy_byok_vault
            .store_key(
                TrustLevel::TrustedSystem,
                &handle,
                SecretApiKey::new(legacy_material.as_str()).expect("valid api key"),
            )
            .expect("seed legacy key in shared byok vault");

        let migrated =
            resolve_or_migrate_master_key(&internal_vault, &legacy_byok_vault, &audit_sink)
                .expect("migrate legacy key to isolated vault");
        assert!(migrated.as_str() == legacy_copy);

        // Isolated internal vault now holds the migrated material.
        let stored_internal = internal_vault
            .get_key(&handle)
            .expect("read internal vault")
            .expect("migrated entry present");
        assert!(stored_internal.expose_secret() == legacy_copy);

        // Legacy BYOK vault no longer holds the master material after confirmation.
        assert!(matches!(
            legacy_byok_vault
                .get_key(TrustLevel::TrustedSystem, &handle)
                .expect("verify legacy removed"),
            VaultAccessOutcome::Allowed(None)
        ));

        // Redacted migration audit record emitted with zero raw material leaked.
        let records = audit_sink.snapshot();
        assert!(
            records.iter().any(|r| r
                .summary
                .contains("migrated profile OAuth vault master key")
                && r.summary.contains("legacy_removed=true")
                && !r.summary.contains(&legacy_copy)),
            "expected redacted migration audit record"
        );
    }
}
