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
    ActorIdentity, AgentOAuthCookieVault, AuditEventKind, AuditOutcome, AuditRecord,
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
#[cfg(feature = "desktop-keyring")]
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

/// Zero-on-drop AEAD cipher state for sealing and unsealing [`ZeroizingOAuthCookieVault`]
/// entries inside `profile.redb`'s `profile_oauth_vault` table.
pub(crate) struct OAuthVaultCipher {
    master_secret: ZeroizingVaultPayload,
    keyring_backed: bool,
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
            master_secret,
            keyring_backed: false,
            skipped_unreadable_records: 0,
        })
    }

    /// Returns how many persisted `profile.redb` OAuth/cookie envelopes could not be unsealed
    /// during the most recent hydration pass (for example, legacy records sealed with an older
    /// key).
    #[must_use]
    pub(crate) const fn skipped_unreadable_records(&self) -> usize {
        self.skipped_unreadable_records
    }

    /// Resolves the vault master secret for this profile from [`browser_core::OsKeyringVault`]
    /// when `desktop-keyring` is active.
    ///
    /// - When `desktop-keyring` is active (`app.os_keyring_vault_active`), fails closed with an
    ///   explicit [`CoreError::ConfigError`] on any keyring lookup, approval, or storage failure
    ///   instead of silently downgrading to a predictable key.
    /// - When no OS keyring is active (headless, CI, or mobile without a platform keystore),
    ///   returns `Ok(None)` so `BrowserApp::oauth_cookie_vault` stays strictly in-memory and
    ///   refuses to persist OAuth secrets or authorized cookies to `profile.redb`.
    fn resolve(app: &BrowserApp) -> Result<Option<Self>, CoreError> {
        #[cfg(feature = "desktop-keyring")]
        if app.os_keyring_vault_active {
            let handle = browser_core::VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE)?;
            match app.byok_vault.get_key(TrustLevel::TrustedSystem, &handle) {
                Ok(browser_core::VaultAccessOutcome::Allowed(Some(existing))) => {
                    return Ok(Some(Self {
                        master_secret: ZeroizingVaultPayload::new(
                            existing.expose_secret().to_owned(),
                        ),
                        keyring_backed: true,
                        skipped_unreadable_records: 0,
                    }));
                }
                Ok(browser_core::VaultAccessOutcome::Allowed(None)) => {
                    let generated =
                        browser_migrator::generate_vault_master_secret_hex().map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to generate OAuth vault master key: {err}"
                            ))
                        })?;
                    let api_key = browser_core::SecretApiKey::new(generated.as_str())?;
                    match app
                        .byok_vault
                        .store_key(TrustLevel::TrustedSystem, &handle, api_key)
                    {
                        Ok(browser_core::VaultAccessOutcome::Allowed(())) => {
                            return Ok(Some(Self {
                                master_secret: generated,
                                keyring_backed: true,
                                skipped_unreadable_records: 0,
                            }));
                        }
                        Ok(browser_core::VaultAccessOutcome::RequireHumanApproval { reason }) => {
                            return Err(CoreError::ConfigError(format!(
                                "OS keyring requires approval before storing the OAuth vault master key: {reason}"
                            )));
                        }
                        Err(err) => {
                            return Err(CoreError::ConfigError(format!(
                                "failed to store OAuth vault master key in the OS keyring: {err}"
                            )));
                        }
                    }
                }
                Ok(browser_core::VaultAccessOutcome::RequireHumanApproval { reason }) => {
                    return Err(CoreError::ConfigError(format!(
                        "OS keyring requires approval before reading the OAuth vault master key: {reason}"
                    )));
                }
                Err(err) => {
                    return Err(CoreError::ConfigError(format!(
                        "failed to read OAuth vault master key from the OS keyring: {err}"
                    )));
                }
            }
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
        let envelope = seal_oauth_client_record(
            registration,
            client_secret,
            self.master_secret.as_str(),
            &aad,
        )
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
        let envelope = seal_authorized_cookie_record(
            metadata,
            cookie_value,
            self.master_secret.as_str(),
            &aad,
        )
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

        for (record_key, envelope_json) in records {
            if let Some(provider_id) = record_key.strip_prefix(OAUTH_RECORD_PREFIX) {
                let aad = format!("{OAUTH_AAD_PREFIX}{provider_id}");
                match unseal_oauth_client_record(&envelope_json, self.master_secret.as_str(), &aad)
                {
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
                match unseal_authorized_cookie_record(
                    &envelope_json,
                    self.master_secret.as_str(),
                    &aad,
                ) {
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
    let keyring_backed = cipher.keyring_backed;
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
        Some(existing_cipher) => Some(existing_cipher),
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
            if let Some(cipher) = self.oauth_vault_cipher.as_ref() {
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
            if let Some(cipher) = self.oauth_vault_cipher.as_ref() {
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
