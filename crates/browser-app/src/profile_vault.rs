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
}

impl OAuthVaultCipher {
    /// Resolves the vault master secret for this profile, preferring [`browser_core::OsKeyringVault`]
    /// when `desktop-keyring` is active and accessible, and falling back to a profile-scoped
    /// zeroizing secret for headless/CI/mobile runtimes.
    fn resolve(app: &BrowserApp) -> Result<Self, CoreError> {
        #[cfg(feature = "desktop-keyring")]
        if app.os_keyring_vault_active
            && let Ok(handle) = browser_core::VaultKeyHandle::new(OAUTH_MASTER_KEY_HANDLE)
        {
            if let Ok(browser_core::VaultAccessOutcome::Allowed(Some(existing))) =
                app.byok_vault.get_key(TrustLevel::TrustedSystem, &handle)
            {
                return Ok(Self {
                    master_secret: ZeroizingVaultPayload::new(existing.expose_secret().to_owned()),
                    keyring_backed: true,
                });
            }
            if let Ok(generated) = browser_migrator::generate_vault_master_secret_hex()
                && let Ok(api_key) = browser_core::SecretApiKey::new(generated.as_str())
                && matches!(
                    app.byok_vault
                        .store_key(TrustLevel::TrustedSystem, &handle, api_key),
                    Ok(browser_core::VaultAccessOutcome::Allowed(()))
                )
            {
                return Ok(Self {
                    master_secret: generated,
                    keyring_backed: true,
                });
            }
        }

        let scope = app
            .config_path
            .as_deref()
            .and_then(|path| path.parent())
            .map(|parent| parent.to_string_lossy().into_owned())
            .unwrap_or_else(|| "default-profile".to_owned());
        Ok(Self {
            master_secret: ZeroizingVaultPayload::new(format!(
                "rust-browser-profile-oauth-vault-v2:{scope}"
            )),
            keyring_backed: false,
        })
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
        &self,
        store: &RedbProfileStore,
        vault: &browser_core::authorization::ZeroizingOAuthCookieVault,
    ) -> Result<(usize, usize), CoreError> {
        let records = store.list_encrypted_oauth_records()?;
        let mut oauth_clients = 0usize;
        let mut cookies = 0usize;

        for (record_key, envelope_json) in records {
            if let Some(provider_id) = record_key.strip_prefix(OAUTH_RECORD_PREFIX) {
                let aad = format!("{OAUTH_AAD_PREFIX}{provider_id}");
                let (registration, secret) =
                    unseal_oauth_client_record(&envelope_json, self.master_secret.as_str(), &aad)
                        .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to unseal persisted OAuth client '{provider_id}': {err}"
                        ))
                    })?;
                vault.register_oauth_client(registration, secret)?;
                oauth_clients = oauth_clients.saturating_add(1);
            } else if let Some(cookie_id) = record_key.strip_prefix(COOKIE_RECORD_PREFIX) {
                let aad = format!("{COOKIE_AAD_PREFIX}{cookie_id}");
                let (metadata, value) = unseal_authorized_cookie_record(
                    &envelope_json,
                    self.master_secret.as_str(),
                    &aad,
                )
                .map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to unseal persisted authorized cookie '{cookie_id}': {err}"
                    ))
                })?;
                vault.store_authorized_cookie(metadata, value)?;
                cookies = cookies.saturating_add(1);
            }
        }

        Ok((oauth_clients, cookies))
    }
}

/// Attaches the unified `profile.redb` store to all governance subsystems (`BrowserActionLogStore`,
/// `PreAuthorizationStore`, `SessionHandoffWorkspace`, `MultiAgentBridge`) and hydrates encrypted
/// OAuth client secrets & authorized cookies into [`BrowserApp::oauth_cookie_vault`].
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

    let cipher = OAuthVaultCipher::resolve(app)?;
    let (hydrated_oauth_clients, hydrated_cookies) =
        cipher.hydrate_into(&store, &app.oauth_cookie_vault)?;
    let keyring_backed = cipher.keyring_backed;
    app.oauth_vault_cipher = Some(cipher);

    app.orchestrator.audit_sink().record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::TrustedSystem,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Allowed,
        format!(
            "attached unified profile.redb governance & encrypted OAuth vault (action_logs={hydrated_action_logs}, grants={hydrated_grants}, pruned_session_grants={pruned_session_grants}, handoffs={hydrated_handoffs}, bridge_bans={hydrated_bans}, oauth_clients={hydrated_oauth_clients}, cookies={hydrated_cookies}, keyring_backed={keyring_backed})"
        ),
    ));
    Ok(())
}

impl BrowserApp {
    /// Seals and persists an OAuth client registration + secret into `profile.redb` when a
    /// persistent profile store is attached.
    pub(crate) fn persist_oauth_client_if_attached(
        &self,
        registration: &OAuthClientRegistration,
        client_secret: &SecretOAuthClientSecret,
    ) -> Result<(), CoreError> {
        if let (Some(store), Some(cipher)) = (
            self.profile_store.as_ref(),
            self.oauth_vault_cipher.as_ref(),
        ) {
            registration.validate()?;
            let (key, envelope) = cipher.seal_oauth_client(registration, client_secret)?;
            store.put_encrypted_oauth_record(&key, &envelope)?;
        }
        Ok(())
    }

    /// Seals and persists an authorized cookie metadata + value into `profile.redb` when a
    /// persistent profile store is attached.
    pub(crate) fn persist_authorized_cookie_if_attached(
        &self,
        metadata: &AuthorizedCookieMetadata,
        cookie_value: &SecretCookieValue,
    ) -> Result<(), CoreError> {
        if let (Some(store), Some(cipher)) = (
            self.profile_store.as_ref(),
            self.oauth_vault_cipher.as_ref(),
        ) {
            metadata.validate()?;
            let (key, envelope) = cipher.seal_authorized_cookie(metadata, cookie_value)?;
            store.put_encrypted_oauth_record(&key, &envelope)?;
        }
        Ok(())
    }
}
