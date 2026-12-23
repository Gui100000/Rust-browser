//! Governance subsystem attachment, encrypted OAuth/cookie vault hydration, and write-through
//! persistence helpers for [`BrowserApp`].

use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuthorizedCookieMetadata, CoreError,
    OAuthClientRegistration, RedbProfileStore, SecretCookieValue, SecretOAuthClientSecret,
    TrustLevel,
};

use super::adapters::{RedbBridgeBanBackend, RedbHandoffBackend};
use super::cipher::OAuthVaultCipher;
use crate::BrowserApp;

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
