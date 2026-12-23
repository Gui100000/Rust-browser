//! Vault backend inspection, OS keyring attachment, and profile master-key configuration for
//! [`BrowserApp`].

#[cfg(any(feature = "desktop-keyring", feature = "persistence"))]
use std::sync::Arc;

#[cfg(feature = "persistence")]
use browser_core::ApiKeyVault;
#[cfg(feature = "desktop-keyring")]
use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TrustLevel};
use browser_core::{CoreError, DefaultTaintFirewall, TaintGuardedVault};

#[cfg(feature = "desktop-keyring")]
use crate::AppHostTarget;
use crate::BrowserApp;

use super::backend::ByokVaultBackend;
use super::policy::{
    RESERVED_HANDLE_ERROR_MESSAGE, is_reserved_internal_vault_handle,
    profile_master_keyring_service_name,
};

impl BrowserApp {
    /// Returns a shared reference to the wired fail-closed BYOK [`TaintGuardedVault`].
    #[must_use]
    pub fn byok_vault(&self) -> &TaintGuardedVault<ByokVaultBackend, DefaultTaintFirewall> {
        self.byok_vault.as_ref()
    }

    /// Returns `true` when the BYOK vault is backed by a desktop `browser_core::OsKeyringVault`.
    #[must_use]
    pub const fn is_os_keyring_vault_active(&self) -> bool {
        self.os_keyring_vault_active
    }

    /// Returns the isolated OS keyring service name derived from `service_name` for storing
    /// the internal profile AEAD master key separately from user BYOK API keys.
    #[must_use]
    pub fn profile_master_keyring_service_name(service_name: &str) -> String {
        profile_master_keyring_service_name(service_name)
    }

    /// Validates that a caller-supplied BYOK key handle does not target a reserved internal
    /// namespace (such as `profile/` or `internal/`), trimming whitespace and ASCII-lowercasing
    /// before checking.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the handle targets a reserved internal namespace.
    pub fn validate_byok_key_handle(raw_handle: &str) -> Result<(), CoreError> {
        if is_reserved_internal_vault_handle(raw_handle) {
            return Err(CoreError::ConfigError(
                RESERVED_HANDLE_ERROR_MESSAGE.to_owned(),
            ));
        }
        Ok(())
    }

    /// Replaces the in-memory BYOK vault with a desktop [`browser_core::OsKeyringVault`] scoped
    /// to `service_name`, wrapped in [`TaintGuardedVault`], and attaches a dedicated internal
    /// [`browser_core::OsKeyringVault`] scoped to `<service_name>.profile-master` for the
    /// profile AEAD master key.
    ///
    /// Non-desktop host targets ([`AppHostTarget::Android`] and [`AppHostTarget::Ios`]) fail
    /// closed with [`CoreError::TaintBlocked`].
    ///
    /// # Errors
    /// - Returns [`CoreError::TaintBlocked`] if `self.host_target != AppHostTarget::Desktop`.
    /// - Returns [`CoreError::ConfigError`] if `service_name` is empty or contains control
    ///   characters.
    #[cfg(feature = "desktop-keyring")]
    pub fn with_os_keyring_vault(
        mut self,
        service_name: impl Into<String>,
    ) -> Result<Self, CoreError> {
        if self.host_target != AppHostTarget::Desktop {
            return Err(CoreError::TaintBlocked(
                "OsKeyringVault is only available on AppHostTarget::Desktop".to_owned(),
            ));
        }
        let vault = browser_core::OsKeyringVault::new(service_name)?;
        let service_label = vault.service_name().to_owned();
        let profile_master_service = profile_master_keyring_service_name(&service_label);
        let profile_master_vault =
            browser_core::OsKeyringVault::new(profile_master_service.clone())?;
        self.byok_vault = Arc::new(TaintGuardedVault::new(
            ByokVaultBackend::OsKeyring(vault),
            DefaultTaintFirewall::new(self.config.privacy.strict_taint_firewall),
        ));
        self.orchestrator.set_byok_vault(
            Arc::clone(&self.byok_vault) as Arc<dyn browser_core::ByokCredentialVerifier>
        );
        self.os_keyring_vault_active = true;
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "attached desktop OsKeyringVault service={service_label} profile_master_service={profile_master_service}"
            ),
        ));
        #[cfg(feature = "persistence")]
        if let Some(store) = self.profile_store.as_ref().map(Arc::clone) {
            self.oauth_vault_cipher = Some(
                crate::profile_vault::OAuthVaultCipher::pending_os_keyring(profile_master_vault),
            );
            crate::profile_vault::rehydrate_oauth_vault_for_attached_store(&mut self, store, None)?;
        } else if self
            .oauth_vault_cipher
            .as_ref()
            .is_none_or(|cipher| !cipher.is_active())
        {
            self.oauth_vault_cipher = Some(
                crate::profile_vault::OAuthVaultCipher::pending_os_keyring(profile_master_vault),
            );
        }
        #[cfg(not(feature = "persistence"))]
        drop(profile_master_vault);
        Ok(self)
    }

    /// Replaces the in-memory BYOK vault with a desktop [`browser_core::OsKeyringVault`] using
    /// [`browser_core::DEFAULT_KEYRING_SERVICE`], wrapped in [`TaintGuardedVault`].
    ///
    /// # Errors
    /// - Returns [`CoreError::TaintBlocked`] if `self.host_target != AppHostTarget::Desktop`.
    /// - Returns [`CoreError::ConfigError`] if a persistent `profile.redb` store is already
    ///   attached and reading or storing the OAuth vault master key in the OS keyring fails.
    #[cfg(feature = "desktop-keyring")]
    pub fn with_default_os_keyring_vault(self) -> Result<Self, CoreError> {
        self.with_os_keyring_vault(browser_core::DEFAULT_KEYRING_SERVICE)
    }

    /// Configures an explicit zeroizing caller-provided or platform-keystore-backed master key
    /// in place for encrypting and decrypting `profile.redb` OAuth client secrets and authorized
    /// cookies.
    ///
    /// When a persistent `profile.redb` store is already attached, this immediately hydrates
    /// persisted OAuth and cookie records using the supplied key (skipping legacy unreadable
    /// records cleanly with a plain-language audit notice).
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `master_key` is empty or whitespace-only, or if
    /// reading persisted records from `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn configure_oauth_vault_master_key(
        &mut self,
        master_key: browser_migrator::ZeroizingVaultPayload,
    ) -> Result<(), CoreError> {
        let cipher = crate::profile_vault::OAuthVaultCipher::from_explicit_master_key(master_key)?;
        if let Some(store) = self.profile_store.as_ref().map(Arc::clone) {
            crate::profile_vault::rehydrate_oauth_vault_for_attached_store(
                self,
                store,
                Some(cipher),
            )?;
        } else {
            self.oauth_vault_cipher = Some(cipher);
        }
        Ok(())
    }

    /// Consuming builder wrapper around [`Self::configure_oauth_vault_master_key`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `master_key` is empty or whitespace-only, or if
    /// reading persisted records from `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn with_oauth_vault_master_key(
        mut self,
        master_key: browser_migrator::ZeroizingVaultPayload,
    ) -> Result<Self, CoreError> {
        self.configure_oauth_vault_master_key(master_key)?;
        Ok(self)
    }

    /// Resolves (or migrates once from a legacy `profile/oauth-vault-master-key` slot in
    /// `byok_vault`) the profile AEAD master key using a dedicated caller-provided isolated
    /// [`ApiKeyVault`] (such as a platform keystore), and hydrates any attached `profile.redb`
    /// OAuth/cookie records.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if reading, migrating, or storing the profile master
    /// key fails, or if hydrating persisted records from `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn with_isolated_profile_master_vault(
        mut self,
        isolated_vault: &dyn ApiKeyVault,
    ) -> Result<Self, CoreError> {
        let cipher = crate::profile_vault::OAuthVaultCipher::resolve_from_isolated_vault(
            &self,
            isolated_vault,
        )?;
        if let Some(store) = self.profile_store.as_ref().map(Arc::clone) {
            crate::profile_vault::rehydrate_oauth_vault_for_attached_store(
                &mut self,
                store,
                Some(cipher),
            )?;
        } else {
            self.oauth_vault_cipher = Some(cipher);
        }
        Ok(self)
    }
}
