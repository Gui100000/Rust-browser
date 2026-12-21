//! Fail-closed BYOK [`TaintGuardedVault`] wiring and zeroizing credential callbacks for
//! [`BrowserApp`].
//!
//! Every credential operation (`store`, `contains`, scoped `use`, and `delete`) evaluates
//! [`browser_core::TaintGuardedVault`] before touching the backing [`ZeroizingMemoryVault`] and
//! records a redacted [`AuditRecord`] on the orchestrator's non-pausable [`browser_core::AuditSink`].
//! Raw API key material is never logged, serialized, or retained outside [`SecretApiKey`] /
//! [`ZeroizingSecret`] zero-on-drop containers.

use std::sync::Arc;

use browser_core::{
    ActorIdentity, ApiKeyVault, AuditEventKind, AuditOutcome, AuditRecord, CoreError,
    DefaultTaintFirewall, SecretApiKey, TaintGuardedVault, TrustLevel, VaultAccessOutcome,
    VaultKeyHandle, ZeroizingMemoryVault,
};
use web_engine::{
    CallbackCredentialProvider, EngineError, TranslationCredentialProvider, WebEngineError,
    ZeroizingSecret,
};

#[cfg(feature = "desktop-keyring")]
use crate::AppHostTarget;
use crate::BrowserApp;

/// Concrete [`ApiKeyVault`] backing [`BrowserApp`]'s fail-closed BYOK vault.
#[derive(Debug)]
pub enum ByokVaultBackend {
    /// Default in-memory zeroizing vault (available on all targets including `--no-default-features`).
    InMemory(ZeroizingMemoryVault),
    /// Desktop OS keyring vault backed by `keyring` / Linux `oo7` Secret Portal (requires
    /// opt-in `desktop-keyring` feature).
    #[cfg(feature = "desktop-keyring")]
    OsKeyring(browser_core::OsKeyringVault),
}

impl ByokVaultBackend {
    /// Returns `true` when backed by a desktop OS keyring (`browser_core::OsKeyringVault`).
    #[must_use]
    pub const fn is_os_keyring(&self) -> bool {
        match self {
            Self::InMemory(_) => false,
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(_) => true,
        }
    }
}

impl ApiKeyVault for ByokVaultBackend {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        match self {
            Self::InMemory(vault) => vault.store_key(handle, secret),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.store_key(handle, secret),
        }
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        match self {
            Self::InMemory(vault) => vault.get_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.get_key(handle),
        }
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        match self {
            Self::InMemory(vault) => vault.delete_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.delete_key(handle),
        }
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        match self {
            Self::InMemory(vault) => vault.contains_key(handle),
            #[cfg(feature = "desktop-keyring")]
            Self::OsKeyring(vault) => vault.contains_key(handle),
        }
    }
}

/// Service name suffix isolating the internal profile AEAD master key from user BYOK keys.
const PROFILE_MASTER_KEYRING_SERVICE_SUFFIX: &str = ".profile-master";

/// Reserved internal key-handle prefixes that must never be accessed via user-facing BYOK APIs.
const RESERVED_BYOK_HANDLE_PREFIXES: &[&str] = &["profile/"];

/// Computes the isolated OS keyring service name used exclusively for the profile AEAD master key.
#[must_use]
pub(crate) fn profile_master_keyring_service_name(service_name: &str) -> String {
    format!("{service_name}{PROFILE_MASTER_KEYRING_SERVICE_SUFFIX}")
}

/// Validates that a caller-supplied BYOK key handle does not target a reserved internal namespace
/// (such as `profile/`), trimming whitespace and ASCII-lowercasing before comparison.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] with a plain-language message if the handle targets a
/// reserved internal prefix.
pub(crate) fn validate_user_byok_handle_str(raw_handle: &str) -> Result<(), CoreError> {
    let normalized = raw_handle.trim().to_ascii_lowercase();
    let stripped = normalized.trim_start_matches('/');
    if RESERVED_BYOK_HANDLE_PREFIXES
        .iter()
        .any(|prefix| stripped.starts_with(prefix))
    {
        return Err(CoreError::ConfigError(
            "Key handle uses the reserved internal `profile/` namespace and cannot be accessed through BYOK APIs. Choose a user key handle such as `byok:openai:default`.".to_owned(),
        ));
    }
    Ok(())
}

fn actor_for_trust(trust: TrustLevel) -> ActorIdentity {
    match trust {
        TrustLevel::UserDirect | TrustLevel::TrustedSystem => ActorIdentity::Human,
        TrustLevel::ExternalToolOutput => ActorIdentity::AutonomousAgent {
            agent_id: "external-tool".to_owned(),
        },
        TrustLevel::UntrustedWebContent => ActorIdentity::AnonymousUntrusted,
    }
}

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
    /// namespace (such as `profile/`), trimming whitespace and ASCII-lowercasing before checking.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the handle targets a reserved internal namespace.
    pub fn validate_byok_key_handle(raw_handle: &str) -> Result<(), CoreError> {
        validate_user_byok_handle_str(raw_handle)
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
        let profile_master_vault = browser_core::OsKeyringVault::new(&profile_master_service)?;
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
        {
            self.oauth_vault_cipher = Some(
                crate::profile_vault::OAuthVaultCipher::pending_keyring(profile_master_vault),
            );
            if let Some(store) = self.profile_store.as_ref().map(Arc::clone) {
                crate::profile_vault::rehydrate_oauth_vault_for_attached_store(
                    &mut self, store, None,
                )?;
            }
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
    /// for encrypting and decrypting `profile.redb` OAuth client secrets and authorized cookies.
    ///
    /// When a persistent `profile.redb` store is already attached, this immediately hydrates
    /// persisted OAuth and cookie records using the supplied key (skipping legacy unreadable
    /// records cleanly with a plain-language audit notice).
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `master_key` is empty or whitespace-only, or if
    /// reading persisted records from `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn with_oauth_vault_master_key(
        mut self,
        master_key: browser_migrator::ZeroizingVaultPayload,
    ) -> Result<Self, CoreError> {
        let cipher = crate::profile_vault::OAuthVaultCipher::from_explicit_master_key(master_key)?;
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

    fn record_vault_audit(
        &self,
        trust: TrustLevel,
        operation: &str,
        handle: &VaultKeyHandle,
        outcome: AuditOutcome,
    ) {
        let record = AuditRecord::new(
            actor_for_trust(trust),
            trust,
            AuditEventKind::SensitiveAction,
            outcome,
            format!(
                "byok_vault {operation} handle={} trust={trust:?}",
                handle.as_str()
            ),
        );
        self.orchestrator.audit_sink().record(record);
    }

    /// Rejects reserved internal key handles (such as `profile/`) for user-facing BYOK APIs
    /// and records a redacted [`AuditRecord`] whenever access is denied.
    pub(crate) fn ensure_user_byok_handle(
        &self,
        trust: TrustLevel,
        operation: &str,
        handle: &VaultKeyHandle,
    ) -> Result<(), CoreError> {
        if let Err(err) = validate_user_byok_handle_str(handle.as_str()) {
            self.record_vault_audit(
                trust,
                operation,
                handle,
                AuditOutcome::Denied {
                    reason: "reserved internal `profile/` key handle rejected".to_owned(),
                },
            );
            return Err(err);
        }
        Ok(())
    }

    /// Stores a BYOK [`SecretApiKey`] under `handle` after evaluating [`TaintGuardedVault`]
    /// against `trust`, recording a redacted [`AuditRecord`] for every decision.
    ///
    /// - [`TrustLevel::UserDirect`] and [`TrustLevel::TrustedSystem`] are allowed.
    /// - [`TrustLevel::ExternalToolOutput`] pauses with [`VaultAccessOutcome::RequireHumanApproval`].
    /// - [`TrustLevel::UntrustedWebContent`] fails closed with [`CoreError::TaintBlocked`].
    /// - Reserved internal handles (such as `profile/...`) are rejected with
    ///   [`CoreError::ConfigError`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `handle` targets a reserved internal namespace,
    /// [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`] if the
    /// backing vault returns an error.
    pub fn store_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        secret: SecretApiKey,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
        self.ensure_user_byok_handle(trust, "store_key", handle)?;
        let result = self.byok_vault.store_key(trust, handle, secret);
        match &result {
            Ok(VaultAccessOutcome::Allowed(())) => {
                self.record_vault_audit(trust, "store_key", handle, AuditOutcome::Allowed);
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { .. }) => {
                self.record_vault_audit(
                    trust,
                    "store_key",
                    handle,
                    AuditOutcome::HumanApprovalRequired,
                );
            }
            Err(err) => {
                self.record_vault_audit(
                    trust,
                    "store_key",
                    handle,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                );
            }
        }
        result
    }

    /// Checks whether a BYOK API key exists under `handle` after evaluating [`TaintGuardedVault`]
    /// against `trust`, recording a redacted [`AuditRecord`] for every decision.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `handle` targets a reserved internal namespace,
    /// [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`] if the
    /// backing vault returns an error.
    pub fn has_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.ensure_user_byok_handle(trust, "contains_key", handle)?;
        let result = self.byok_vault.contains_key(trust, handle);
        match &result {
            Ok(VaultAccessOutcome::Allowed(_)) => {
                self.record_vault_audit(trust, "contains_key", handle, AuditOutcome::Allowed);
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { .. }) => {
                self.record_vault_audit(
                    trust,
                    "contains_key",
                    handle,
                    AuditOutcome::HumanApprovalRequired,
                );
            }
            Err(err) => {
                self.record_vault_audit(
                    trust,
                    "contains_key",
                    handle,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                );
            }
        }
        result
    }

    /// Looks up the BYOK [`SecretApiKey`] for `handle` under `trust` and passes it to `use_secret`
    /// in a tight, zeroizing scope before dropping the secret immediately.
    ///
    /// Records a redacted [`AuditRecord`] for every decision without ever logging secret bytes.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `handle` targets a reserved internal namespace,
    /// [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`] if the
    /// backing vault returns an error.
    pub fn with_byok_api_key<R, F>(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        use_secret: F,
    ) -> Result<VaultAccessOutcome<Option<R>>, CoreError>
    where
        F: FnOnce(&SecretApiKey) -> R,
    {
        self.ensure_user_byok_handle(trust, "use_key", handle)?;
        let result = self.byok_vault.get_key(trust, handle);
        match result {
            Ok(VaultAccessOutcome::Allowed(Some(secret))) => {
                self.record_vault_audit(trust, "use_key", handle, AuditOutcome::Allowed);
                let output = use_secret(&secret);
                drop(secret);
                Ok(VaultAccessOutcome::Allowed(Some(output)))
            }
            Ok(VaultAccessOutcome::Allowed(None)) => {
                self.record_vault_audit(trust, "use_key", handle, AuditOutcome::Allowed);
                Ok(VaultAccessOutcome::Allowed(None))
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { reason }) => {
                self.record_vault_audit(
                    trust,
                    "use_key",
                    handle,
                    AuditOutcome::HumanApprovalRequired,
                );
                Ok(VaultAccessOutcome::RequireHumanApproval { reason })
            }
            Err(err) => {
                self.record_vault_audit(
                    trust,
                    "use_key",
                    handle,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                );
                Err(err)
            }
        }
    }

    /// Deletes the BYOK API key stored under `handle` after evaluating [`TaintGuardedVault`]
    /// against `trust`, recording a redacted [`AuditRecord`] for every decision.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `handle` targets a reserved internal namespace,
    /// [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`] if the
    /// backing vault returns an error.
    pub fn delete_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
        self.ensure_user_byok_handle(trust, "delete_key", handle)?;
        let result = self.byok_vault.delete_key(trust, handle);
        match &result {
            Ok(VaultAccessOutcome::Allowed(_)) => {
                self.record_vault_audit(trust, "delete_key", handle, AuditOutcome::Allowed);
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { .. }) => {
                self.record_vault_audit(
                    trust,
                    "delete_key",
                    handle,
                    AuditOutcome::HumanApprovalRequired,
                );
            }
            Err(err) => {
                self.record_vault_audit(
                    trust,
                    "delete_key",
                    handle,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                );
            }
        }
        result
    }

    /// Builds a zeroizing [`TranslationCredentialProvider`] callback backed by this app's
    /// [`TaintGuardedVault`].
    ///
    /// On each translation request, the callback evaluates `TaintGuardedVault::get_key(trust, &handle)`,
    /// wraps the formatted header value in a zero-on-drop [`ZeroizingSecret`], and immediately drops
    /// the [`SecretApiKey`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `handle` targets a reserved internal namespace
    /// (such as `profile/`).
    pub(crate) fn build_vault_credential_provider(
        &self,
        trust: TrustLevel,
        handle: VaultKeyHandle,
        header_name: String,
        value_prefix: Option<String>,
    ) -> Result<Arc<dyn TranslationCredentialProvider>, CoreError> {
        self.ensure_user_byok_handle(trust, "build_vault_credential_provider", &handle)?;
        let vault = Arc::clone(&self.byok_vault);
        Ok(Arc::new(CallbackCredentialProvider::new(move || {
            if let Err(err) = validate_user_byok_handle_str(handle.as_str()) {
                return Err(EngineError::TranslationError(format!(
                    "BYOK vault access denied for reserved handle `{}`: {err}",
                    handle.as_str()
                )));
            }
            match vault.get_key(trust, &handle) {
                Ok(VaultAccessOutcome::Allowed(Some(secret))) => {
                    let formatted = match &value_prefix {
                        Some(prefix) => format!("{prefix}{}", secret.expose_secret()),
                        None => secret.expose_secret().to_owned(),
                    };
                    drop(secret);
                    Ok((header_name.clone(), ZeroizingSecret::new(formatted)))
                }
                Ok(VaultAccessOutcome::Allowed(None)) => {
                    Err(WebEngineError::TranslationError(format!(
                        "BYOK API key not found in vault for handle `{}`",
                        handle.as_str()
                    )))
                }
                Ok(VaultAccessOutcome::RequireHumanApproval { reason }) => {
                    Err(EngineError::TranslationError(format!(
                        "BYOK vault access for handle `{}` requires human approval: {reason}",
                        handle.as_str()
                    )))
                }
                Err(err) => Err(EngineError::TranslationError(format!(
                    "BYOK vault access denied for handle `{}`: {err}",
                    handle.as_str()
                ))),
            }
        })))
    }
}
