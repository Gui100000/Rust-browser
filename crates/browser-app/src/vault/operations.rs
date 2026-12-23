//! Audited BYOK vault CRUD operations and zeroizing translation credential callbacks for
//! [`BrowserApp`].

use std::sync::Arc;

#[cfg(doc)]
use browser_core::TaintGuardedVault;
use browser_core::{
    AuditEventKind, AuditOutcome, AuditRecord, CoreError, SecretApiKey, TrustLevel,
    VaultAccessOutcome, VaultKeyHandle,
};
use web_engine::{
    CallbackCredentialProvider, EngineError, TranslationCredentialProvider, WebEngineError,
    ZeroizingSecret,
};

use crate::BrowserApp;

use super::policy::{
    RESERVED_HANDLE_ERROR_MESSAGE, actor_for_trust, is_reserved_internal_vault_handle,
};

impl BrowserApp {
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

    /// Rejects reserved internal vault handles (such as `profile/` or `internal/`) across all
    /// user-facing BYOK and translator APIs, emitting a redacted [`AuditRecord`] on denial.
    pub(crate) fn ensure_user_byok_handle(
        &self,
        trust: TrustLevel,
        operation: &str,
        handle: &VaultKeyHandle,
    ) -> Result<(), CoreError> {
        if is_reserved_internal_vault_handle(handle.as_str()) {
            self.record_vault_audit(
                trust,
                operation,
                handle,
                AuditOutcome::Denied {
                    reason: RESERVED_HANDLE_ERROR_MESSAGE.to_owned(),
                },
            );
            return Err(CoreError::ConfigError(
                RESERVED_HANDLE_ERROR_MESSAGE.to_owned(),
            ));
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
        if let Err(err) = self.ensure_user_byok_handle(trust, "store_key", handle) {
            drop(secret);
            return Err(err);
        }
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
    /// Rejects reserved internal vault handles (such as `profile/` or `internal/`) eagerly with
    /// [`CoreError::ConfigError`] and also re-checks inside the callback as defense in depth.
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
        self.ensure_user_byok_handle(trust, "translation_credentials", &handle)?;
        let vault = Arc::clone(&self.byok_vault);
        Ok(Arc::new(CallbackCredentialProvider::new(move || {
            if is_reserved_internal_vault_handle(handle.as_str()) {
                return Err(WebEngineError::TranslationError(
                    RESERVED_HANDLE_ERROR_MESSAGE.to_owned(),
                ));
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
