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
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError, DefaultTaintFirewall,
    SecretApiKey, TaintGuardedVault, TrustLevel, VaultAccessOutcome, VaultKeyHandle,
    ZeroizingMemoryVault,
};
use web_engine::{
    CallbackCredentialProvider, EngineError, TranslationCredentialProvider, WebEngineError,
    ZeroizingSecret,
};

use crate::BrowserApp;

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
    pub fn byok_vault(&self) -> &TaintGuardedVault<ZeroizingMemoryVault, DefaultTaintFirewall> {
        self.byok_vault.as_ref()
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

    /// Stores a BYOK [`SecretApiKey`] under `handle` after evaluating [`TaintGuardedVault`]
    /// against `trust`, recording a redacted [`AuditRecord`] for every decision.
    ///
    /// - [`TrustLevel::UserDirect`] and [`TrustLevel::TrustedSystem`] are allowed.
    /// - [`TrustLevel::ExternalToolOutput`] pauses with [`VaultAccessOutcome::RequireHumanApproval`].
    /// - [`TrustLevel::UntrustedWebContent`] fails closed with [`CoreError::TaintBlocked`].
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`]
    /// if the backing vault returns an error.
    pub fn store_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        secret: SecretApiKey,
    ) -> Result<VaultAccessOutcome<()>, CoreError> {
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
    /// Returns [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`]
    /// if the backing vault returns an error.
    pub fn has_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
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
    /// Returns [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`]
    /// if the backing vault returns an error.
    pub fn with_byok_api_key<R, F>(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
        use_secret: F,
    ) -> Result<VaultAccessOutcome<Option<R>>, CoreError>
    where
        F: FnOnce(&SecretApiKey) -> R,
    {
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
    /// Returns [`CoreError::TaintBlocked`] if denied by the taint firewall, or [`CoreError`]
    /// if the backing vault returns an error.
    pub fn delete_byok_api_key(
        &self,
        trust: TrustLevel,
        handle: &VaultKeyHandle,
    ) -> Result<VaultAccessOutcome<bool>, CoreError> {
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
    pub(crate) fn build_vault_credential_provider(
        &self,
        trust: TrustLevel,
        handle: VaultKeyHandle,
        header_name: String,
        value_prefix: Option<String>,
    ) -> Arc<dyn TranslationCredentialProvider> {
        let vault = Arc::clone(&self.byok_vault);
        Arc::new(CallbackCredentialProvider::new(move || {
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
        }))
    }
}
