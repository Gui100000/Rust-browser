//! Profile AEAD master key resolution and one-time legacy BYOK vault migration.

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError, TrustLevel,
};
use browser_migrator::ZeroizingVaultPayload;

pub(super) const OAUTH_MASTER_KEY_HANDLE: &str = "profile/oauth-vault-master-key";

/// Resolves the profile AEAD master key from `internal_vault`, performing a safe one-time
/// migration from any legacy `profile/oauth-vault-master-key` entry in `legacy_byok_vault`.
///
/// Never logs raw key bytes in error messages or audit records.
pub(super) fn resolve_or_migrate_master_key<V: browser_core::ApiKeyVault>(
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
