//! Unit tests for profile vault master key resolution and one-time legacy BYOK migration.

use browser_core::{
    ApiKeyVault, AuditSink, BrowserConfig, CoreError, DefaultTaintFirewall, InMemoryAuditSink,
    SecretApiKey, TaintGuardedVault, TrustLevel, VaultAccessOutcome, VaultKeyHandle, ViewportSize,
    ZeroizingMemoryVault,
};

use super::OAuthVaultCipher;
use super::key_migration::{OAUTH_MASTER_KEY_HANDLE, resolve_or_migrate_master_key};
use crate::{AppHostTarget, BrowserApp};

struct FailingStoreVault;

impl ApiKeyVault for FailingStoreVault {
    fn store_key(&self, _handle: &VaultKeyHandle, _secret: SecretApiKey) -> Result<(), CoreError> {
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

    let resolved = resolve_or_migrate_master_key(&internal_vault, &legacy_byok_vault, &audit_sink)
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

    let migrated = resolve_or_migrate_master_key(&internal_vault, &legacy_byok_vault, &audit_sink)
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
