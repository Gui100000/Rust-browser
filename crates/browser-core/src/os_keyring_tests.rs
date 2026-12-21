use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use super::*;
use crate::taint::{DefaultTaintFirewall, TrustLevel};
use crate::vault::{TaintGuardedVault, VaultAccessOutcome};

struct UnavailableBackend;

impl KeyringStoreBackend for UnavailableBackend {
    fn kind(&self) -> OsKeyringBackendKind {
        OsKeyringBackendKind::SystemKeyring
    }

    fn set_secret(
        &self,
        _service: &str,
        _account: &str,
        _secret: &str,
    ) -> Result<(), KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "D-Bus Secret Service daemon unavailable".to_owned(),
        ))
    }

    fn get_secret(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<String>, KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "D-Bus Secret Service daemon unavailable".to_owned(),
        ))
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> Result<bool, KeyringBackendError> {
        Err(KeyringBackendError::Unavailable(
            "D-Bus Secret Service daemon unavailable".to_owned(),
        ))
    }
}

#[derive(Clone, Default)]
struct MockPortalBackend {
    entries: Arc<RwLock<BTreeMap<(String, String), String>>>,
}

impl KeyringStoreBackend for MockPortalBackend {
    fn kind(&self) -> OsKeyringBackendKind {
        OsKeyringBackendKind::LinuxSecretPortal
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &str,
    ) -> Result<(), KeyringBackendError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
        guard.insert((service.to_owned(), account.to_owned()), secret.to_owned());
        Ok(())
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<String>, KeyringBackendError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
        Ok(guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, KeyringBackendError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| KeyringBackendError::Other("lock poisoned".to_owned()))?;
        Ok(guard
            .remove(&(service.to_owned(), account.to_owned()))
            .is_some())
    }
}

#[test]
fn os_keyring_vault_falls_back_to_portal_and_supports_full_crud() {
    let portal = MockPortalBackend::default();
    let vault = OsKeyringVault::with_backends(
        "test-browser-service",
        Box::new(UnavailableBackend),
        Some(Box::new(portal)),
    );
    assert!(vault.has_fallback());
    assert_eq!(vault.service_name(), "test-browser-service");

    let handle = VaultKeyHandle::new("byok:anthropic:prod").expect("valid handle");
    assert!(!vault.contains_key(&handle).expect("contains false"));

    vault
        .store_key(
            &handle,
            SecretApiKey::new("sk-ant-test-12345").expect("valid key"),
        )
        .expect("store via fallback succeeds");
    assert!(vault.contains_key(&handle).expect("contains true"));

    let fetched = vault
        .get_key(&handle)
        .expect("get succeeds")
        .expect("secret present");
    assert_eq!(fetched.expose_secret(), "sk-ant-test-12345");
    assert_eq!(format!("{fetched:?}"), "SecretApiKey(\"[REDACTED]\")");

    assert!(vault.delete_key(&handle).expect("delete succeeds"));
    assert!(!vault.delete_key(&handle).expect("second delete is false"));
    assert!(
        !vault
            .contains_key(&handle)
            .expect("contains false after delete")
    );
}

#[test]
fn os_keyring_vault_under_taint_guarded_vault_fails_closed_on_untrusted_web_content() {
    let portal = MockPortalBackend::default();
    let vault = OsKeyringVault::with_backends(
        DEFAULT_KEYRING_SERVICE,
        Box::new(UnavailableBackend),
        Some(Box::new(portal)),
    );
    let guarded = TaintGuardedVault::new(vault, DefaultTaintFirewall::new(false));
    let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");

    let user_store = guarded
        .store_key(
            TrustLevel::UserDirect,
            &handle,
            SecretApiKey::new("sk-live-user-key").expect("valid key"),
        )
        .expect("user direct store allowed");
    assert_eq!(user_store, VaultAccessOutcome::Allowed(()));

    // Untrusted web content MUST be denied fail-closed even when strict = false.
    let untrusted_get = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
    assert!(matches!(untrusted_get, Err(CoreError::TaintBlocked(_))));

    let untrusted_delete = guarded.delete_key(TrustLevel::UntrustedWebContent, &handle);
    assert!(matches!(untrusted_delete, Err(CoreError::TaintBlocked(_))));

    // UserDirect retrieval succeeds.
    let user_get = guarded
        .get_key(TrustLevel::UserDirect, &handle)
        .expect("user direct get succeeds");
    match user_get {
        VaultAccessOutcome::Allowed(Some(secret)) => {
            assert_eq!(secret.expose_secret(), "sk-live-user-key");
        }
        other => panic!("expected Allowed(Some(secret)), got {other:?}"),
    }
}

#[test]
fn os_keyring_vault_rejects_empty_service_name() {
    assert!(matches!(
        OsKeyringVault::new("   "),
        Err(CoreError::ConfigError(_))
    ));
    let default_vault = OsKeyringVault::with_default_service();
    assert_eq!(default_vault.service_name(), DEFAULT_KEYRING_SERVICE);
    #[cfg(target_os = "linux")]
    assert!(!default_vault.has_fallback());
}

#[test]
fn oo7_search_attr_sets_checks_account_then_legacy_username() {
    let sets = oo7_search_attr_sets("pure-rust-ai-hybrid-browser", "byok:openai:prod");
    assert_eq!(
        sets,
        [
            [
                ("service", "pure-rust-ai-hybrid-browser"),
                ("account", "byok:openai:prod"),
            ],
            [
                ("service", "pure-rust-ai-hybrid-browser"),
                ("username", "byok:openai:prod"),
            ],
        ]
    );
}

#[test]
fn os_keyring_fallback_error_uses_plain_language_without_debug_formatting() {
    let vault = OsKeyringVault::with_backends(
        "test-browser-service",
        Box::new(UnavailableBackend),
        Some(Box::new(UnavailableBackend)),
    );
    let handle = VaultKeyHandle::new("byok:openai:prod").expect("valid handle");
    let err = vault
        .get_key(&handle)
        .expect_err("both backends unavailable should error");
    let msg = err.to_string();
    assert!(
        !msg.contains("Unavailable(") && !msg.contains("Other("),
        "error message must not expose raw Debug formatting: {msg}"
    );
    assert!(
        msg.contains("D-Bus Secret Service daemon unavailable"),
        "error message should include plain-language backend detail: {msg}"
    );
}
