use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::taint::DefaultTaintFirewall;

struct CountingSpyVault {
    inner: ZeroizingMemoryVault,
    calls: AtomicUsize,
}

impl CountingSpyVault {
    fn new() -> Self {
        Self {
            inner: ZeroizingMemoryVault::new(),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ApiKeyVault for CountingSpyVault {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.store_key(handle, secret)
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_key(handle)
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_key(handle)
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.contains_key(handle)
    }
}

#[test]
fn provider_id_validation_accepts_slugs_and_rejects_invalid_values() {
    for valid in [
        "a",
        "openai",
        "anthropic",
        "google-gemini",
        "azure_openai_2",
    ] {
        let id = LlmProviderId::new(valid).expect("valid provider slug");
        assert_eq!(id.as_str(), valid);
        assert_eq!(id.to_string(), valid);
    }

    let too_long = "a".repeat(MAX_PROVIDER_ID_LEN + 1);
    for invalid in [
        "",
        " ",
        "-openai",
        "openai-",
        "_openai",
        "openai_",
        "OpenAI",
        "open ai",
        "open/ai",
        "open.ai",
        "open:ai",
        too_long.as_str(),
    ] {
        assert!(
            matches!(LlmProviderId::new(invalid), Err(CoreError::ConfigError(_))),
            "expected provider ID '{invalid}' to be rejected"
        );
    }
}

#[test]
fn vault_key_handle_validation_accepts_opaque_handles_and_rejects_unsafe_values() {
    let provider = LlmProviderId::new("openai").expect("valid provider");
    let canonical = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");
    assert_eq!(canonical.as_str(), "byok:openai:default");

    for valid in [
        "byok:anthropic:prod-1",
        "vault/openai/key_2.v1",
        "simple-handle",
    ] {
        let handle = VaultKeyHandle::new(valid).expect("valid handle");
        assert_eq!(handle.as_str(), valid);
        assert_eq!(handle.to_string(), valid);
    }

    let too_long = "k".repeat(MAX_VAULT_KEY_HANDLE_LEN + 1);
    for invalid in [
        "",
        "   ",
        "has space",
        "line\nbreak",
        "tab\there",
        "null\0byte",
        "../escape",
        "byok:openai:..:secret",
        too_long.as_str(),
    ] {
        assert!(
            matches!(VaultKeyHandle::new(invalid), Err(CoreError::ConfigError(_))),
            "expected handle '{invalid}' to be rejected"
        );
    }
    assert!(VaultKeyHandle::for_provider(&provider, "").is_err());
}

#[test]
fn byok_provider_ref_enforces_https_and_ssrf_policy() {
    let provider = LlmProviderId::new("openai").expect("valid provider");
    let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");

    let ok_none = ByokProviderRef::new(provider.clone(), None, handle.clone())
        .expect("missing endpoint is allowed");
    ok_none.validate().expect("valid");

    let ok_https = ByokProviderRef::new(
        provider.clone(),
        Some("  https://api.openai.com/v1  ".to_owned()),
        handle.clone(),
    )
    .expect("public HTTPS endpoint is allowed");
    assert_eq!(
        ok_https.endpoint_url.as_deref(),
        Some("https://api.openai.com/v1")
    );
    ok_https.validate().expect("valid");

    for bad_endpoint in [
        "http://api.openai.com/v1",
        "about:blank",
        "file:///etc/passwd",
        "https://127.0.0.1/v1",
        "https://localhost/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/v1",
        "https://[::1]/v1",
    ] {
        assert!(
            matches!(
                ByokProviderRef::new(
                    provider.clone(),
                    Some(bad_endpoint.to_owned()),
                    handle.clone()
                ),
                Err(CoreError::ConfigError(_))
            ),
            "expected endpoint '{bad_endpoint}' to be rejected"
        );
    }
}

#[test]
fn secret_api_key_redacts_debug_rejects_blank_and_wipes_bytes() {
    for blank in ["", "   ", "\t\r\n"] {
        assert!(matches!(
            SecretApiKey::new(blank),
            Err(CoreError::ConfigError(_))
        ));
    }

    let mut secret = SecretApiKey::new("sk-super-secret-value-987654321").expect("valid secret");
    assert_eq!(secret.expose_secret(), "sk-super-secret-value-987654321");
    assert_eq!(secret.len(), 31);
    assert!(!secret.is_empty());

    let debug_output = format!("{secret:?}");
    assert_eq!(debug_output, "SecretApiKey(\"[REDACTED]\")");
    assert!(!debug_output.contains("sk-super-secret"));
    assert!(std::mem::needs_drop::<SecretApiKey>());

    // Verify the exact safe-Rust wiping routine used by Drop zeroes every byte in-place.
    zeroize_slice(&mut secret.bytes);
    assert!(
        secret.bytes.iter().all(|&b| b == 0),
        "zeroize_slice must overwrite all secret bytes with zero"
    );
    assert_eq!(secret.bytes.len(), 31);
    drop(secret);
}

#[test]
fn zeroizing_memory_vault_supports_crud_and_redacted_debug() {
    let vault = ZeroizingMemoryVault::new();
    assert!(vault.is_empty().expect("is_empty succeeds"));
    assert_eq!(vault.len().expect("len succeeds"), 0);

    let handle = VaultKeyHandle::new("byok:anthropic:primary").expect("valid handle");
    assert!(!vault.contains_key(&handle).expect("contains succeeds"));
    assert!(vault.get_key(&handle).expect("get succeeds").is_none());
    assert!(!vault.delete_key(&handle).expect("delete succeeds"));

    vault
        .store_key(
            &handle,
            SecretApiKey::new("sk-ant-initial").expect("valid secret"),
        )
        .expect("store succeeds");
    assert_eq!(vault.len().expect("len succeeds"), 1);
    assert!(vault.contains_key(&handle).expect("contains succeeds"));

    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains("sk-ant-initial"));
    assert!(vault_debug.contains("ZeroizingMemoryVault"));

    // Overwrite existing handle and verify new value is returned.
    vault
        .store_key(
            &handle,
            SecretApiKey::new("sk-ant-rotated").expect("valid secret"),
        )
        .expect("overwrite succeeds");
    assert_eq!(vault.len().expect("len succeeds"), 1);
    let fetched = vault
        .get_key(&handle)
        .expect("get succeeds")
        .expect("key exists");
    assert_eq!(fetched.expose_secret(), "sk-ant-rotated");

    assert!(vault.delete_key(&handle).expect("delete succeeds"));
    assert!(!vault.contains_key(&handle).expect("contains succeeds"));
    assert!(vault.is_empty().expect("is_empty succeeds"));

    vault
        .store_key(
            &handle,
            SecretApiKey::new("sk-ant-clearable").expect("valid secret"),
        )
        .expect("store succeeds");
    vault.clear().expect("clear succeeds");
    assert!(vault.is_empty().expect("is_empty succeeds"));
}

#[test]
fn taint_guarded_vault_blocks_untrusted_and_pauses_external_without_touching_vault() {
    let spy = CountingSpyVault::new();
    let guarded = TaintGuardedVault::new(spy, DefaultTaintFirewall::default());
    let handle = VaultKeyHandle::new("byok:openai:default").expect("valid handle");

    // UntrustedWebContent must be denied on all 4 operations with 0 underlying vault calls.
    assert!(matches!(
        guarded.store_key(
            TrustLevel::UntrustedWebContent,
            &handle,
            SecretApiKey::new("sk-injected").expect("valid key"),
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.get_key(TrustLevel::UntrustedWebContent, &handle),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.delete_key(TrustLevel::UntrustedWebContent, &handle),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.contains_key(TrustLevel::UntrustedWebContent, &handle),
        Err(CoreError::TaintBlocked(_))
    ));
    assert_eq!(
        guarded.vault.call_count(),
        0,
        "underlying vault must never be touched on TaintDecision::Deny"
    );

    // ExternalToolOutput must require human approval on all 4 operations with 0 vault calls.
    assert!(
        guarded
            .store_key(
                TrustLevel::ExternalToolOutput,
                &handle,
                SecretApiKey::new("sk-from-tool").expect("valid key"),
            )
            .expect("fail-closed approval outcome")
            .requires_human_approval()
    );
    assert!(
        guarded
            .get_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("fail-closed approval outcome")
            .requires_human_approval()
    );
    assert!(
        guarded
            .delete_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("fail-closed approval outcome")
            .requires_human_approval()
    );
    assert!(
        guarded
            .contains_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("fail-closed approval outcome")
            .requires_human_approval()
    );
    assert_eq!(
        guarded.vault.call_count(),
        0,
        "underlying vault must never be touched on TaintDecision::RequireHumanApproval"
    );

    // UserDirect and TrustedSystem are allowed and delegate to the underlying vault.
    assert_eq!(
        guarded
            .store_key(
                TrustLevel::UserDirect,
                &handle,
                SecretApiKey::new("sk-user-owned").expect("valid key"),
            )
            .expect("store succeeds"),
        VaultAccessOutcome::Allowed(())
    );
    assert_eq!(
        guarded
            .contains_key(TrustLevel::TrustedSystem, &handle)
            .expect("contains succeeds"),
        VaultAccessOutcome::Allowed(true)
    );
    let fetched = guarded
        .get_key(TrustLevel::TrustedSystem, &handle)
        .expect("get succeeds")
        .into_allowed()
        .expect("outcome allowed")
        .expect("key exists");
    assert_eq!(fetched.expose_secret(), "sk-user-owned");

    assert_eq!(
        guarded
            .delete_key(TrustLevel::UserDirect, &handle)
            .expect("delete succeeds"),
        VaultAccessOutcome::Allowed(true)
    );
    assert_eq!(guarded.vault.call_count(), 4);
}
