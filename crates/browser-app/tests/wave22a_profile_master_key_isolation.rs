//! Wave 22A security integration tests for profile master key isolation and reserved internal
//! vault handle enforcement (`dd1468f6-948e-477f-a8d5-93b8bda3d2b6`).
//!
//! Compiles and passes under both default features and `--no-default-features` (as well as
//! `--features desktop-keyring`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use browser_app::{
    AppHostTarget, BrowserApp, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse,
};
use browser_core::{
    AuditOutcome, BrowserConfig, CoreError, SecretApiKey, TrustLevel, VaultAccessOutcome,
    VaultKeyHandle, ViewportSize,
};
use web_engine::translation::{ByokLlmTranslatorConfig, HttpTranslationApiConfig};

struct CountingRejectFetcher {
    calls: AtomicUsize,
}

impl CountingRejectFetcher {
    const fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HttpFetcher for CountingRejectFetcher {
    fn fetch(&self, _request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(HttpFetchError::SsrfBlocked {
            redacted_url: "test".to_owned(),
            reason: "unexpected outbound request during reserved handle rejection test".to_owned(),
        })
    }
}

fn desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    )
}

#[test]
fn reserved_internal_handles_are_rejected_across_all_byok_and_translator_apis() {
    let mut app = desktop_app();
    let fetcher = Arc::new(CountingRejectFetcher::new());
    let canary_value = "canary-value-must-never-appear-in-errors-or-audit-9182";

    // Padded whitespace variants are rejected at VaultKeyHandle parsing as CoreError::ConfigError.
    for padded in [
        " profile/oauth-vault-master-key ",
        " PROFILE/oauth-vault-master-key ",
        "\tProfile/oauth-vault-master-key\n",
    ] {
        assert!(
            matches!(VaultKeyHandle::new(padded), Err(CoreError::ConfigError(_))),
            "padded whitespace reserved handle must fail closed"
        );
    }

    let reserved_handles = [
        "profile/oauth-vault-master-key",
        "PROFILE/oauth-vault-master-key",
        "Profile/custom-slot",
        "/profile/oauth-vault-master-key",
        "profile:oauth-vault-master-key",
        "internal/master-key",
        "INTERNAL/master-key",
    ];

    for raw in reserved_handles {
        let handle = VaultKeyHandle::new(raw).expect("syntactically valid handle");

        let store_err = app
            .store_byok_api_key(
                TrustLevel::UserDirect,
                &handle,
                SecretApiKey::new(canary_value).expect("valid key"),
            )
            .expect_err("store_byok_api_key must reject reserved handle");
        assert!(matches!(store_err, CoreError::ConfigError(_)));
        let store_msg = store_err.to_string();
        assert!(store_msg.contains("reserved internal namespace"));
        assert!(!store_msg.contains(canary_value));

        let has_err = app
            .has_byok_api_key(TrustLevel::UserDirect, &handle)
            .expect_err("has_byok_api_key must reject reserved handle");
        assert!(matches!(has_err, CoreError::ConfigError(_)));

        let with_err = app
            .with_byok_api_key(TrustLevel::UserDirect, &handle, |_| true)
            .expect_err("with_byok_api_key must reject reserved handle");
        assert!(matches!(with_err, CoreError::ConfigError(_)));

        let delete_err = app
            .delete_byok_api_key(TrustLevel::UserDirect, &handle)
            .expect_err("delete_byok_api_key must reject reserved handle");
        assert!(matches!(delete_err, CoreError::ConfigError(_)));

        let llm_err = app
            .configure_byok_llm_translator(
                TrustLevel::UserDirect,
                ByokLlmTranslatorConfig::openai_compatible(
                    "https://api.openai.com/v1/chat/completions",
                    "gpt-4o-mini",
                ),
                handle.clone(),
                Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
                false,
            )
            .expect_err("configure_byok_llm_translator must reject reserved handle");
        assert!(matches!(llm_err, CoreError::ConfigError(_)));

        let http_err = app
            .configure_http_translation_api_provider(
                TrustLevel::UserDirect,
                HttpTranslationApiConfig::deepl("https://api-free.deepl.com/v2/translate"),
                Some(handle.clone()),
                Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
                false,
            )
            .expect_err("configure_http_translation_api_provider must reject reserved handle");
        assert!(matches!(http_err, CoreError::ConfigError(_)));
    }

    // Zero outbound HTTP calls were made.
    assert_eq!(fetcher.call_count(), 0);

    // Every denied operation recorded a redacted AuditRecord with zero leaked secret bytes.
    let audit_records = app.orchestrator().audit_sink().snapshot();
    let denied_records: Vec<_> = audit_records
        .iter()
        .filter(|record| matches!(record.outcome, AuditOutcome::Denied { .. }))
        .collect();
    // 7 reserved handles * 6 APIs = 42 denied audit records.
    assert_eq!(denied_records.len(), reserved_handles.len() * 6);
    for record in &audit_records {
        assert!(!record.summary.contains(canary_value));
    }
}

#[test]
fn normal_user_byok_handles_remain_usable_across_vault_and_translator_apis() {
    let mut app = desktop_app();
    let fetcher = Arc::new(CountingRejectFetcher::new());
    let handle = VaultKeyHandle::new("byok:openai:translate").expect("valid user handle");

    let stored = app
        .store_byok_api_key(
            TrustLevel::UserDirect,
            &handle,
            SecretApiKey::new("sk-user-valid-test-value-4411").expect("valid key"),
        )
        .expect("store user handle");
    assert_eq!(stored, VaultAccessOutcome::Allowed(()));

    let present = app
        .has_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("check user handle");
    assert_eq!(present, VaultAccessOutcome::Allowed(true));

    let used = app
        .with_byok_api_key(TrustLevel::UserDirect, &handle, |k| {
            !k.expose_secret().is_empty()
        })
        .expect("use user handle");
    assert_eq!(used, VaultAccessOutcome::Allowed(Some(true)));

    app.configure_byok_llm_translator(
        TrustLevel::UserDirect,
        ByokLlmTranslatorConfig::openai_compatible(
            "https://api.openai.com/v1/chat/completions",
            "gpt-4o-mini",
        ),
        handle.clone(),
        Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        true,
    )
    .expect("normal user handle configures BYOK LLM translator");

    app.configure_http_translation_api_provider(
        TrustLevel::UserDirect,
        HttpTranslationApiConfig::libre_translate("https://libretranslate.example/translate"),
        Some(handle.clone()),
        Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        true,
    )
    .expect("normal user handle configures HTTP translation provider");

    let deleted = app
        .delete_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("delete user handle");
    assert_eq!(deleted, VaultAccessOutcome::Allowed(true));
}

#[cfg(feature = "persistence")]
#[test]
fn profile_redb_vault_sealing_keeps_byok_vault_free_of_profile_master_key() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use browser_app::ProfileBootstrapOptions;
    use browser_core::{
        ActionRiskLevel, AuthorizedCookieMetadata, CookieSameSite, GrantDuration,
        OAuthClientRegistration, PreAuthorizationScope, SecretCookieValue, SecretOAuthClientSecret,
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let profile_dir = std::env::temp_dir().join(format!(
        "rust_browser_wave22a_isolation_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&profile_dir).expect("create temp profile dir");

    let master_material =
        browser_migrator::generate_vault_master_secret_hex().expect("generate master material");
    let clone_material =
        || browser_migrator::ZeroizingVaultPayload::new(master_material.as_str().to_owned());
    let opts = ProfileBootstrapOptions::default();

    {
        let (app, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_material(),
        )
        .expect("open profile with explicit master material");

        let grant = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://github.com", "navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowPermanently,
                ActionRiskLevel::High,
                "wave22a grant",
            )
            .expect("create grant");

        let reg = OAuthClientRegistration::new(
            "github",
            "wave22a-client",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "http://127.0.0.1:8765/callback",
            vec!["read:user".to_owned()],
        )
        .expect("valid oauth registration");
        app.register_oauth_client(
            TrustLevel::UserDirect,
            reg,
            SecretOAuthClientSecret::new("wave22a-oauth-value-1122").expect("valid oauth value"),
        )
        .expect("register oauth client");

        let cookie_meta = AuthorizedCookieMetadata {
            cookie_id: "wave22a-cookie".to_owned(),
            domain: "github.com".to_owned(),
            path: "/".to_owned(),
            name: "gh_wave22a".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Lax,
            expires_epoch_secs: None,
            bound_grant_id: grant.grant_id,
        };
        app.store_authorized_cookie(
            TrustLevel::UserDirect,
            cookie_meta,
            SecretCookieValue::new("wave22a-cookie-value-3344").expect("valid cookie value"),
        )
        .expect("store authorized cookie");

        // Direct read on app.byok_vault() cannot retrieve any profile master key.
        let reserved_handle =
            VaultKeyHandle::new("profile/oauth-vault-master-key").expect("valid handle");
        assert!(matches!(
            app.byok_vault()
                .get_key(TrustLevel::TrustedSystem, &reserved_handle)
                .expect("direct vault read"),
            VaultAccessOutcome::Allowed(None)
        ));
    }

    // Reopen and confirm OAuth client + authorized cookie unseal cleanly.
    {
        let (app2, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_material(),
        )
        .expect("reopen profile");
        assert_eq!(app2.list_oauth_clients().expect("list clients").len(), 1);
        assert_eq!(
            app2.list_authorized_cookies().expect("list cookies").len(),
            1
        );
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[cfg(feature = "desktop-keyring")]
#[test]
fn desktop_keyring_records_isolated_profile_master_service_and_mobile_fails_closed() {
    for mobile_target in [AppHostTarget::Android, AppHostTarget::Ios] {
        let mobile = BrowserApp::new(
            mobile_target,
            BrowserConfig::default(),
            ViewportSize::new(390, 844, 3.0),
        );
        assert!(matches!(
            mobile.with_os_keyring_vault("wave22a-custom-service"),
            Err(CoreError::TaintBlocked(_))
        ));
    }

    let desktop = desktop_app()
        .with_os_keyring_vault("wave22a-custom-service")
        .expect("desktop os keyring attaches lazily without profile store");
    assert!(desktop.is_os_keyring_vault_active());

    let records = desktop.orchestrator().audit_sink().snapshot();
    assert!(
        records.iter().any(|r| {
            r.summary.contains("service=wave22a-custom-service")
                && r.summary
                    .contains("profile_master_service=wave22a-custom-service.profile-master")
        }),
        "expected audit record showing isolated .profile-master keyring service"
    );
}
