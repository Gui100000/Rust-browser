use super::*;

#[test]
fn reserved_internal_vault_handles_block_case_whitespace_and_slash_variants() {
    for reserved in [
        "profile/oauth-vault-master-key",
        "PROFILE/oauth-vault-master-key",
        " PROFILE/oauth-vault-master-key ",
        "\tProfile/custom\n",
        "/profile/oauth-vault-master-key",
        "///PROFILE/oauth-vault-master-key",
        "profile:oauth-vault-master-key",
        "PROFILE:master",
        "profile",
        "internal/master-key",
        " INTERNAL/master-key ",
        "internal:master-key",
        "internal",
    ] {
        assert!(
            is_reserved_internal_vault_handle(reserved),
            "expected reserved internal handle to be rejected: {reserved}"
        );
    }

    for allowed in [
        "byok:openai:primary",
        "anthropic/main",
        "openai-prod-handle",
        "my-profile-key",
        "profile-backup/key",
        "internal-notes/key",
    ] {
        assert!(
            !is_reserved_internal_vault_handle(allowed),
            "expected normal user BYOK handle to be allowed: {allowed}"
        );
    }
}

#[test]
fn profile_master_keyring_service_name_is_isolated_from_byok_service() {
    let isolated = profile_master_keyring_service_name("pure-rust-ai-hybrid-browser");
    assert_eq!(isolated, "pure-rust-ai-hybrid-browser.profile-master");
    assert_ne!(isolated, "pure-rust-ai-hybrid-browser");
}

#[cfg(feature = "persistence")]
#[test]
fn configure_and_builder_oauth_vault_master_key_preserve_behavior_and_status_redaction() {
    use browser_core::CoreError;

    use crate::BrowserApp;

    let mut app = BrowserApp::new(
        crate::AppHostTarget::Desktop,
        browser_core::BrowserConfig::default(),
        browser_core::ViewportSize::new(1280, 720, 1.0),
    );

    let empty_err = app
        .configure_oauth_vault_master_key(browser_migrator::ZeroizingVaultPayload::new(
            String::new(),
        ))
        .expect_err("empty key must be rejected");
    assert!(matches!(empty_err, CoreError::ConfigError(_)));

    let whitespace_err = app
        .configure_oauth_vault_master_key(browser_migrator::ZeroizingVaultPayload::new(
            "   \t\n ".to_owned(),
        ))
        .expect_err("whitespace-only key must be rejected");
    assert!(matches!(whitespace_err, CoreError::ConfigError(_)));
    assert!(app.oauth_vault_cipher.is_none());

    let sample_vault_material = "test-vault-material-9f8e7d6c5b4a";
    app.configure_oauth_vault_master_key(browser_migrator::ZeroizingVaultPayload::new(
        sample_vault_material.to_owned(),
    ))
    .expect("in-place vault configuration should succeed");
    assert!(
        app.oauth_vault_cipher
            .as_ref()
            .is_some_and(crate::profile_vault::OAuthVaultCipher::is_active)
    );

    let summary_debug = format!("{:?}", app.status_summary());
    assert!(
        !summary_debug.contains(sample_vault_material),
        "status_summary must never expose vault material"
    );

    let builder_app = BrowserApp::new(
        crate::AppHostTarget::Desktop,
        browser_core::BrowserConfig::default(),
        browser_core::ViewportSize::new(1280, 720, 1.0),
    )
    .with_oauth_vault_master_key(browser_migrator::ZeroizingVaultPayload::new(
        sample_vault_material.to_owned(),
    ))
    .expect("builder compatibility wrapper should succeed");
    assert!(
        builder_app
            .oauth_vault_cipher
            .as_ref()
            .is_some_and(crate::profile_vault::OAuthVaultCipher::is_active)
    );
    let builder_summary_debug = format!("{:?}", builder_app.status_summary());
    assert!(
        !builder_summary_debug.contains(sample_vault_material),
        "builder status_summary must never expose vault material"
    );
}
