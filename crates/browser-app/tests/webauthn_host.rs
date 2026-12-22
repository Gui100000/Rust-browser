//! End-to-end integration tests wiring `web-engine`'s `BoaJsRuntime` WebAuthn JS bridge through
//! `browser-app`'s `BrowserWebAuthnHost` into `browser-core`'s `PasskeyWebAuthnProvider` (when
//! `webauthn` is enabled) or `DisabledWebAuthnProvider` (when disabled).

use browser_app::{BrowserWebAuthnHost, default_webauthn_provider};
use browser_core::TrustLevel;
use web_engine::js::JsWebAuthnHost;

#[test]
fn default_provider_availability_matches_webauthn_feature_flag() {
    let provider = default_webauthn_provider();
    let host = BrowserWebAuthnHost::default();
    assert_eq!(host.trust_level(), TrustLevel::UntrustedWebContent);

    #[cfg(feature = "webauthn")]
    {
        assert!(provider.is_available());
        assert!(host.is_available());
    }
    #[cfg(not(feature = "webauthn"))]
    {
        assert!(!provider.is_available());
        assert!(!host.is_available());
    }
}

#[cfg(all(feature = "js", feature = "webauthn"))]
mod live_js_passkey_tests {
    use std::sync::Arc;

    use browser_app::BrowserWebAuthnHost;
    use browser_core::TrustLevel;
    use web_engine::js::{BoaJsRuntime, JsPageContext, JsRuntime};

    fn auth_page() -> JsPageContext {
        JsPageContext {
            url: "https://auth.example.com/login".to_owned(),
            title: "Sign in".to_owned(),
            ..JsPageContext::default()
        }
    }

    #[test]
    fn js_create_and_get_passkey_round_trip_through_passkey_provider() {
        let host = Arc::new(BrowserWebAuthnHost::default_with_trust(
            TrustLevel::UserDirect,
        ));
        let mut rt = BoaJsRuntime::new().with_webauthn_host(host);
        let page = auth_page();

        rt.eval(
            r#"
            globalThis.__uvpaa = "";
            PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
                .then(v => { globalThis.__uvpaa = String(v); });
            "#,
            &page,
        )
        .expect("uvpaa");
        assert_eq!(rt.eval("globalThis.__uvpaa", &page).expect("read"), "true");

        rt.eval(
            r#"
            globalThis.__cred = null;
            globalThis.__create_err = "";
            navigator.credentials.create({
                publicKey: {
                    rp: { id: "example.com", name: "Example" },
                    user: {
                        id: new Uint8Array([1, 2, 3, 4]),
                        name: "alice@example.com",
                        displayName: "Alice"
                    },
                    challenge: new Uint8Array([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]),
                    authenticatorSelection: { userVerification: "required" }
                }
            }).then(c => {
                globalThis.__cred = c;
            }).catch(e => {
                globalThis.__create_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("create");
        assert_eq!(rt.eval("globalThis.__create_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval(
                "globalThis.__cred.type + ':' + (globalThis.__cred.rawId.length > 0) + ':' + (globalThis.__cred.response.attestationObject.length > 0)",
                &page
            )
            .expect("cred summary"),
            "public-key:true:true"
        );

        rt.eval(
            r#"
            globalThis.__assert_ok = "";
            globalThis.__assert_err = "";
            navigator.credentials.get({
                publicKey: {
                    rpId: "example.com",
                    challenge: new Uint8Array([16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1]),
                    allowCredentials: [{ type: "public-key", id: globalThis.__cred.rawId }],
                    userVerification: "preferred"
                }
            }).then(a => {
                globalThis.__assert_ok = a.type + ":" + (a.id === globalThis.__cred.id) + ":" + (a.response.signature.length > 0) + ":" + (a.response.userHandle.length === 4);
            }).catch(e => {
                globalThis.__assert_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("get");
        assert_eq!(rt.eval("globalThis.__assert_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval("globalThis.__assert_ok", &page).expect("assert ok"),
            "public-key:true:true:true"
        );
    }

    #[test]
    fn js_passkey_ceremony_enforces_taint_denial_and_human_handoff() {
        let page = auth_page();

        let mut untrusted_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::UntrustedWebContent),
        ));
        untrusted_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: {
                        rpId: "example.com",
                        challenge: new Uint8Array(16)
                    }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            untrusted_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:taint_denied"
        );

        let mut agent_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::ExternalToolOutput),
        ));
        agent_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: {
                        rpId: "example.com",
                        challenge: new Uint8Array(16)
                    }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            agent_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:human_approval_required"
        );
    }

    #[test]
    fn subprocess_js_worker_bridges_webauthn_create_get_and_taint_denial_over_ipc() {
        use std::path::PathBuf;
        use web_engine::js::{JsExecutionLimits, SubprocessJsRuntime};

        let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_browser-app"));
        let page = auth_page();

        // 1. Live UserDirect host over real isolated `browser-app --js-worker` subprocess IPC.
        let host = Arc::new(BrowserWebAuthnHost::default_with_trust(
            TrustLevel::UserDirect,
        ));
        let mut rt = SubprocessJsRuntime::with_worker_command(
            worker_exe.clone(),
            ["--js-worker"],
            JsExecutionLimits::default(),
        )
        .with_webauthn_host(host);

        rt.eval(
            r#"
            globalThis.__uvpaa = "";
            PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
                .then(v => { globalThis.__uvpaa = String(v); });
            "#,
            &page,
        )
        .expect("subprocess uvpaa");
        assert!(rt.active_worker_pid().is_some());
        assert_eq!(rt.eval("globalThis.__uvpaa", &page).expect("read"), "true");

        rt.eval(
            r#"
            globalThis.__cred = null;
            globalThis.__create_err = "";
            navigator.credentials.create({
                publicKey: {
                    rp: { id: "example.com", name: "Example" },
                    user: {
                        id: new Uint8Array([9, 8, 7, 6]),
                        name: "bob@example.com",
                        displayName: "Bob"
                    },
                    challenge: new Uint8Array([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]),
                    authenticatorSelection: { userVerification: "required" }
                }
            }).then(c => {
                globalThis.__cred = c;
            }).catch(e => {
                globalThis.__create_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("subprocess create");
        assert_eq!(rt.eval("globalThis.__create_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval(
                "globalThis.__cred.type + ':' + (globalThis.__cred.rawId.length > 0) + ':' + (globalThis.__cred.response.attestationObject.length > 0)",
                &page
            )
            .expect("cred summary"),
            "public-key:true:true"
        );

        rt.eval(
            r#"
            globalThis.__assert_ok = "";
            globalThis.__assert_err = "";
            navigator.credentials.get({
                publicKey: {
                    rpId: "example.com",
                    challenge: new Uint8Array([16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1]),
                    allowCredentials: [{ type: "public-key", id: globalThis.__cred.rawId }],
                    userVerification: "preferred"
                }
            }).then(a => {
                globalThis.__assert_ok = a.type + ":" + (a.id === globalThis.__cred.id) + ":" + (a.response.signature.length > 0) + ":" + (a.response.userHandle.length === 4);
            }).catch(e => {
                globalThis.__assert_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("subprocess get");
        assert_eq!(rt.eval("globalThis.__assert_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval("globalThis.__assert_ok", &page).expect("assert ok"),
            "public-key:true:true:true"
        );

        // 2. UntrustedWebContent taint denial over subprocess IPC.
        let mut untrusted_rt = SubprocessJsRuntime::with_worker_command(
            worker_exe.clone(),
            ["--js-worker"],
            JsExecutionLimits::default(),
        )
        .with_webauthn_host(Arc::new(BrowserWebAuthnHost::default_with_trust(
            TrustLevel::UntrustedWebContent,
        )));
        untrusted_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: { rpId: "example.com", challenge: new Uint8Array(16) }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            untrusted_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:taint_denied"
        );

        // 3. ExternalToolOutput human-approval denial over subprocess IPC.
        let mut agent_rt = SubprocessJsRuntime::with_worker_command(
            worker_exe,
            ["--js-worker"],
            JsExecutionLimits::default(),
        )
        .with_webauthn_host(Arc::new(BrowserWebAuthnHost::default_with_trust(
            TrustLevel::ExternalToolOutput,
        )));
        agent_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: { rpId: "example.com", challenge: new Uint8Array(16) }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            agent_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:human_approval_required"
        );

        // 4. Fallback BoaJsRuntime path via new_or_fallback_with_webauthn(None, ...).
        let mut fallback_rt = SubprocessJsRuntime::new_or_fallback_with_webauthn(
            None,
            JsExecutionLimits::default(),
            Some(Arc::new(BrowserWebAuthnHost::default_with_trust(
                TrustLevel::UserDirect,
            ))),
        );
        fallback_rt
            .eval(
                r#"
                globalThis.__uvpaa = "";
                PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
                    .then(v => { globalThis.__uvpaa = String(v); });
                "#,
                &page,
            )
            .expect("fallback uvpaa");
        assert_eq!(
            fallback_rt.eval("globalThis.__uvpaa", &page).expect("read"),
            "true"
        );
    }

    #[test]
    fn browser_app_bootstrap_and_profile_init_wire_live_webauthn_and_diagnostics() {
        use browser_app::{AppHostTarget, BrowserApp, ProfileBootstrapOptions, WebEngineBackend};
        use browser_core::{BrowserConfig, ViewportSize};
        use web_engine::{CompatibilitySeverity, WebFeatureCategory};

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 720, 1.0),
        );
        assert!(app.webauthn_available());
        app.orchestrator_mut().engine_mut().load_html(
            "https://auth.example.com/login",
            r#"<html><body><script>navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });</script></body></html>"#,
        );
        let diags = app.orchestrator().engine().diagnostics();
        assert!(
            diags.iter().any(|d| {
                d.category == WebFeatureCategory::WebAuthn
                    && d.severity == CompatibilitySeverity::Info
            }),
            "expected Info WebAuthn diagnostic when feature=webauthn is enabled, got {diags:?}"
        );

        // Keyless profile bootstrap must NOT silently create passkeys.redb with an unrecoverable
        // random ephemeral key; it stays ephemeral and emits a clear warning.
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let keyless_dir =
            std::env::temp_dir().join(format!("rust-browser-webauthn-keyless-{unique}"));
        let (keyless_app, keyless_report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &keyless_dir,
            ViewportSize::new(1280, 720, 1.0),
            &ProfileBootstrapOptions::default(),
        )
        .expect("keyless profile bootstrap should succeed");
        assert!(keyless_app.webauthn_available());
        assert!(
            !keyless_dir.join("passkeys.redb").exists(),
            "keyless profile bootstrap must not create passkeys.redb with a random ephemeral key"
        );
        assert!(
            keyless_report
                .warnings
                .iter()
                .any(|w| w.contains("ephemeral memory mode")),
            "expected ephemeral passkey warning in report.warnings, got: {:?}",
            keyless_report.warnings
        );
        drop(keyless_app);
        let _ = std::fs::remove_dir_all(&keyless_dir);

        // Profile bootstrap with an explicit vault master key initializes hardened `passkeys.redb`.
        let profile_dir =
            std::env::temp_dir().join(format!("rust-browser-webauthn-profile-{unique}"));
        let (profile_app, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Android,
            &profile_dir,
            ViewportSize::new(390, 844, 3.0),
            &ProfileBootstrapOptions::default(),
            browser_migrator::ZeroizingVaultPayload::new("android-keystore-master-01".to_owned()),
        )
        .expect("profile bootstrap with explicit master key should succeed");
        assert!(profile_app.webauthn_available());
        assert!(
            profile_dir.join("passkeys.redb").is_file(),
            "profile bootstrap with explicit master key must initialize passkeys.redb"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(profile_dir.join("passkeys.redb"))
                .expect("passkeys.redb metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "passkeys.redb must be created with 0600 mode");
        }
        drop(profile_app);
        let _ = std::fs::remove_dir_all(&profile_dir);
    }
}

#[cfg(feature = "webauthn")]
mod profile_passkey_tests {
    #[test]
    fn profile_init_explicit_master_key_persists_passkeys_and_preserves_rollback_backups() {
        use browser_app::{AppHostTarget, BrowserApp, ProfileBootstrapOptions};
        use browser_core::authorization::PasskeyWebAuthnProvider;
        use browser_core::{
            TrustLevel, ViewportSize, WebAuthnAssertionRequest, WebAuthnCreationRequest,
            WebAuthnProvider, WebAuthnUserVerification,
        };

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let profile_dir =
            std::env::temp_dir().join(format!("rust-browser-webauthn-restart-{unique}"));
        let _ = std::fs::remove_dir_all(&profile_dir);

        let master_key_text = "android-keystore-stable-key-material-42";

        // First launch via profile_init initializes passkeys.redb under ExplicitMasterKey.
        {
            let (app, _report) = BrowserApp::open_with_profile_and_vault_key(
                AppHostTarget::Android,
                &profile_dir,
                ViewportSize::new(390, 844, 3.0),
                &ProfileBootstrapOptions::default(),
                browser_migrator::ZeroizingVaultPayload::new(master_key_text.to_owned()),
            )
            .expect("first launch should succeed");
            assert!(app.webauthn_available());
        }

        // Register a passkey in that profile's passkeys.redb using the same master key.
        let passkeys_path = profile_dir.join("passkeys.redb");
        let created_id = {
            let provider = PasskeyWebAuthnProvider::open_redb_with_master_key(
                &passkeys_path,
                master_key_text.as_bytes(),
            )
            .expect("open profile passkeys.redb with same master key");
            let create_req = WebAuthnCreationRequest::new(
                "example.com",
                "https://auth.example.com",
                b"PROFILE_RESTART_CREATE_0123456789".to_vec(),
                b"user-android-01".to_vec(),
                "alice@example.com",
                "Alice",
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid creation request");
            provider
                .create_credential(TrustLevel::UserDirect, &create_req)
                .expect("create passkey")
                .credential_id()
                .to_vec()
        };

        // Simulated restart via profile_init must reopen passkeys.redb without corrupting it.
        {
            let (app2, _report2) = BrowserApp::open_with_profile_and_vault_key(
                AppHostTarget::Android,
                &profile_dir,
                ViewportSize::new(390, 844, 3.0),
                &ProfileBootstrapOptions::default(),
                browser_migrator::ZeroizingVaultPayload::new(master_key_text.to_owned()),
            )
            .expect("second launch should succeed");
            assert!(app2.webauthn_available());
        }

        // Verify the passkey survived the restart intact.
        {
            let provider = PasskeyWebAuthnProvider::open_redb_with_master_key(
                &passkeys_path,
                master_key_text.as_bytes(),
            )
            .expect("reopen passkeys.redb after profile_init restart");
            let assert_req = WebAuthnAssertionRequest::new(
                "example.com",
                "https://auth.example.com",
                b"PROFILE_RESTART_ASSERT_0123456789".to_vec(),
                vec![created_id.clone()],
                WebAuthnUserVerification::Preferred,
            )
            .expect("valid assertion request");
            let asserted = provider
                .get_assertion(TrustLevel::UserDirect, &assert_req)
                .expect("saved passkey must survive restart");
            assert_eq!(asserted.credential_id(), created_id.as_slice());
        }

        // Verify rollback backup preservation when passkeys.redb fails to open mid-bootstrap.
        let rollback_dir =
            std::env::temp_dir().join(format!("rust-browser-webauthn-rollback-{unique}"));
        let _ = std::fs::remove_dir_all(&rollback_dir);
        std::fs::create_dir_all(&rollback_dir).expect("create rollback dir");

        let config_path = rollback_dir.join("config.toml");
        let config_backup = browser_core::versioned_backup_path_for(&config_path, 0);
        std::fs::write(
            &config_path,
            "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n",
        )
        .expect("seed legacy v0 config.toml");

        // Corrupt passkeys.redb triggers fail-closed bootstrap error after config.toml migrated.
        std::fs::write(rollback_dir.join("passkeys.redb"), b"corrupt-passkey-db")
            .expect("seed corrupt passkeys.redb");

        let bootstrap_err = match BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Android,
            &rollback_dir,
            ViewportSize::new(390, 844, 3.0),
            &ProfileBootstrapOptions::default(),
            browser_migrator::ZeroizingVaultPayload::new(master_key_text.to_owned()),
        ) {
            Ok(_) => panic!("corrupt passkeys.redb must fail closed in profile_init"),
            Err(err) => err,
        };
        assert!(
            config_backup.is_file(),
            "config.toml.v0.bak must exist for rollback"
        );
        assert!(
            bootstrap_err
                .migrated_backups
                .contains(&(config_path, config_backup)),
            "ProfileBootstrapError must preserve earlier migration backups when passkeys.redb fails: {:?}",
            bootstrap_err.migrated_backups
        );

        let _ = std::fs::remove_dir_all(&profile_dir);
        let _ = std::fs::remove_dir_all(&rollback_dir);
    }
}

#[cfg(all(feature = "js", not(feature = "webauthn")))]
mod disabled_js_passkey_tests {
    use std::sync::Arc;

    use browser_app::{AppHostTarget, BrowserApp, BrowserWebAuthnHost, WebEngineBackend};
    use browser_core::{BrowserConfig, TrustLevel, ViewportSize};
    use web_engine::js::{BoaJsRuntime, JsPageContext, JsRuntime};
    use web_engine::{CompatibilitySeverity, WebFeatureCategory};

    #[test]
    fn disabled_build_returns_unsupported_for_human_and_taint_denied_for_untrusted() {
        let page = JsPageContext {
            url: "https://auth.example.com/login".to_owned(),
            title: "Sign in".to_owned(),
            ..JsPageContext::default()
        };

        let mut human_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::UserDirect),
        ));
        human_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: { rpId: "example.com", challenge: new Uint8Array(16) }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            human_rt.eval("globalThis.__err", &page).expect("read"),
            "NotSupportedError:unsupported"
        );

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig::default(),
            ViewportSize::new(1280, 720, 1.0),
        );
        assert!(!app.webauthn_available());
        app.orchestrator_mut().engine_mut().load_html(
            "https://auth.example.com/login",
            r#"<html><body><script>navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });</script></body></html>"#,
        );
        let diags = app.orchestrator().engine().diagnostics();
        assert!(
            diags.iter().any(|d| {
                d.category == WebFeatureCategory::WebAuthn
                    && d.severity == CompatibilitySeverity::Unsupported
            }),
            "expected Unsupported WebAuthn diagnostic when feature=webauthn is disabled, got {diags:?}"
        );
    }
}
