//! Wave 18 integration tests for unified `profile.redb` ownership (`[T-20261219-01]`):
//! - Single `profile.redb` (NO separate `governance.redb`)
//! - AEAD-encrypted `ZeroizingOAuthCookieVault` persistence (`Argon2id` + `XChaCha20Poly1305`)
//!   with zero plaintext secrets on disk
//! - Redacted `BrowserActionLogStore`, `PreAuthorizationStore` (with `AllowForSession` startup
//!   pruning), `SessionHandoffWorkspace`, and `MultiAgentBridge` `banned_participants` restart
//!   roundtrip
//! - Atomic `try_clear_browsing_data` erasing history + encrypted OAuth cookies in one transaction
//! - Schema v2 & live BYOK vault verification wired through `BrowserApp`

#![cfg(feature = "persistence")]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{HandoffPacket, ParticipantDescriptor, ParticipantRole};
use browser_app::{AppHostTarget, BrowserApp, ProfileBootstrapOptions};
use browser_core::{
    ActionActorSegment, ActionOutcome, ActionRiskLevel, ActionSensitivity, ActionSeverity,
    ActorIdentity, AgentOAuthCookieVault, AuthorizedCookieMetadata, BrowserActionLogEntry,
    ByokProviderRef, ClearBrowsingDataScope, CookieSameSite, GrantDuration, LlmProviderId,
    OAuthClientRegistration, PROFILE_STORE_SCHEMA_VERSION, PreAuthorizationScope, RedbProfileStore,
    SecretApiKey, SecretCookieValue, SecretOAuthClientSecret, TabManager, TrustLevel,
    VaultAccessOutcome, VaultConfig, VaultKeyHandle, ViewportSize,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "rust_browser_wave18_{label}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn unified_profile_redb_roundtrips_oauth_vault_and_all_governance_tables_without_plaintext() {
    let profile_dir = unique_temp_dir("roundtrip");
    let opts = ProfileBootstrapOptions::default();
    let test_vault_key =
        browser_migrator::generate_vault_master_secret_hex().expect("generate test vault key");
    let clone_test_key =
        || browser_migrator::ZeroizingVaultPayload::new(test_vault_key.as_str().to_owned());

    let raw_client_secret = "oauth-secret-wave18-never-plaintext-7731";
    let raw_cookie_value = "auth-cookie-wave18-never-plaintext-8842";

    let (perm_grant_id, times_grant_id, session_grant_id, handoff_id);
    {
        let (mut app, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_test_key(),
        )
        .expect("open profile #1");

        // 1. Pre-auth grants: AllowPermanently, AllowTimes(3) with 1 use consumed, AllowForSession
        let perm = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://github.com", "navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowPermanently,
                ActionRiskLevel::High,
                "perm grant",
            )
            .expect("create permanent grant");
        perm_grant_id = perm.grant_id.clone();

        let times = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://docs.rs", "download", None)
                    .expect("valid scope"),
                GrantDuration::AllowTimes { remaining: 3 },
                ActionRiskLevel::High,
                "times grant",
            )
            .expect("create times grant");
        times_grant_id = times.grant_id.clone();
        let _ = app
            .pre_authorization_store()
            .evaluate_and_consume(
                "https://docs.rs",
                "download",
                ActionSensitivity::LocalFileUpload,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("consume 1 use of times grant");

        let sess = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://ephemeral.example", "navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowForSession {
                    session_id: "session-before-restart".to_owned(),
                },
                ActionRiskLevel::High,
                "ephemeral session grant",
            )
            .expect("create session grant");
        session_grant_id = sess.grant_id.clone();

        // 2. Encrypted OAuth client & authorized cookie
        let reg = OAuthClientRegistration::new(
            "github",
            "client-id-wave18",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "http://127.0.0.1:8765/callback",
            vec!["read:user".to_owned()],
        )
        .expect("valid oauth registration");
        let oauth_outcome = app
            .register_oauth_client(
                TrustLevel::UserDirect,
                reg,
                SecretOAuthClientSecret::new(raw_client_secret).expect("valid client secret"),
            )
            .expect("register oauth client");
        assert!(matches!(oauth_outcome, VaultAccessOutcome::Allowed(())));

        let cookie_meta = AuthorizedCookieMetadata {
            cookie_id: "gh-session-cookie".to_owned(),
            domain: "github.com".to_owned(),
            path: "/".to_owned(),
            name: "gh_sess".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Lax,
            expires_epoch_secs: None,
            bound_grant_id: perm_grant_id.clone(),
        };
        let cookie_outcome = app
            .store_authorized_cookie(
                TrustLevel::UserDirect,
                cookie_meta,
                SecretCookieValue::new(raw_cookie_value).expect("valid cookie value"),
            )
            .expect("store authorized cookie");
        assert!(matches!(cookie_outcome, VaultAccessOutcome::Allowed(())));

        // 3. Redacted action log entry (containing a secret-shaped token that must be redacted)
        app.record_action_log(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "wave18.test_action",
                "Bearer sk-supersecret-should-be-redacted-12345",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_target("https://github.com/org/repo"),
        );

        // 4. Looped-agent handoff packet
        let packet = HandoffPacket::new(
            app.tabs().session_id().0.clone(),
            "agent-alpha",
            "Resume after restart",
            TrustLevel::UserDirect,
        );
        let saved = app
            .orchestrator()
            .session_handoff_workspace()
            .save_packet(packet)
            .expect("save handoff packet");
        handoff_id = saved.handoff_id.clone();

        // 5. Multi-agent bridge permanent ban
        app.orchestrator()
            .multi_agent_bridge()
            .register_participant(ParticipantDescriptor {
                participant_id: "spammer-bot".to_owned(),
                display_name: "Spammer".to_owned(),
                role: ParticipantRole::AiAgent,
                max_trust_level: TrustLevel::ExternalToolOutput,
                allowed_capabilities: Vec::new(),
            })
            .expect("register spammer");
        app.orchestrator()
            .multi_agent_bridge()
            .ban_participant(
                "spammer-bot",
                "repeated flood",
                ActorIdentity::Human,
                TrustLevel::UserDirect,
            )
            .expect("ban spammer");

        // 6. Browsing history entry
        app.open_tab("https://example.com/wave18-history")
            .expect("open tab");
    }

    // Verify single unified profile.redb (NO separate governance.redb!)
    let profile_db_path = profile_dir.join("profile.redb");
    assert!(profile_db_path.is_file(), "profile.redb must exist");
    assert!(
        !profile_dir.join("governance.redb").exists(),
        "separate governance.redb must NOT exist per [T-20261219-01]"
    );

    // Raw byte scan of profile.redb: ZERO plaintext OAuth secrets or cookies on disk!
    let raw_bytes = std::fs::read(&profile_db_path).expect("read profile.redb bytes");
    assert!(
        !contains_subslice(&raw_bytes, raw_client_secret.as_bytes()),
        "profile.redb must not contain plaintext OAuth client secret bytes"
    );
    assert!(
        !contains_subslice(&raw_bytes, raw_cookie_value.as_bytes()),
        "profile.redb must not contain plaintext authorized cookie bytes"
    );
    assert!(
        !contains_subslice(&raw_bytes, b"sk-supersecret-should-be-redacted-12345"),
        "profile.redb action log must redact sensitive tokens before persistence"
    );

    // Restart into a fresh BrowserApp instance on the same profile_dir!
    {
        let (mut app2, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_test_key(),
        )
        .expect("open profile #2");

        // Pre-auth grants: permanent & times survived (with consumed_uses=1), AllowForSession pruned!
        let grants = app2
            .pre_authorization_store()
            .list_grants()
            .expect("list grants after restart");
        assert!(
            grants.iter().any(|g| g.grant_id == perm_grant_id),
            "permanent grant must survive restart"
        );
        let restored_times = grants
            .iter()
            .find(|g| g.grant_id == times_grant_id)
            .expect("AllowTimes grant must survive restart");
        assert_eq!(
            restored_times.consumed_uses, 1,
            "consumed_uses must survive restart"
        );
        assert!(
            !grants.iter().any(|g| g.grant_id == session_grant_id),
            "AllowForSession grant must be pruned on startup"
        );

        // Encrypted OAuth client & authorized cookie decrypted & restored!
        let clients = app2.list_oauth_clients().expect("list oauth clients");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].provider_id, "github");
        let secret = app2
            .oauth_cookie_vault()
            .get_oauth_client_secret("github")
            .expect("read oauth secret")
            .expect("oauth secret present");
        assert_eq!(secret.expose_secret().len(), raw_client_secret.len());
        assert!(secret.expose_secret() == raw_client_secret);

        let cookie_outcome = app2
            .get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "gh-session-cookie")
            .expect("read authorized cookie");
        match cookie_outcome {
            VaultAccessOutcome::Allowed(Some(cookie_val)) => {
                assert!(cookie_val.expose_secret() == raw_cookie_value);
            }
            other => panic!("expected restored authorized cookie, got {other:?}"),
        }

        // Action log restored & redacted
        let logs = app2.orchestrator().action_log_store().snapshot();
        assert!(
            logs.iter().any(|e| e.action_kind == "wave18.test_action"),
            "redacted action log entry must survive restart"
        );

        // Handoff packet restored
        let packets = app2.list_handoff_packets();
        assert!(
            packets.iter().any(|p| p.handoff_id == handoff_id),
            "handoff packet must survive restart"
        );

        // Bridge ban restored -> banned spammer cannot re-register!
        let ban_err = app2
            .orchestrator()
            .multi_agent_bridge()
            .register_participant(ParticipantDescriptor {
                participant_id: "spammer-bot".to_owned(),
                display_name: "Spammer".to_owned(),
                role: ParticipantRole::AiAgent,
                max_trust_level: TrustLevel::ExternalToolOutput,
                allowed_capabilities: Vec::new(),
            });
        assert!(
            ban_err.is_err(),
            "persisted bridge ban must prevent banned participant from rejoining after restart"
        );

        // Atomic clear_browsing_data(history + cookies) erases BOTH history and encrypted OAuth cookies!
        let receipt = app2
            .try_clear_browsing_data(ClearBrowsingDataScope {
                history: true,
                cookies: true,
                storage: false,
                cache: false,
                open_tabs: false,
            })
            .expect("atomic clear_browsing_data succeeds");
        assert!(receipt.session_rotated);
        assert!(app2.list_oauth_clients().expect("list clients").is_empty());
        assert!(
            app2.list_authorized_cookies()
                .expect("list cookies")
                .is_empty()
        );
    }

    // Restart #3: verify history AND encrypted `cookie:*` rows remain erased on disk,
    // while persisted `oauth:*` client registrations survive cookie cleanup!
    {
        let (app3, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_test_key(),
        )
        .expect("open profile #3");
        assert!(app3.browsing_history_store().is_empty());
        let remaining_clients = app3.list_oauth_clients().expect("list clients");
        assert_eq!(
            remaining_clients.len(),
            1,
            "persisted oauth:* client registrations must survive cookie-prefix cleanup"
        );
        assert_eq!(remaining_clients[0].provider_id, "github");
        assert!(
            app3.list_authorized_cookies()
                .expect("list cookies")
                .is_empty()
        );
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn profile_redb_records_schema_v2_and_browser_app_wires_live_byok_verifier() {
    let profile_dir = unique_temp_dir("schema_byok");
    let db_path = profile_dir.join("profile.redb");
    {
        let store = RedbProfileStore::open(&db_path).expect("open profile.redb");
        assert_eq!(
            store.schema_version().expect("schema version"),
            PROFILE_STORE_SCHEMA_VERSION
        );
    }

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        browser_core::BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let vault_cfg = VaultConfig {
        providers: vec![ByokProviderRef {
            provider: LlmProviderId::new("anthropic").expect("valid provider"),
            key_handle: VaultKeyHandle::new("anthropic/main").expect("valid handle"),
            endpoint_url: None,
        }],
    };
    app.set_vault_config(vault_cfg);

    let session_id = app.tabs().session_id().0.clone();
    app.pre_authorization_store()
        .grant(
            TrustLevel::UserDirect,
            PreAuthorizationScope::new("*", "use_byok_key", None).expect("valid scope"),
            GrantDuration::AllowForSession { session_id },
            ActionRiskLevel::Critical,
            "byok test",
        )
        .expect("create grant");

    // Verify live BYOK verifier wired into BrowserApp: before storing key, fails closed;
    // after storing key via store_byok_api_key, live verifier confirms presence!
    let handle = VaultKeyHandle::new("anthropic/main").expect("valid handle");
    let before = app
        .has_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("contains before");
    assert_eq!(before, VaultAccessOutcome::Allowed(false));

    app.store_byok_api_key(
        TrustLevel::UserDirect,
        &handle,
        SecretApiKey::new("sk-ant-wave18-test-0001").expect("valid key"),
    )
    .expect("store key in BrowserApp");

    let after = app
        .has_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("contains after");
    assert_eq!(after, VaultAccessOutcome::Allowed(true));

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn profile_without_keyring_or_master_key_keeps_oauth_secrets_ephemeral_and_preserves_governance() {
    let profile_dir = unique_temp_dir("ephemeral_no_key");
    let opts = ProfileBootstrapOptions::default();

    let canary_oauth_secret = "canary-oauth-secret-must-never-hit-disk-9911";
    let canary_cookie_value = "canary-cookie-value-must-never-hit-disk-2244";
    let provider_id = "github";
    let perm_grant_id;
    let handoff_id;

    {
        let (mut app, report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
        )
        .expect("open profile without vault key");

        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("in memory for this session only") && !w.contains("{:?}")),
            "expected plain-language ephemeral-only vault notice, got: {:?}",
            report.warnings
        );

        let perm = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://github.com", "navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowPermanently,
                ActionRiskLevel::High,
                "non-secret governance grant",
            )
            .expect("create permanent grant");
        perm_grant_id = perm.grant_id.clone();

        let reg = OAuthClientRegistration::new(
            provider_id,
            "client-id-ephemeral",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "http://127.0.0.1:8765/callback",
            vec!["read:user".to_owned()],
        )
        .expect("valid oauth registration");
        let oauth_outcome = app
            .register_oauth_client(
                TrustLevel::UserDirect,
                reg,
                SecretOAuthClientSecret::new(canary_oauth_secret).expect("valid secret"),
            )
            .expect("register oauth client in memory");
        assert!(matches!(oauth_outcome, VaultAccessOutcome::Allowed(())));

        let cookie_meta = AuthorizedCookieMetadata {
            cookie_id: "canary-cookie".to_owned(),
            domain: "github.com".to_owned(),
            path: "/".to_owned(),
            name: "gh_canary".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Lax,
            expires_epoch_secs: None,
            bound_grant_id: perm_grant_id.clone(),
        };
        let cookie_outcome = app
            .store_authorized_cookie(
                TrustLevel::UserDirect,
                cookie_meta,
                SecretCookieValue::new(canary_cookie_value).expect("valid cookie"),
            )
            .expect("store authorized cookie in memory");
        assert!(matches!(cookie_outcome, VaultAccessOutcome::Allowed(())));

        // Secrets remain usable in-memory during the current session.
        let in_mem_secret = app
            .oauth_cookie_vault()
            .get_oauth_client_secret(provider_id)
            .expect("read in-memory oauth secret")
            .expect("in-memory oauth secret present");
        assert_eq!(in_mem_secret.expose_secret(), canary_oauth_secret);

        // Non-secret governance tables still persist normally.
        app.record_action_log(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "wave20.non_secret_action",
            "governance action persists without vault key",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        let saved_packet = app
            .orchestrator()
            .session_handoff_workspace()
            .save_packet(HandoffPacket::new(
                app.tabs().session_id().0.clone(),
                "agent-beta",
                "Persist handoff without OAuth key",
                TrustLevel::UserDirect,
            ))
            .expect("save handoff packet");
        handoff_id = saved_packet.handoff_id.clone();

        app.orchestrator()
            .multi_agent_bridge()
            .register_participant(ParticipantDescriptor {
                participant_id: "ephemeral-ban-target".to_owned(),
                display_name: "Banned Bot".to_owned(),
                role: ParticipantRole::AiAgent,
                max_trust_level: TrustLevel::ExternalToolOutput,
                allowed_capabilities: Vec::new(),
            })
            .expect("register participant");
        app.orchestrator()
            .multi_agent_bridge()
            .ban_participant(
                "ephemeral-ban-target",
                "spam",
                ActorIdentity::Human,
                TrustLevel::UserDirect,
            )
            .expect("ban participant");
    }

    // Direct inspection of profile.redb: ZERO OAuth or cookie records persisted, and nothing
    // readable with the predictable path-derived passphrase!
    {
        let store = RedbProfileStore::open(profile_dir.join("profile.redb"))
            .expect("open profile.redb directly");
        let persisted = store
            .list_encrypted_oauth_records()
            .expect("list encrypted oauth records");
        let predictable_passphrase = format!(
            "rust-browser-profile-oauth-vault-v2:{}",
            profile_dir.to_string_lossy()
        );
        for (record_key, envelope_json) in &persisted {
            if let Some(pid) = record_key.strip_prefix("oauth:") {
                let aad = format!("profile-oauth-client:{pid}");
                assert!(
                    browser_migrator::unseal_oauth_client_record(
                        envelope_json,
                        &predictable_passphrase,
                        &aad,
                    )
                    .is_err(),
                    "persisted OAuth record must never unseal with predictable path-derived key"
                );
            }
            if let Some(cid) = record_key.strip_prefix("cookie:") {
                let aad = format!("profile-auth-cookie:{cid}");
                assert!(
                    browser_migrator::unseal_authorized_cookie_record(
                        envelope_json,
                        &predictable_passphrase,
                        &aad,
                    )
                    .is_err(),
                    "persisted cookie record must never unseal with predictable path-derived key"
                );
            }
        }
        assert!(
            persisted.is_empty(),
            "profile without OS keyring or explicit master key must not persist any OAuth or cookie records, found {}",
            persisted.len()
        );
    }

    // Reopen profile without a key: OAuth/cookies are empty, while all non-secret governance
    // tables hydrated cleanly!
    {
        let (app2, _report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
        )
        .expect("reopen profile without vault key");

        assert!(app2.list_oauth_clients().expect("list oauth").is_empty());
        assert!(
            app2.list_authorized_cookies()
                .expect("list cookies")
                .is_empty()
        );
        assert!(
            app2.pre_authorization_store()
                .list_grants()
                .expect("list grants")
                .iter()
                .any(|g| g.grant_id == perm_grant_id),
            "non-secret pre-auth grant must survive restart"
        );
        assert!(
            app2.orchestrator()
                .action_log_store()
                .snapshot()
                .iter()
                .any(|e| e.action_kind == "wave20.non_secret_action"),
            "non-secret action log must survive restart"
        );
        assert!(
            app2.list_handoff_packets()
                .iter()
                .any(|p| p.handoff_id == handoff_id),
            "non-secret handoff packet must survive restart"
        );
        assert!(
            app2.orchestrator()
                .multi_agent_bridge()
                .register_participant(ParticipantDescriptor {
                    participant_id: "ephemeral-ban-target".to_owned(),
                    display_name: "Banned Bot".to_owned(),
                    role: ParticipantRole::AiAgent,
                    max_trust_level: TrustLevel::ExternalToolOutput,
                    allowed_capabilities: Vec::new(),
                })
                .is_err(),
            "non-secret bridge ban must survive restart"
        );
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn legacy_predictable_envelopes_warn_without_crashing_and_new_records_reject_predictable_key() {
    let profile_dir = unique_temp_dir("legacy_envelopes");
    let opts = ProfileBootstrapOptions::default();

    // Seed profile.redb with a non-secret grant plus legacy envelopes sealed with the old
    // predictable path-derived passphrase.
    let grant_id;
    {
        let (app, _report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
        )
        .expect("bootstrap initial profile");
        let grant = app
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://example.org", "navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowPermanently,
                ActionRiskLevel::Low,
                "legacy profile non-secret grant",
            )
            .expect("create grant");
        grant_id = grant.grant_id;
    }

    let predictable_passphrase = format!(
        "rust-browser-profile-oauth-vault-v2:{}",
        profile_dir.to_string_lossy()
    );
    {
        let store = RedbProfileStore::open(profile_dir.join("profile.redb"))
            .expect("open profile.redb for legacy seeding");
        let legacy_reg = OAuthClientRegistration::new(
            "legacy-provider",
            "legacy-client",
            "https://legacy.example/oauth/authorize",
            "https://legacy.example/oauth/token",
            "http://127.0.0.1:8765/callback",
            vec!["read".to_owned()],
        )
        .expect("valid legacy oauth registration");
        let legacy_oauth_envelope = browser_migrator::seal_oauth_client_record(
            &legacy_reg,
            &SecretOAuthClientSecret::new("legacy-secret-1234").expect("valid secret"),
            &predictable_passphrase,
            "profile-oauth-client:legacy-provider",
        )
        .expect("seal legacy oauth record");
        store
            .put_encrypted_oauth_record("oauth:legacy-provider", &legacy_oauth_envelope)
            .expect("write legacy oauth record");

        let legacy_cookie = AuthorizedCookieMetadata {
            cookie_id: "legacy-cookie".to_owned(),
            domain: "legacy.example".to_owned(),
            path: "/".to_owned(),
            name: "legacy_sess".to_owned(),
            http_only: true,
            secure: true,
            same_site: CookieSameSite::Lax,
            expires_epoch_secs: None,
            bound_grant_id: grant_id.clone(),
        };
        let legacy_cookie_envelope = browser_migrator::seal_authorized_cookie_record(
            &legacy_cookie,
            &SecretCookieValue::new("legacy-cookie-val-5678").expect("valid cookie"),
            &predictable_passphrase,
            "profile-auth-cookie:legacy-cookie",
        )
        .expect("seal legacy cookie record");
        store
            .put_encrypted_oauth_record("cookie:legacy-cookie", &legacy_cookie_envelope)
            .expect("write legacy cookie record");
    }

    // Open with a fresh real high-entropy master key: startup MUST succeed, warn the user to
    // re-authenticate, skip the legacy unreadable records, and preserve non-secret governance!
    let real_key =
        browser_migrator::generate_vault_master_secret_hex().expect("generate real vault key");
    let clone_real_key =
        || browser_migrator::ZeroizingVaultPayload::new(real_key.as_str().to_owned());

    {
        let (app, report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_real_key(),
        )
        .expect("startup must not crash on legacy envelopes");

        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Skipped 2 saved OAuth or cookie record(s)")
                    && w.contains("re-authenticate")
                    && !w.contains("{:?}")),
            "expected plain-language re-authentication warning for 2 legacy records, got: {:?}",
            report.warnings
        );
        assert!(app.list_oauth_clients().expect("list oauth").is_empty());
        assert!(
            app.list_authorized_cookies()
                .expect("list cookies")
                .is_empty()
        );
        assert!(
            app.pre_authorization_store()
                .list_grants()
                .expect("list grants")
                .iter()
                .any(|g| g.grant_id == grant_id),
            "non-secret pre-auth grant must still hydrate alongside skipped legacy envelopes"
        );

        // Registering a new OAuth client seals it with the real key (not the predictable key).
        let fresh_reg = OAuthClientRegistration::new(
            "fresh-provider",
            "fresh-client",
            "https://fresh.example/oauth/authorize",
            "https://fresh.example/oauth/token",
            "http://127.0.0.1:8765/callback",
            vec!["read".to_owned()],
        )
        .expect("valid fresh oauth registration");
        app.register_oauth_client(
            TrustLevel::UserDirect,
            fresh_reg,
            SecretOAuthClientSecret::new("fresh-secret-real-key-4321").expect("valid secret"),
        )
        .expect("register fresh oauth client");
    }

    {
        let store = RedbProfileStore::open(profile_dir.join("profile.redb"))
            .expect("open profile.redb directly");
        let records = store
            .list_encrypted_oauth_records()
            .expect("list encrypted oauth records");
        let (_, fresh_envelope) = records
            .iter()
            .find(|(k, _)| k.as_str() == "oauth:fresh-provider")
            .expect("fresh OAuth record persisted");
        assert!(
            browser_migrator::unseal_oauth_client_record(
                fresh_envelope,
                &predictable_passphrase,
                "profile-oauth-client:fresh-provider",
            )
            .is_err(),
            "new OAuth record must NOT unseal with predictable path-derived passphrase"
        );
    }

    // Reopening with the same real key restores the fresh OAuth client!
    {
        let (app2, _report) = BrowserApp::open_with_profile_and_vault_key(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
            clone_real_key(),
        )
        .expect("reopen with real key");
        let clients = app2.list_oauth_clients().expect("list oauth");
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].provider_id, "fresh-provider");
    }

    // Empty explicit master key must fail closed.
    let empty_err = BrowserApp::open_with_profile_and_vault_key(
        AppHostTarget::Desktop,
        &profile_dir,
        ViewportSize::new(1280, 800, 1.0),
        &opts,
        browser_migrator::ZeroizingVaultPayload::new("   ".to_owned()),
    );
    assert!(empty_err.is_err(), "empty master key must fail closed");

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[cfg(feature = "desktop-keyring")]
#[test]
fn desktop_keyring_fails_closed_on_mobile_targets_and_never_downgrades_to_predictable_key() {
    let profile_dir = unique_temp_dir("desktop_keyring_fail_closed");
    let opts = ProfileBootstrapOptions::default();

    for mobile_target in [AppHostTarget::Android, AppHostTarget::Ios] {
        let mobile_app = BrowserApp::new(
            mobile_target,
            browser_core::BrowserConfig::default(),
            ViewportSize::new(390, 844, 3.0),
        );
        assert!(
            matches!(
                mobile_app.with_default_os_keyring_vault(),
                Err(browser_core::CoreError::TaintBlocked(_))
            ),
            "with_default_os_keyring_vault must fail closed with TaintBlocked on {mobile_target:?}"
        );

        let bootstrap_err = BrowserApp::open_with_profile_and_os_keyring(
            mobile_target,
            &profile_dir,
            ViewportSize::new(390, 844, 3.0),
            &opts,
        );
        assert!(
            matches!(
                bootstrap_err,
                Err(browser_app::ProfileBootstrapError {
                    error: browser_core::CoreError::TaintBlocked(_),
                    ..
                })
            ),
            "open_with_profile_and_os_keyring must fail closed with TaintBlocked on {mobile_target:?}"
        );
    }

    // Calling with_default_os_keyring_vault on an already-opened desktop profile must either
    // succeed using a real OS keyring (never the predictable path-derived key) or fail closed
    // with an explicit OS keyring error.
    let (opened, _report) = BrowserApp::open_with_profile(
        AppHostTarget::Desktop,
        &profile_dir,
        ViewportSize::new(1280, 800, 1.0),
        &opts,
    )
    .expect("open desktop profile");
    match opened.with_default_os_keyring_vault() {
        Ok(app) => {
            let reg = OAuthClientRegistration::new(
                "keyring-canary",
                "keyring-client",
                "https://keyring.example/authorize",
                "https://keyring.example/token",
                "http://127.0.0.1:8765/callback",
                vec!["read".to_owned()],
            )
            .expect("valid registration");
            app.register_oauth_client(
                TrustLevel::UserDirect,
                reg,
                SecretOAuthClientSecret::new("keyring-secret-9999").expect("valid secret"),
            )
            .expect("register oauth client under live OS keyring");
            drop(app);

            let store = RedbProfileStore::open(profile_dir.join("profile.redb"))
                .expect("open profile.redb");
            let records = store.list_encrypted_oauth_records().expect("list records");
            let (_, envelope) = records
                .iter()
                .find(|(k, _)| k.as_str() == "oauth:keyring-canary")
                .expect("keyring record persisted");
            let predictable = format!(
                "rust-browser-profile-oauth-vault-v2:{}",
                profile_dir.to_string_lossy()
            );
            assert!(
                browser_migrator::unseal_oauth_client_record(
                    envelope,
                    &predictable,
                    "profile-oauth-client:keyring-canary",
                )
                .is_err(),
                "OS keyring-backed record must never unseal with predictable path-derived key"
            );
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("OS keyring"),
                "expected explicit OS keyring failure when daemon unavailable, got: {msg}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}
