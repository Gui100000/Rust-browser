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

    let raw_client_secret = "oauth-secret-wave18-never-plaintext-7731";
    let raw_cookie_value = "auth-cookie-wave18-never-plaintext-8842";

    let (perm_grant_id, times_grant_id, session_grant_id, handoff_id);
    {
        let (mut app, _report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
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
        let (mut app2, _report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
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

    // Restart #3: verify history AND encrypted OAuth records remain erased on disk!
    {
        let (app3, _report) = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            &profile_dir,
            ViewportSize::new(1280, 800, 1.0),
            &opts,
        )
        .expect("open profile #3");
        assert!(app3.browsing_history_store().is_empty());
        assert!(app3.list_oauth_clients().expect("list clients").is_empty());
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
