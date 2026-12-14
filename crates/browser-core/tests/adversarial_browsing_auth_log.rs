#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use browser_core::{
    ACTION_LOG_SCHEMA_VERSION, ActionActorSegment, ActionLogAnalyzer, ActionLogAnalyzerConfig,
    ActionLogError, ActionLogFileFormat, ActionLogFilter, ActionLogFindingKind, ActionOutcome,
    ActionRiskLevel, ActionSensitivity, ActionSeverity, AgentOAuthCookieVault,
    AuthorizedCookieMetadata, BrowserActionLogEntry, BrowserActionLogStore, BrowsingHistoryStore,
    ClearBrowsingDataScope, CookieSameSite, CoreError, DefaultTaintFirewall, DownloadRegistry,
    DownloadState, GrantDuration, ImportMode, InMemoryTabManager, MAX_DOWNLOAD_FILENAME_LEN,
    MAX_OAUTH_CLIENT_ID_LEN, MAX_OAUTH_PROVIDER_ID_LEN, OAuthClientRegistration,
    PreAuthorizationDecision, PreAuthorizationScope, PreAuthorizationStore, SecretCookieValue,
    SecretOAuthClientSecret, TabId, TabManager, TaintGuardedOAuthAccess, TrustLevel,
    VaultAccessOutcome, ZeroizingOAuthCookieVault, assess_action_risk, redact_url_query_secrets,
    sanitize_download_filename, validate_oauth_redirect_uri,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_json_fuzz_string(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"{}[]\":,0123456789-truefalsn\\/\n\r\t abcd\"uD800";
        let len = self.gen_range(max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = ALPHABET[self.gen_range(ALPHABET.len())];
            out.push(b as char);
        }
        out
    }
}

fn unique_temp_path(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "rust_browser_adv_test_{}_{}_{}_{label}",
        std::process::id(),
        nanos,
        seq
    ))
}

fn sample_cookie_metadata(cookie_id: &str, bound_grant_id: &str) -> AuthorizedCookieMetadata {
    AuthorizedCookieMetadata {
        cookie_id: cookie_id.to_owned(),
        domain: "api.example.com".to_owned(),
        path: "/v1".to_owned(),
        name: "__Host-agent_session".to_owned(),
        http_only: true,
        secure: true,
        same_site: CookieSameSite::Strict,
        expires_epoch_secs: Some(2_000_000_000),
        bound_grant_id: bound_grant_id.to_owned(),
    }
}

fn sample_oauth_registration(provider_id: &str, redirect_uri: &str) -> OAuthClientRegistration {
    OAuthClientRegistration::new(
        provider_id,
        "client-agent-123",
        "https://auth.example.com/oauth/authorize",
        "https://auth.example.com/oauth/token",
        redirect_uri,
        vec!["read:profile".to_owned(), "write:notes".to_owned()],
    )
    .expect("valid OAuth registration")
}

// ============================================================================
// 1. Granular Pre-Authorization & OAuth/Cookie Vault (authorization.rs)
// ============================================================================

#[test]
fn pre_auth_replay_and_exhaustion_allow_once_and_allow_times() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new(
        "https://api.example.com",
        "form.submit",
        Some("agent-alpha".to_owned()),
    )
    .expect("valid scope");

    // AllowOnce: exact single consumption, then fail-closed RequiresHumanApproval on replay.
    let once_grant = store
        .grant(
            TrustLevel::UserDirect,
            scope.clone(),
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "Approve one form submission",
        )
        .expect("human AllowOnce grant succeeds");
    assert!(store.is_grant_active(&once_grant.grant_id).expect("check"));

    // Mismatched actor or origin must NOT consume the AllowOnce grant.
    let wrong_actor = store
        .evaluate_and_consume(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("agent-impostor"),
            None,
        )
        .expect("eval succeeds");
    assert!(matches!(
        wrong_actor,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
    assert!(
        store
            .is_grant_active(&once_grant.grant_id)
            .expect("still active")
    );

    let wrong_origin = store
        .evaluate_and_consume(
            "https://evil.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("agent-alpha"),
            None,
        )
        .expect("eval succeeds");
    assert!(matches!(
        wrong_origin,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
    assert!(
        store
            .is_grant_active(&once_grant.grant_id)
            .expect("still active")
    );

    // First valid use consumes AllowOnce completely.
    let first = store
        .evaluate_and_consume(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("agent-alpha"),
            None,
        )
        .expect("eval succeeds");
    assert_eq!(
        first,
        PreAuthorizationDecision::Allowed {
            grant_id: once_grant.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    assert!(
        !store
            .is_grant_active(&once_grant.grant_id)
            .expect("exhausted")
    );

    // Replay attempts after exhaustion fail closed.
    for _ in 0..3 {
        let replay = store
            .evaluate_and_consume(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                Some("agent-alpha"),
                None,
            )
            .expect("eval succeeds");
        assert!(matches!(
            replay,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }

    // AllowTimes(3): exact countdown 2 -> 1 -> 0, then exhausted.
    let times_grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowTimes { remaining: 3 },
            ActionRiskLevel::High,
            "Approve exactly three form submissions",
        )
        .expect("AllowTimes(3) succeeds");

    for expected_remaining in [2_u32, 1, 0] {
        let decision = store
            .evaluate_and_consume(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                Some("agent-alpha"),
                None,
            )
            .expect("eval succeeds");
        assert_eq!(
            decision,
            PreAuthorizationDecision::Allowed {
                grant_id: times_grant.grant_id.clone(),
                remaining_uses: Some(expected_remaining),
            }
        );
    }

    assert!(
        !store
            .is_grant_active(&times_grant.grant_id)
            .expect("exhausted")
    );
    let fourth = store
        .evaluate_and_consume(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("agent-alpha"),
            None,
        )
        .expect("eval succeeds");
    assert!(matches!(
        fourth,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // Zero-use AllowTimes and malformed session grants are rejected at creation time.
    let zero_scope =
        PreAuthorizationScope::new("https://api.example.com", "page.read", None).expect("scope");
    assert!(matches!(
        store.grant(
            TrustLevel::UserDirect,
            zero_scope.clone(),
            GrantDuration::AllowTimes { remaining: 0 },
            ActionRiskLevel::Low,
            "Invalid zero budget",
        ),
        Err(CoreError::ConfigError(_))
    ));
    for bad_session in ["", "   ", "sess with space", "sess\nid"] {
        assert!(matches!(
            store.grant(
                TrustLevel::UserDirect,
                zero_scope.clone(),
                GrantDuration::AllowForSession {
                    session_id: bad_session.to_owned(),
                },
                ActionRiskLevel::Low,
                "Invalid session id",
            ),
            Err(CoreError::ConfigError(_))
        ));
    }
}

#[test]
fn pre_auth_concurrent_replay_never_exceeds_allow_times_budget() {
    let store = Arc::new(PreAuthorizationStore::new());
    let scope =
        PreAuthorizationScope::new("https://api.example.com", "api.call", None).expect("scope");
    store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowTimes { remaining: 5 },
            ActionRiskLevel::High,
            "Budget of 5 concurrent calls",
        )
        .expect("grant created");

    let allowed_count = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for _ in 0..20 {
            let store_ref = Arc::clone(&store);
            handles.push(s.spawn(move || {
                let decision = store_ref
                    .evaluate_and_consume(
                        "https://api.example.com",
                        "api.call",
                        ActionSensitivity::FormSubmission,
                        TrustLevel::ExternalToolOutput,
                        None,
                        None,
                    )
                    .expect("eval succeeds");
                usize::from(matches!(decision, PreAuthorizationDecision::Allowed { .. }))
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("thread finished"))
            .sum::<usize>()
    });

    assert_eq!(allowed_count, 5);
}

#[test]
fn pre_auth_untrusted_and_external_tool_escalation_attempts() {
    let store = PreAuthorizationStore::new();
    let wildcard_scope =
        PreAuthorizationScope::new("https://bank.example.com", "*", None).expect("scope");

    // UntrustedWebContent and ExternalToolOutput can NEVER mint grants.
    for unauthorized_trust in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        let err = store.grant(
            unauthorized_trust,
            wildcard_scope.clone(),
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Critical,
            "Attempted self-grant escalation",
        );
        assert!(
            matches!(err, Err(CoreError::TaintBlocked(_))),
            "expected TaintBlocked for {unauthorized_trust:?}, got {err:?}"
        );
    }

    // Even with a human-minted permanent wildcard Critical grant, UntrustedWebContent is
    // fail-closed Denied on CredentialAccess and PaymentOrDestructive.
    store
        .grant(
            TrustLevel::UserDirect,
            wildcard_scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Critical,
            "Broad human grant for trusted workflows",
        )
        .expect("human grant succeeds");

    for forbidden_sensitivity in [
        ActionSensitivity::CredentialAccess,
        ActionSensitivity::PaymentOrDestructive,
    ] {
        let decision = store
            .evaluate_and_consume(
                "https://bank.example.com",
                "checkout.pay",
                forbidden_sensitivity,
                TrustLevel::UntrustedWebContent,
                None,
                None,
            )
            .expect("eval succeeds");
        assert!(
            matches!(decision, PreAuthorizationDecision::Denied { .. }),
            "UntrustedWebContent must be Denied for {forbidden_sensitivity:?}, got {decision:?}"
        );
    }

    // Grant risk ceiling enforcement: Medium grant cannot authorize High/Critical risk.
    let ceiling_store = PreAuthorizationStore::new();
    let form_scope =
        PreAuthorizationScope::new("https://shop.example.com", "form.submit", None).expect("scope");
    ceiling_store
        .grant(
            TrustLevel::UserDirect,
            form_scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Medium,
            "Only medium risk allowed",
        )
        .expect("grant succeeds");

    // FormSubmission (45) + ExternalToolOutput (15) = 60 -> High (> Medium ceiling).
    let assessment = assess_action_risk(
        "https://shop.example.com",
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    );
    assert_eq!(assessment.level, ActionRiskLevel::High);

    let exceeded = ceiling_store
        .evaluate_and_consume(
            "https://shop.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            None,
            None,
        )
        .expect("eval succeeds");
    assert!(matches!(exceeded, PreAuthorizationDecision::Denied { .. }));

    // UntrustedWebContent without any matching grant at High+ risk is Denied (not prompted).
    let no_grant_high = ceiling_store
        .evaluate_and_consume(
            "https://other.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::UntrustedWebContent,
            None,
            None,
        )
        .expect("eval succeeds");
    assert!(matches!(
        no_grant_high,
        PreAuthorizationDecision::Denied { .. }
    ));

    // TaintGuardedOAuthAccess fail-closed checks against UntrustedWebContent and ExternalToolOutput.
    let guarded = TaintGuardedOAuthAccess::new(
        ZeroizingOAuthCookieVault::new(),
        DefaultTaintFirewall::new(true),
    );
    let reg = sample_oauth_registration("github", "http://127.0.0.1:8765/callback");
    let secret = SecretOAuthClientSecret::new("gh_client_secret_top_secret").expect("secret");

    // Seed vault as UserDirect.
    assert!(matches!(
        guarded.register_oauth_client(TrustLevel::UserDirect, reg.clone(), secret),
        Ok(VaultAccessOutcome::Allowed(()))
    ));

    let active_grant = store
        .grant(
            TrustLevel::UserDirect,
            PreAuthorizationScope::new("https://api.example.com", "cookie.use", None)
                .expect("scope"),
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "Cookie bound to AllowOnce grant",
        )
        .expect("grant created");
    let cookie_meta = sample_cookie_metadata("cookie-1", &active_grant.grant_id);
    assert!(matches!(
        guarded.store_authorized_cookie(
            TrustLevel::UserDirect,
            cookie_meta.clone(),
            SecretCookieValue::new("raw_cookie_value_987654").expect("cookie"),
        ),
        Ok(VaultAccessOutcome::Allowed(()))
    ));

    // UntrustedWebContent is unconditionally TaintBlocked on every mutating or secret-reading op.
    assert!(matches!(
        guarded.register_oauth_client(
            TrustLevel::UntrustedWebContent,
            reg.clone(),
            SecretOAuthClientSecret::new("attacker_secret").expect("secret"),
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.get_oauth_client_secret(TrustLevel::UntrustedWebContent, "github"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.delete_oauth_client(TrustLevel::UntrustedWebContent, "github"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.store_authorized_cookie(
            TrustLevel::UntrustedWebContent,
            cookie_meta.clone(),
            SecretCookieValue::new("poisoned").expect("cookie"),
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.get_authorized_cookie_value(TrustLevel::UntrustedWebContent, "cookie-1"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.get_authorized_cookie_if_grant_active(
            TrustLevel::UntrustedWebContent,
            "cookie-1",
            &store,
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.delete_authorized_cookie(TrustLevel::UntrustedWebContent, "cookie-1"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.revoke_cookies_for_grant(TrustLevel::UntrustedWebContent, &active_grant.grant_id),
        Err(CoreError::TaintBlocked(_))
    ));

    // ExternalToolOutput must receive RequireHumanApproval without mutating or reading secrets.
    assert!(matches!(
        guarded.get_oauth_client_secret(TrustLevel::ExternalToolOutput, "github"),
        Ok(VaultAccessOutcome::RequireHumanApproval { .. })
    ));
    assert!(matches!(
        guarded.get_authorized_cookie_value(TrustLevel::ExternalToolOutput, "cookie-1"),
        Ok(VaultAccessOutcome::RequireHumanApproval { .. })
    ));
    assert!(matches!(
        guarded.delete_oauth_client(TrustLevel::ExternalToolOutput, "github"),
        Ok(VaultAccessOutcome::RequireHumanApproval { .. })
    ));
    // Verify ExternalToolOutput delete did NOT actually remove the client.
    assert_eq!(guarded.list_oauth_clients().expect("list").len(), 1);

    // Revoking the bound grant causes get_authorized_cookie_if_grant_active to fail closed even for UserDirect.
    assert!(store.revoke(&active_grant.grant_id).expect("revoke"));
    assert!(matches!(
        guarded.get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "cookie-1", &store),
        Err(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn oauth_client_registration_validation_and_rfc8252_loopback() {
    // Valid RFC 8252 loopback redirect URIs and HTTPS redirect URI.
    for valid_redirect in [
        "http://localhost/callback",
        "http://localhost:8080/oauth/callback?state=abc",
        "http://LOCALHOST:3000/cb",
        "http://127.0.0.1/cb",
        "http://127.0.0.1:49152/oauth/cb",
        "http://[::1]/cb",
        "http://[::1]:8443/oauth/cb",
        "https://app.example.org/oauth/callback",
    ] {
        assert!(
            validate_oauth_redirect_uri(valid_redirect).is_ok(),
            "expected valid redirect_uri '{valid_redirect}'"
        );
        let reg = sample_oauth_registration("provider_1", valid_redirect);
        assert_eq!(reg.redirect_uri, valid_redirect);
    }

    // Invalid redirect URIs: non-HTTPS non-loopback, embedded credentials, SSRF, control chars, malformed IPv6/port.
    for bad_redirect in [
        "",
        "   ",
        "http://example.com/callback",
        "http://localhost.evil.com/callback",
        "http://127.0.0.2/callback",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/callback",
        "http://user:pass@localhost:8080/callback",
        "http://user@127.0.0.1:8080/callback",
        "https://user:pass@app.example.org/callback",
        "http://localhost\\@evil.com/callback",
        "http://localhost:99999/callback",
        "http://localhost:/callback",
        "http://[::1/callback",
        "http://[::1]evil/callback",
        "http://localhost/cb\nInjected: header",
        "http://localhost/cb with space",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://127.0.0.1/callback",
        "https://169.254.169.254/callback",
    ] {
        assert!(
            validate_oauth_redirect_uri(bad_redirect).is_err(),
            "expected invalid redirect_uri '{bad_redirect}' to be rejected"
        );
        assert!(
            OAuthClientRegistration::new(
                "github",
                "client-1",
                "https://auth.example.com/authorize",
                "https://auth.example.com/token",
                bad_redirect,
                vec![],
            )
            .is_err(),
            "OAuthClientRegistration must reject redirect_uri '{bad_redirect}'"
        );
    }

    // auth_url and token_url MUST be SSRF-safe HTTPS (even http://localhost is rejected for endpoints).
    for bad_endpoint in [
        "http://auth.example.com/oauth",
        "http://localhost:8080/oauth",
        "http://127.0.0.1:8080/oauth",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/token",
        "ftp://auth.example.com/token",
        "javascript:alert(1)",
    ] {
        assert!(
            OAuthClientRegistration::new(
                "github",
                "client-1",
                bad_endpoint,
                "https://auth.example.com/token",
                "http://127.0.0.1:8080/cb",
                vec![],
            )
            .is_err(),
            "auth_url '{bad_endpoint}' must be rejected"
        );
        assert!(
            OAuthClientRegistration::new(
                "github",
                "client-1",
                "https://auth.example.com/authorize",
                bad_endpoint,
                "http://127.0.0.1:8080/cb",
                vec![],
            )
            .is_err(),
            "token_url '{bad_endpoint}' must be rejected"
        );
    }

    // Provider ID, client ID, and scope boundary validation.
    let too_long_provider = "a".repeat(MAX_OAUTH_PROVIDER_ID_LEN + 1);
    for bad_provider in [
        "",
        "GitHub",
        "-github",
        "github-",
        "git hub",
        &too_long_provider,
    ] {
        assert!(
            OAuthClientRegistration::new(
                bad_provider,
                "client-1",
                "https://auth.example.com/authorize",
                "https://auth.example.com/token",
                "http://127.0.0.1:8080/cb",
                vec![],
            )
            .is_err(),
            "provider_id '{bad_provider}' must be rejected"
        );
    }

    let too_long_client = "c".repeat(MAX_OAUTH_CLIENT_ID_LEN + 1);
    for bad_client in ["", "   ", "bad\nclient", &too_long_client] {
        assert!(
            OAuthClientRegistration::new(
                "github",
                bad_client,
                "https://auth.example.com/authorize",
                "https://auth.example.com/token",
                "http://127.0.0.1:8080/cb",
                vec![],
            )
            .is_err(),
            "client_id '{bad_client}' must be rejected"
        );
    }

    assert!(
        OAuthClientRegistration::new(
            "github",
            "client-1",
            "https://auth.example.com/authorize",
            "https://auth.example.com/token",
            "http://127.0.0.1:8080/cb",
            vec!["read write".to_owned()],
        )
        .is_err()
    );
}

#[test]
fn oauth_and_cookie_secret_debug_redaction_revocation_and_vault_clearing() {
    let raw_client_secret = "oauth_live_secret_9f8e7d6c5b4a3210";
    let raw_cookie_value = "session_cookie_value_zyxwvu987654321";

    let client_secret =
        SecretOAuthClientSecret::new(raw_client_secret).expect("valid client secret");
    let cookie_secret = SecretCookieValue::new(raw_cookie_value).expect("valid cookie value");

    // Debug and pretty-Debug formatting must strictly redact both secret types.
    for formatted in [
        format!("{client_secret:?}"),
        format!("{client_secret:#?}"),
        format!("{cookie_secret:?}"),
        format!("{cookie_secret:#?}"),
    ] {
        assert!(
            formatted.contains("[REDACTED]"),
            "expected [REDACTED] in '{formatted}'"
        );
        assert!(!formatted.contains(raw_client_secret));
        assert!(!formatted.contains(raw_cookie_value));
    }

    // Invalid secrets must be rejected without echoing the input in the error message.
    let bad_secret_input = "injected_secret_token\r\nX-Evil: 1";
    let err_oauth =
        SecretOAuthClientSecret::new(bad_secret_input).expect_err("CR/LF secret must fail");
    assert!(!err_oauth.to_string().contains("injected_secret_token"));
    let err_cookie =
        SecretCookieValue::new(bad_secret_input).expect_err("CR/LF cookie value must fail");
    assert!(!err_cookie.to_string().contains("injected_secret_token"));
    assert!(SecretOAuthClientSecret::new("   ").is_err());
    assert!(SecretCookieValue::new("").is_err());

    // Cookie metadata security invariants (SameSite=None requires Secure; path starts with '/').
    let mut insecure_samesite_none = sample_cookie_metadata("c-bad", "grant-1");
    insecure_samesite_none.same_site = CookieSameSite::None;
    insecure_samesite_none.secure = false;
    assert!(matches!(
        insecure_samesite_none.validate(),
        Err(CoreError::ConfigError(_))
    ));

    let mut bad_path_cookie = sample_cookie_metadata("c-bad-path", "grant-1");
    bad_path_cookie.path = "relative/path".to_owned();
    assert!(matches!(
        bad_path_cookie.validate(),
        Err(CoreError::ConfigError(_))
    ));

    // Vault storage, Debug redaction, metadata-only listing, grant revocation, and clearing.
    let vault = ZeroizingOAuthCookieVault::new();
    vault
        .register_oauth_client(
            sample_oauth_registration("github", "http://localhost:8080/cb"),
            client_secret,
        )
        .expect("register client");
    vault
        .store_authorized_cookie(sample_cookie_metadata("c1", "grant-1"), cookie_secret)
        .expect("store c1");
    vault
        .store_authorized_cookie(
            sample_cookie_metadata("c2", "grant-1"),
            SecretCookieValue::new("second_grant1_cookie_secret").expect("cookie"),
        )
        .expect("store c2");
    vault
        .store_authorized_cookie(
            sample_cookie_metadata("c3", "grant-2"),
            SecretCookieValue::new("grant2_cookie_secret").expect("cookie"),
        )
        .expect("store c3");

    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains(raw_client_secret));
    assert!(!vault_debug.contains(raw_cookie_value));

    let oauth_summaries = vault.list_oauth_clients().expect("list oauth");
    let cookie_metas = vault.list_authorized_cookies().expect("list cookies");
    let summaries_debug = format!("{oauth_summaries:?} {cookie_metas:?}");
    assert!(!summaries_debug.contains(raw_client_secret));
    assert!(!summaries_debug.contains(raw_cookie_value));
    assert_eq!(oauth_summaries.len(), 1);
    assert!(oauth_summaries[0].has_client_secret);

    // Revoking cookies for grant-1 removes c1 and c2 while leaving c3 intact.
    let revoked_count = vault
        .revoke_cookies_for_grant("grant-1")
        .expect("revoke grant-1 cookies");
    assert_eq!(revoked_count, 2);
    assert!(
        vault
            .get_authorized_cookie_value("c1")
            .expect("get c1")
            .is_none()
    );
    assert!(
        vault
            .get_authorized_cookie_value("c2")
            .expect("get c2")
            .is_none()
    );
    assert!(
        vault
            .get_authorized_cookie_value("c3")
            .expect("get c3")
            .is_some()
    );

    // Session grant revocation in PreAuthorizationStore.
    let pre_auth = PreAuthorizationStore::new();
    let scope =
        PreAuthorizationScope::new("https://api.example.com", "page.read", None).expect("scope");
    let s1 = pre_auth
        .grant(
            TrustLevel::UserDirect,
            scope.clone(),
            GrantDuration::AllowForSession {
                session_id: "sess-A".to_owned(),
            },
            ActionRiskLevel::Medium,
            "Session A read",
        )
        .expect("s1");
    let s2 = pre_auth
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowForSession {
                session_id: "sess-B".to_owned(),
            },
            ActionRiskLevel::Medium,
            "Session B read",
        )
        .expect("s2");
    assert_eq!(pre_auth.revoke_session("sess-A").expect("revoke sess-A"), 1);
    assert!(!pre_auth.is_grant_active(&s1.grant_id).expect("inactive"));
    assert!(pre_auth.is_grant_active(&s2.grant_id).expect("active"));

    // Full vault clear wipes all remaining OAuth clients and cookies.
    vault.clear().expect("clear vault");
    assert!(vault.list_oauth_clients().expect("empty oauth").is_empty());
    assert!(
        vault
            .list_authorized_cookies()
            .expect("empty cookies")
            .is_empty()
    );
    assert!(
        vault
            .get_oauth_client_secret("github")
            .expect("get github")
            .is_none()
    );
    assert!(
        vault
            .get_authorized_cookie_value("c3")
            .expect("get c3")
            .is_none()
    );
}

// ============================================================================
// 2. Segmented Browser Action Logs (action_log.rs)
// ============================================================================

#[test]
fn action_log_secret_redaction_across_all_segments() {
    let store = BrowserActionLogStore::new();

    let secrets = [
        "bearer_live_token_abc999",
        "sk-proj-OpenAiSecretKey123456",
        "sk-ant-AnthropicSecretKey1234",
        "ghp_GitHubPersonalToken123456",
        "xoxb-SlackBotSecretToken12345",
        "AIzaSyDummyGoogleApiKey123456",
        "super_secret_pw_42",
        "raw_cookie_sid_778899",
        "x_api_key_val_554433",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signatureSecret99",
    ];

    for (idx, segment) in ActionActorSegment::ALL.into_iter().enumerate() {
        let entry = BrowserActionLogEntry::new(
            segment,
            "http.request",
            format!(
                "seg={idx} theme=dark password={} keys: {} {} {} {} {} jwt={}\n\
                 Authorization: Bearer {}\n\
                 Cookie: sid={}",
                secrets[6],
                secrets[1],
                secrets[2],
                secrets[3],
                secrets[4],
                secrets[5],
                secrets[9],
                secrets[0],
                secrets[7],
            ),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_actor_id(format!("actor-{idx} x-api-key={}", secrets[8]))
        .with_session_id(format!("sess-{idx} token={}", secrets[0]))
        .with_target(format!(
            "https://alice:{}@api.example.com/v1?x-api-key={}&page=2",
            secrets[6], secrets[8]
        ))
        .with_error_code(format!("ERR {}", secrets[1]))
        .with_tag(format!("Bearer {}", secrets[0]));

        let stored = store.record(entry);
        let debug_repr = format!("{stored:?}");
        for secret in secrets {
            assert!(
                !stored.summary.contains(secret),
                "summary leaked `{secret}` for segment {segment:?}"
            );
            assert!(
                !stored.target.as_deref().unwrap_or("").contains(secret),
                "target leaked `{secret}` for segment {segment:?}"
            );
            assert!(
                !debug_repr.contains(secret),
                "Debug leaked `{secret}` for segment {segment:?}"
            );
        }
        assert!(stored.summary.contains("[REDACTED]"));
        assert!(stored.summary.contains("theme=dark"));
        assert!(stored.target.as_deref().unwrap_or("").contains("page=2"));
    }

    // Exports (JSON and NDJSON) across all segments must contain zero raw secrets.
    let exported_json = store
        .export_json(&ActionLogFilter::all())
        .expect("export json");
    let exported_ndjson = store
        .export_ndjson(&ActionLogFilter::all())
        .expect("export ndjson");

    for secret in secrets {
        assert!(!exported_json.contains(secret));
        assert!(!exported_ndjson.contains(secret));
    }

    // Importing a hostile payload with unredacted secrets must re-redact before storage.
    let hostile_ndjson = format!(
        "{{\"entry_id\":1,\"timestamp_ms\":1000,\"segment\":\"ai_agent\",\"actor_id\":null,\
         \"session_id\":null,\"tab_id\":1,\"action_kind\":\"fetch\",\"target\":\"https://user:{}@example.com\",\
         \"summary\":\"Authorization: Bearer {} Cookie: sid={}\",\"severity\":\"info\",\
         \"outcome\":\"succeeded\",\"error_code\":null,\"taint_label\":null,\"tags\":[\"{}\"]}}",
        secrets[6], secrets[0], secrets[7], secrets[3]
    );
    let import_store = BrowserActionLogStore::new();
    let report = import_store
        .import_ndjson(&hostile_ndjson, ImportMode::Replace)
        .expect("hostile ndjson import succeeds with redaction");
    assert_eq!(report.imported_count, 1);
    let imported = import_store.snapshot();
    assert_eq!(imported.len(), 1);
    for secret in [secrets[0], secrets[3], secrets[6], secrets[7]] {
        assert!(!imported[0].summary.contains(secret));
        assert!(!imported[0].target.as_deref().unwrap_or("").contains(secret));
        assert!(imported[0].tags.iter().all(|t| !t.contains(secret)));
    }
}

#[test]
fn action_log_deletion_boundaries_and_ring_buffer_burst_writes() {
    // Capacity-0 store never panics and retains 0 entries.
    let zero_store = BrowserActionLogStore::with_capacity(0);
    for i in 0..10 {
        let recorded = zero_store.record(BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "click",
            format!("event-{i}"),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        ));
        assert_eq!(recorded.entry_id, i + 1);
    }
    assert!(zero_store.is_empty());
    assert_eq!(zero_store.clear_all(), 0);
    assert_eq!(zero_store.delete_by_ids(&[1, 2, 3]), 0);

    // Burst writes into bounded ring buffer (capacity 16) evict oldest FIFO.
    let store = BrowserActionLogStore::with_capacity(16);
    for i in 0..500_u64 {
        let segment = match i % 3 {
            0 => ActionActorSegment::Human,
            1 => ActionActorSegment::AiAgent,
            _ => ActionActorSegment::NonAgenticLlm,
        };
        store.record(
            BrowserActionLogEntry::new(
                segment,
                "burst.action",
                format!("burst-{i}"),
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(1_000 + i),
        );
    }
    assert_eq!(store.len(), 16);
    let snap = store.snapshot();
    assert_eq!(snap.first().expect("first").entry_id, 485);
    assert_eq!(snap.last().expect("last").entry_id, 500);
    assert!(store.get(1).is_none());
    assert!(store.get(484).is_none());
    assert!(store.get(485).is_some());

    // delete_by_ids boundary cases: empty, unknown IDs, duplicate IDs, partial removal.
    assert_eq!(store.delete_by_ids(&[]), 0);
    assert_eq!(store.delete_by_ids(&[1, 2, 999_999]), 0);
    assert_eq!(store.delete_by_ids(&[485, 485, 486, 999_999]), 2);
    assert_eq!(store.len(), 14);
    assert!(store.get(485).is_none());
    assert!(store.get(486).is_none());

    // delete_by_filter ignores offset/limit pagination and removes all matching segment entries.
    let ai_count_before =
        store.count(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent));
    assert!(ai_count_before > 0);
    let deleted_ai = store.delete_by_filter(
        &ActionLogFilter::all()
            .with_segment(ActionActorSegment::AiAgent)
            .with_offset(100)
            .with_limit(1),
    );
    assert_eq!(deleted_ai, ai_count_before);
    assert_eq!(
        store.count(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent)),
        0
    );
    assert!(store.count(&ActionLogFilter::all().with_segment(ActionActorSegment::Human)) > 0);

    // clear_all empties store without resetting monotonic entry_id counter.
    let remaining = store.len();
    assert_eq!(store.clear_all(), remaining);
    assert!(store.is_empty());
    let next_after_clear = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "fresh",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    assert_eq!(next_after_clear.entry_id, 501);
}

#[test]
fn action_log_malformed_and_adversarial_json_ndjson_imports() {
    let store = BrowserActionLogStore::new();
    let baseline = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "baseline",
        "must survive failed imports",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    // 1. Deeply nested JSON inside unknown field exceeds MAX_JSON_NESTING_DEPTH without stack overflow.
    let deep_open = "[".repeat(64);
    let deep_close = "]".repeat(64);
    let deep_json = format!(
        "{{\"schema_version\":{ACTION_LOG_SCHEMA_VERSION},\"extra\":{deep_open}1{deep_close},\"entries\":[]}}"
    );
    assert!(matches!(
        store.import_json(&deep_json, ImportMode::Replace),
        Err(ActionLogError::InvalidJson(_))
    ));

    // 2. Truncated, malformed, bad escape, bad surrogate, unescaped control byte, trailing garbage.
    let malformed_json_payloads = [
        "",
        "{",
        "[]",
        "{\"schema_version\":1,\"entries\":[",
        "{\"schema_version\":1,\"entries\":[]} trailing",
        "{\"schema_version\":1,\"entries\":[{\"segment\":\"human\",\"action_kind\":\"a\",\"summary\":\"line\nbreak\",\"severity\":\"info\",\"outcome\":\"succeeded\"}]}",
        "{\"schema_version\":1,\"entries\":[{\"segment\":\"human\",\"action_kind\":\"a\",\"summary\":\"\\uD800\",\"severity\":\"info\",\"outcome\":\"succeeded\"}]}",
        "{\"schema_version\":1,\"entries\":[{\"segment\":\"human\",\"action_kind\":\"a\",\"summary\":\"\\uD800\\u0041\",\"severity\":\"info\",\"outcome\":\"succeeded\"}]}",
        "{\"schema_version\":1,\"entries\":[{\"segment\":\"human\",\"action_kind\":\"a\",\"summary\":\"\\x41\",\"severity\":\"info\",\"outcome\":\"succeeded\"}]}",
        "{\"schema_version\":99999999999999999999999,\"entries\":[]}",
        "{\"entries\":[]}",
        "{\"schema_version\":1}",
    ];
    for payload in malformed_json_payloads {
        assert!(
            matches!(
                store.import_json(payload, ImportMode::Replace),
                Err(ActionLogError::InvalidJson(_))
            ),
            "expected InvalidJson for payload: {payload:?}"
        );
    }

    // 3. Unsupported schema_version.
    assert_eq!(
        store.import_json(
            "{\"schema_version\":99,\"entries\":[]}",
            ImportMode::Replace,
        ),
        Err(ActionLogError::UnsupportedSchemaVersion {
            found: 99,
            supported: ACTION_LOG_SCHEMA_VERSION,
        })
    );

    // 4. Missing required fields or invalid enum values return InvalidEntry.
    let invalid_ndjson_lines = [
        "{\"action_kind\":\"click\",\"summary\":\"s\",\"severity\":\"info\",\"outcome\":\"succeeded\"}",
        "{\"segment\":\"alien\",\"action_kind\":\"click\",\"summary\":\"s\",\"severity\":\"info\",\"outcome\":\"succeeded\"}",
        "{\"segment\":\"human\",\"action_kind\":\"click\",\"summary\":\"s\",\"severity\":\"bogus\",\"outcome\":\"succeeded\"}",
        "{\"segment\":\"human\",\"action_kind\":\"click\",\"summary\":\"s\",\"severity\":\"info\",\"outcome\":\"bogus\"}",
    ];
    for line in invalid_ndjson_lines {
        assert!(
            matches!(
                store.import_ndjson(line, ImportMode::Replace),
                Err(ActionLogError::InvalidEntry(_))
            ),
            "expected InvalidEntry for NDJSON line: {line}"
        );
    }

    // 5. Entry cap enforcement on JSON and NDJSON.
    let single_line = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "ok",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    )
    .to_json_line();
    let three_lines = format!("{single_line}\n{single_line}\n{single_line}");
    assert_eq!(
        store.import_ndjson_with_cap(&three_lines, ImportMode::Replace, 2),
        Err(ActionLogError::ImportLimitExceeded { max_entries: 2 })
    );
    let three_json = format!(
        "{{\"schema_version\":{ACTION_LOG_SCHEMA_VERSION},\"entries\":[{single_line},{single_line},{single_line}]}}"
    );
    assert_eq!(
        store.import_json_with_cap(&three_json, ImportMode::Replace, 2),
        Err(ActionLogError::ImportLimitExceeded { max_entries: 2 })
    );

    // 6. File import with invalid UTF-8 and oversized file limits.
    let invalid_utf8_path = unique_temp_path("invalid_utf8.ndjson");
    fs::write(&invalid_utf8_path, [0xFF_u8, 0xFE, 0x00, 0x80]).expect("write invalid utf8");
    let utf8_res = store.import_from_file_with_limits(
        &invalid_utf8_path,
        ActionLogFileFormat::Ndjson,
        ImportMode::Replace,
        1024,
        10,
    );
    let _ = fs::remove_file(&invalid_utf8_path);
    assert!(matches!(utf8_res, Err(ActionLogError::InvalidJson(_))));

    let oversized_path = unique_temp_path("oversized.json");
    fs::write(&oversized_path, vec![b' '; 256]).expect("write oversized file");
    let size_res = store.import_from_file_with_limits(
        &oversized_path,
        ActionLogFileFormat::Json,
        ImportMode::Replace,
        128,
        10,
    );
    let _ = fs::remove_file(&oversized_path);
    assert_eq!(
        size_res,
        Err(ActionLogError::FileTooLarge { max_bytes: 128 })
    );

    // Baseline entry must remain completely untouched after all rejected Replace imports.
    let snap = store.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].entry_id, baseline.entry_id);

    // 7. Deterministic fuzz-style panic-freedom test over random mutated JSON/NDJSON strings.
    let mut rng = SplitMix64::new(0x000A_11CE_5EED_2026);
    for _ in 0..250 {
        let fuzz = rng.gen_json_fuzz_string(160);
        let _ = store.import_json_with_cap(&fuzz, ImportMode::Append, 4);
        let _ = store.import_ndjson_with_cap(&fuzz, ImportMode::Append, 4);
    }
}

#[test]
fn action_log_analyzer_deterministic_anomaly_detection() {
    let store = BrowserActionLogStore::new();

    // 1. Repeated failure loop (3 failures of same action_kind + target within 60_000 ms).
    for (i, ts) in [10_000_u64, 15_000, 20_000].into_iter().enumerate() {
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "click",
                format!("timeout attempt {i}"),
                ActionSeverity::Error,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(ts)
            .with_target("#checkout-submit")
            .with_error_code("ERR_TIMEOUT"),
        );
    }

    // 2. Policy denials with explicit taint provenance.
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "oauth.read",
            "blocked untrusted credential access",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_timestamp_ms(22_000)
        .with_error_code("ERR_TAINT_DENIED")
        .with_trust_level(TrustLevel::UntrustedWebContent),
    );
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "navigate",
            "blocked SSRF metadata IP",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_timestamp_ms(23_000)
        .with_error_code("ERR_SSRF_BLOCKED")
        .with_trust_level(TrustLevel::UntrustedWebContent),
    );

    // 3. Rollback cluster (2 rollbacks within 60_000 ms).
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "form.fill",
            "rolled back stale DOM mutation",
            ActionSeverity::Warning,
            ActionOutcome::RolledBack,
        )
        .with_timestamp_ms(25_000)
        .with_error_code("ERR_STALE_DOM"),
    );
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "form.fill",
            "rolled back conflicting mutation",
            ActionSeverity::Warning,
            ActionOutcome::RolledBack,
        )
        .with_timestamp_ms(30_000)
        .with_error_code("ERR_STALE_DOM"),
    );

    // Healthy Human and NonAgenticLlm entries should NOT trigger HighSegmentErrorRate for them.
    for ts in [1_000_u64, 2_000, 3_000] {
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "human browsing",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(ts),
        );
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "summarize",
                "page summary",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(ts),
        );
    }

    let analyzer = ActionLogAnalyzer::new();
    let report = analyzer.analyze_store(&store, &ActionLogFilter::all());

    assert_eq!(report.total_entries_analyzed, 13);
    assert_eq!(report.policy_denial_count, 2);
    assert_eq!(report.rollback_count, 2);

    // Deterministic top_error_codes: ERR_TIMEOUT (3), ERR_STALE_DOM (2), then lexicographic ties.
    assert_eq!(report.top_error_codes[0].error_code, "ERR_TIMEOUT");
    assert_eq!(report.top_error_codes[0].count, 3);
    assert_eq!(report.top_error_codes[1].error_code, "ERR_STALE_DOM");
    assert_eq!(report.top_error_codes[1].count, 2);
    assert_eq!(report.top_error_codes[2].error_code, "ERR_SSRF_BLOCKED");
    assert_eq!(report.top_error_codes[3].error_code, "ERR_TAINT_DENIED");

    // All four finding kinds must be detected.
    for expected_kind in [
        ActionLogFindingKind::RepeatedFailureLoop,
        ActionLogFindingKind::HighSegmentErrorRate,
        ActionLogFindingKind::SecurityPolicyDenial,
        ActionLogFindingKind::RollbackCluster,
    ] {
        assert!(
            report.findings.iter().any(|f| f.kind == expected_kind),
            "missing expected finding kind {expected_kind:?}"
        );
    }

    // HighSegmentErrorRate must only fire for AiAgent (100%), not Human (0%) or NonAgenticLlm (0%).
    let rate_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == ActionLogFindingKind::HighSegmentErrorRate)
        .collect();
    assert_eq!(rate_findings.len(), 1);
    assert_eq!(rate_findings[0].segment, Some(ActionActorSegment::AiAgent));

    let summary = report.to_human_summary();
    assert!(summary.contains("13 entries analyzed"));
    assert!(summary.contains("AI Agent"));

    // Negative boundary: failures spread outside repeat_window_ms must NOT trigger RepeatedFailureLoop.
    let spread_entries = vec![
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "timeout 1",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(0)
        .with_target("#btn"),
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "timeout 2",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(100_000)
        .with_target("#btn"),
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "timeout 3",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(200_000)
        .with_target("#btn"),
    ];
    let strict = ActionLogAnalyzer::with_config(ActionLogAnalyzerConfig {
        repeat_window_ms: 5_000,
        ..ActionLogAnalyzerConfig::default()
    });
    let spread_report = strict.analyze(&spread_entries);
    assert!(
        !spread_report
            .findings
            .iter()
            .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop)
    );
}

// ============================================================================
// 3. Per-Tab Navigation History & Core Browsing Stores (browsing.rs, tab.rs)
// ============================================================================

#[test]
fn tab_manager_history_truncation_capacity_and_multi_tab_isolation() {
    let mut manager = InMemoryTabManager::new("sess-nav").with_max_history_per_tab(4);
    assert_eq!(manager.max_history_per_tab(), 4);

    let t1 = manager
        .create_tab("https://example.org/a")
        .expect("tab 1 created");
    let t2 = manager
        .create_tab("https://docs.rs/one")
        .expect("tab 2 created");

    // Build history on tab 1: a -> b -> c -> d.
    manager
        .navigate_tab(t1, "https://example.org/b")
        .expect("nav b");
    manager
        .navigate_tab(t1, "https://example.org/c")
        .expect("nav c");
    manager
        .navigate_tab(t1, "https://example.org/d")
        .expect("nav d");

    // Step back twice to /b, then navigate to /e: forward entries /c and /d MUST be truncated.
    assert_eq!(
        manager.go_back(t1).expect("back 1"),
        Some("https://example.org/c".to_owned())
    );
    assert_eq!(
        manager.go_back(t1).expect("back 2"),
        Some("https://example.org/b".to_owned())
    );
    assert!(manager.can_go_back(t1));
    assert!(manager.can_go_forward(t1));

    manager
        .navigate_tab(t1, "https://example.org/e")
        .expect("nav e");
    let snap1 = manager.tab_history_snapshot(t1).expect("snap t1");
    let urls1: Vec<&str> = snap1.entries.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls1,
        vec![
            "https://example.org/a",
            "https://example.org/b",
            "https://example.org/e",
        ]
    );
    assert_eq!(snap1.current_index, 2);
    assert!(snap1.can_go_back);
    assert!(!snap1.can_go_forward);
    assert_eq!(manager.go_forward(t1).expect("forward at tip"), None);

    // Failed navigation (SSRF/blocked scheme) must leave tab URL and history stack untouched.
    assert!(matches!(
        manager.navigate_tab(t1, "http://169.254.169.254/latest/meta-data/"),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert!(matches!(
        manager.navigate_tab(t1, "javascript:alert(1)"),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert_eq!(
        manager.get_tab(t1).expect("t1").url,
        "https://example.org/e"
    );
    assert_eq!(
        manager
            .tab_history_snapshot(t1)
            .expect("snap")
            .entries
            .len(),
        3
    );

    // Capacity bound enforcement: navigating beyond max_history_per_tab (4) evicts oldest.
    for i in 1..=6 {
        manager
            .navigate_tab(t1, format!("https://example.org/p{i}"))
            .expect("nav");
    }
    let bounded_snap = manager.tab_history_snapshot(t1).expect("bounded snap");
    let bounded_urls: Vec<&str> = bounded_snap
        .entries
        .iter()
        .map(|e| e.url.as_str())
        .collect();
    assert_eq!(
        bounded_urls,
        vec![
            "https://example.org/p3",
            "https://example.org/p4",
            "https://example.org/p5",
            "https://example.org/p6",
        ]
    );
    assert_eq!(bounded_snap.current_index, 3);

    // Multi-tab isolation: tab 2 history is completely independent of tab 1 mutations.
    let snap2_before = manager.tab_history_snapshot(t2).expect("snap t2");
    assert_eq!(snap2_before.entries.len(), 1);
    assert_eq!(snap2_before.entries[0].url, "https://docs.rs/one");
    assert!(!snap2_before.can_go_back);
    assert!(!snap2_before.can_go_forward);

    manager
        .navigate_tab(t2, "https://docs.rs/two")
        .expect("t2 nav");
    manager.close_tab(t1).expect("close t1");
    assert!(manager.tab_history_snapshot(t1).is_none());
    assert!(matches!(
        manager.go_back(t1),
        Err(CoreError::TabNotFound(id)) if id == t1
    ));

    let snap2_after = manager.tab_history_snapshot(t2).expect("snap t2 intact");
    assert_eq!(snap2_after.entries.len(), 2);
    assert!(snap2_after.can_go_back);

    // clear_session_data with history=true, open_tabs=false resets history to current URL only.
    let receipt = manager.clear_session_data(ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    });
    assert_eq!(receipt.tabs_closed, 0);
    let snap2_cleared = manager.tab_history_snapshot(t2).expect("snap t2 cleared");
    assert_eq!(snap2_cleared.entries.len(), 1);
    assert_eq!(snap2_cleared.entries[0].url, "https://docs.rs/two");
    assert!(!snap2_cleared.can_go_back);

    // Capacity 0 clamps safely to 1.
    let mut cap_zero = InMemoryTabManager::new("sess-zero").with_max_history_per_tab(0);
    assert_eq!(cap_zero.max_history_per_tab(), 1);
    let tz = cap_zero.create_tab("https://example.org/1").expect("tz");
    cap_zero
        .navigate_tab(tz, "https://example.org/2")
        .expect("tz nav");
    let tz_snap = cap_zero.tab_history_snapshot(tz).expect("tz snap");
    assert_eq!(tz_snap.entries.len(), 1);
    assert_eq!(tz_snap.entries[0].url, "https://example.org/2");
    assert!(!tz_snap.can_go_back);
}

#[test]
fn browsing_history_store_query_and_fragment_secret_redaction() {
    let store = BrowsingHistoryStore::with_capacity(64);

    let sensitive_keys = [
        "token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "code",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "oauth_token",
        "session_token",
        "session_id",
        "sid",
        "jwt",
        "secret",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "private_key",
        "sig",
        "signature",
        "auth",
        "auth_token",
        "key",
        "session",
    ];

    for (idx, key) in sensitive_keys.iter().enumerate() {
        let secret_val = format!("secretVal_{idx}_xyz");
        let mixed_case_key = if idx % 2 == 0 {
            key.to_ascii_uppercase()
        } else {
            (*key).to_owned()
        };
        let url = format!(
            "https://example.org/cb?{mixed_case_key}={secret_val}&page={idx}#{key}=frag_{secret_val}&view=full"
        );

        let entry = store
            .record_visit_at(
                url,
                format!("Page {idx} Authorization: Bearer {secret_val}"),
                Some(TabId(idx as u64 + 1)),
                10_000 + idx as u64,
            )
            .expect("visit recorded");

        assert!(
            !entry.url.contains(&secret_val),
            "URL leaked secret for query/fragment key `{key}`: {}",
            entry.url
        );
        assert!(
            entry.url.contains(&format!("{mixed_case_key}=[REDACTED]")),
            "expected redacted query key `{mixed_case_key}` in {}",
            entry.url
        );
        assert!(
            entry.url.contains(&format!("{key}=[REDACTED]")),
            "expected redacted fragment key `{key}` in {}",
            entry.url
        );
        assert!(entry.url.contains(&format!("page={idx}")));
        assert!(entry.url.contains("view=full"));
        assert!(!entry.title.contains(&secret_val));
    }

    // Plain anchors without '=' remain untouched.
    assert_eq!(
        redact_url_query_secrets("https://example.org/docs?q=rust#heading-2"),
        "https://example.org/docs?q=rust#heading-2"
    );

    // Inverted delete_time_range (start > end) deletes nothing.
    let count_before = store.len();
    assert_eq!(store.delete_time_range(99_999, 10_000), 0);
    assert_eq!(store.len(), count_before);
}

#[test]
fn download_registry_fail_closed_filename_sanitization_and_adversarial_inputs() {
    let registry = DownloadRegistry::new();

    // 1. Path traversal, separators, alternate data streams, percent-encoded traversal, trailing dots.
    let traversal_and_separator_cases = [
        "../etc/passwd",
        "..\\windows\\system32\\cmd.exe",
        "../../secret.key",
        "dir/file.txt",
        "dir\\file.txt",
        "/etc/shadow",
        "\\server\\share\\file.bin",
        "C:\\Users\\victim\\evil.exe",
        "report.pdf:Zone.Identifier",
        "foo..bar.txt",
        ".",
        "..",
        "..hidden",
        ".hidden..txt",
        "trailing-dot.",
        "%2e%2e%2fpasswd",
        "%2E%2E%5Csystem.ini",
        "a%2fb.txt",
        "a%5cb.txt",
    ];
    for bad in traversal_and_separator_cases {
        assert!(
            matches!(
                sanitize_download_filename(bad),
                Err(CoreError::ConfigError(_))
            ),
            "sanitize_download_filename must reject traversal/separator '{bad}'"
        );
        assert!(
            matches!(
                registry.register("https://example.org/dl", bad, None),
                Err(CoreError::ConfigError(_))
            ),
            "DownloadRegistry must reject traversal/separator '{bad}'"
        );
    }

    // 2. Null bytes and ASCII/C1 control characters.
    let control_char_cases = [
        "\0",
        "report\0.pdf",
        "line\nfeed.txt",
        "carriage\rreturn.txt",
        "tab\tchar.txt",
        "bell\u{0007}file.txt",
        "escape\u{001B}seq.txt",
        "del\u{007F}char.txt",
        "nel\u{0085}c1.txt",
    ];
    for bad in control_char_cases {
        assert!(
            matches!(
                sanitize_download_filename(bad),
                Err(CoreError::ConfigError(_))
            ),
            "sanitize_download_filename must reject control/null filename '{bad:?}'"
        );
    }

    // 3. All Windows reserved device names (bare, lowercase, mixed-case, with extensions).
    let reserved_bases = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    for base in reserved_bases {
        for variant in [
            base.to_owned(),
            base.to_ascii_lowercase(),
            format!("{base}.txt"),
            format!("{}.tar.gz", base.to_ascii_lowercase()),
        ] {
            assert!(
                matches!(
                    sanitize_download_filename(&variant),
                    Err(CoreError::ConfigError(_))
                ),
                "sanitize_download_filename must reject Windows reserved device name '{variant}'"
            );
        }
    }

    // 4. Empty, whitespace-only, and length boundary checks.
    assert!(sanitize_download_filename("").is_err());
    assert!(sanitize_download_filename("   \t ").is_err());
    let exact_max = "a".repeat(MAX_DOWNLOAD_FILENAME_LEN);
    assert_eq!(
        sanitize_download_filename(&exact_max).expect("exact max len allowed"),
        exact_max
    );
    let over_max = "a".repeat(MAX_DOWNLOAD_FILENAME_LEN + 1);
    assert!(matches!(
        sanitize_download_filename(&over_max),
        Err(CoreError::ConfigError(_))
    ));

    // 5. Adversarial Unicode bidi overrides (Trojan Source / RLO spoofing), zero-width format
    //    characters, and leading-dot dotfiles:
    //    Assert that bidi/zero-width characters are stripped and leading dots are neutralized.
    let bidi_and_zero_width_chars = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{200B}', '\u{200C}',
        '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}',
    ];
    for (raw, expected) in [
        ("invoice\u{202E}fdp.exe", "invoicefdp.exe"),
        ("invoice_\u{202E}fdp.exe", "invoice_fdp.exe"),
        ("\u{202A}report\u{202C}.pdf", "report.pdf"),
        ("\u{2066}doc\u{2069}\u{200E}\u{200F}\u{061C}.txt", "doc.txt"),
        (
            "re\u{200B}po\u{200C}rt\u{200D}\u{2060}\u{FEFF}.pdf",
            "report.pdf",
        ),
        (".env", "env"),
        (".bashrc", "bashrc"),
        (".ssh", "ssh"),
        ("\u{202E}.bashrc", "bashrc"),
        ("\u{FEFF}.env", "env"),
        (". .env", "env"),
        ("\u{202E}", "download"),
        ("\u{200B}\u{202E}\u{2066}\u{FEFF}", "download"),
    ] {
        let cleaned = sanitize_download_filename(raw).unwrap_or_else(|err| {
            panic!("expected safe sanitized output for '{raw:?}', got {err:?}")
        });
        assert_eq!(cleaned, expected, "unexpected sanitization for '{raw:?}'");
        assert!(!cleaned.starts_with('.'));
        assert!(!cleaned.ends_with('.'));
        assert!(!cleaned.contains('/'));
        assert!(!cleaned.contains('\\'));
        assert!(!cleaned.contains(".."));
        assert!(!cleaned.contains('\0'));
        assert!(
            !cleaned
                .chars()
                .any(|ch| bidi_and_zero_width_chars.contains(&ch)),
            "sanitized filename '{cleaned:?}' still contains bidi/zero-width character"
        );
    }

    // Bidi/zero-width/leading-dot smuggling of traversal, trailing dots, percent-encoding, or
    // Windows reserved device names must still fail closed.
    for smuggled in [
        ".\u{202E}.",
        ".\u{200B}.",
        "trailing.\u{202E}",
        "a%2\u{200B}fb.txt",
        "%2e\u{202E}%2e",
        "CO\u{200B}N.txt",
        "\u{202E}NUL",
        ".CON",
        ".aux.txt",
    ] {
        assert!(
            matches!(
                sanitize_download_filename(smuggled),
                Err(CoreError::ConfigError(_))
            ),
            "sanitize_download_filename must reject smuggled payload '{smuggled:?}'"
        );
        assert!(
            matches!(
                registry.register("https://example.org/dl", smuggled, None),
                Err(CoreError::ConfigError(_))
            ),
            "DownloadRegistry must reject smuggled payload '{smuggled:?}'"
        );
    }

    // 6. Registry remained empty after all rejected filenames, and redacts secrets on valid register + failure.
    assert!(registry.is_empty());
    let valid = registry
        .register(
            "https://example.org/releases/app.tar.gz?access_token=dl_secret_999&v=1",
            "app-1.0.tar.gz",
            Some("application/gzip".to_owned()),
        )
        .expect("valid download registers");
    assert!(!valid.url.contains("dl_secret_999"));
    assert!(valid.url.contains("access_token=[REDACTED]"));
    assert!(valid.url.contains("v=1"));

    let failed = registry
        .mark_failed(
            valid.id,
            "401 Unauthorized Authorization: Bearer dl_tok_123",
        )
        .expect("mark failed");
    match failed.state {
        DownloadState::Failed { reason } => {
            assert!(!reason.contains("dl_tok_123"));
            assert!(reason.contains("[REDACTED]"));
        }
        other => panic!("expected Failed state, got {other:?}"),
    }
    assert!(matches!(
        registry.mark_completed(valid.id, 100),
        Err(CoreError::InvalidTransition(_))
    ));
}
