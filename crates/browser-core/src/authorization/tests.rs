use std::sync::atomic::{AtomicUsize, Ordering};

use super::oauth_vault::zeroize_slice;
use super::*;
use crate::error::CoreError;
use crate::taint::{ActionSensitivity, DefaultTaintFirewall, TrustLevel};
use crate::vault::VaultAccessOutcome;

struct CountingSpyOAuthVault {
    inner: ZeroizingOAuthCookieVault,
    secret_calls: AtomicUsize,
}

impl CountingSpyOAuthVault {
    fn new() -> Self {
        Self {
            inner: ZeroizingOAuthCookieVault::new(),
            secret_calls: AtomicUsize::new(0),
        }
    }

    fn secret_call_count(&self) -> usize {
        self.secret_calls.load(Ordering::SeqCst)
    }
}

impl AgentOAuthCookieVault for CountingSpyOAuthVault {
    fn register_oauth_client(
        &self,
        registration: OAuthClientRegistration,
        client_secret: SecretOAuthClientSecret,
    ) -> Result<(), CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .register_oauth_client(registration, client_secret)
    }

    fn get_oauth_client_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<SecretOAuthClientSecret>, CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_oauth_client_secret(provider_id)
    }

    fn list_oauth_clients(&self) -> Result<Vec<OAuthClientSummary>, CoreError> {
        self.inner.list_oauth_clients()
    }

    fn delete_oauth_client(&self, provider_id: &str) -> Result<bool, CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_oauth_client(provider_id)
    }

    fn store_authorized_cookie(
        &self,
        metadata: AuthorizedCookieMetadata,
        value: SecretCookieValue,
    ) -> Result<(), CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.store_authorized_cookie(metadata, value)
    }

    fn get_authorized_cookie_value(
        &self,
        cookie_id: &str,
    ) -> Result<Option<SecretCookieValue>, CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_authorized_cookie_value(cookie_id)
    }

    fn list_authorized_cookies(&self) -> Result<Vec<AuthorizedCookieMetadata>, CoreError> {
        self.inner.list_authorized_cookies()
    }

    fn delete_authorized_cookie(&self, cookie_id: &str) -> Result<bool, CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_authorized_cookie(cookie_id)
    }

    fn revoke_cookies_for_grant(&self, grant_id: &str) -> Result<usize, CoreError> {
        self.secret_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.revoke_cookies_for_grant(grant_id)
    }
}

fn sample_oauth_registration(redirect_uri: &str) -> Result<OAuthClientRegistration, CoreError> {
    OAuthClientRegistration::new(
        "github",
        "Iv1.agent-client-123",
        "https://github.com/login/oauth/authorize",
        "https://github.com/login/oauth/access_token",
        redirect_uri,
        vec!["read:user".to_owned(), "repo:status".to_owned()],
    )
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
        expires_epoch_secs: Some(1_900_000_000),
        bound_grant_id: bound_grant_id.to_owned(),
    }
}

#[test]
fn allow_once_consumes_and_exhausts_after_single_use() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
        .expect("valid scope");
    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "Approve one form submit",
        )
        .expect("grant created");

    let first = store
        .evaluate_and_consume(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            None,
            None,
        )
        .expect("eval ok");
    assert_eq!(
        first,
        PreAuthorizationDecision::Allowed {
            grant_id: grant.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    assert!(!store.is_grant_active(&grant.grant_id).expect("check ok"));

    let second = store
        .evaluate_and_consume(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            None,
            None,
        )
        .expect("eval ok");
    assert!(matches!(
        second,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}

#[test]
fn allow_times_decrements_to_exhaustion_and_rejects_zero() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://api.example.com", "nav.open", None)
        .expect("valid scope");

    assert!(
        store
            .grant(
                TrustLevel::UserDirect,
                scope.clone(),
                GrantDuration::AllowTimes { remaining: 0 },
                ActionRiskLevel::Medium,
                "Invalid zero count",
            )
            .is_err()
    );

    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowTimes { remaining: 3 },
            ActionRiskLevel::Medium,
            "Allow 3 navigations",
        )
        .expect("grant created");

    for expected_remaining in [2, 1, 0] {
        let decision = store
            .evaluate_and_consume(
                "https://api.example.com",
                "nav.open",
                ActionSensitivity::Navigation,
                TrustLevel::ExternalToolOutput,
                None,
                None,
            )
            .expect("eval ok");
        assert_eq!(
            decision,
            PreAuthorizationDecision::Allowed {
                grant_id: grant.grant_id.clone(),
                remaining_uses: Some(expected_remaining),
            }
        );
    }

    // Fourth attempt must require fresh human approval.
    let fourth = store
        .evaluate_and_consume(
            "https://api.example.com",
            "nav.open",
            ActionSensitivity::Navigation,
            TrustLevel::ExternalToolOutput,
            None,
            None,
        )
        .expect("eval ok");
    assert!(matches!(
        fourth,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}

#[test]
fn allow_for_session_enforces_isolation_and_cleanup() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://app.example.com", "page.read", None)
        .expect("valid scope");
    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowForSession {
                session_id: "sess-alpha".to_owned(),
            },
            ActionRiskLevel::Medium,
            "Allow reads during alpha session",
        )
        .expect("grant created");

    // Wrong session must not match.
    let wrong_sess = store
        .evaluate_and_consume(
            "https://app.example.com",
            "page.read",
            ActionSensitivity::ReadOnly,
            TrustLevel::ExternalToolOutput,
            None,
            Some("sess-beta"),
        )
        .expect("eval ok");
    assert!(matches!(
        wrong_sess,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // Matching session is allowed repeatedly with remaining_uses = None.
    for _ in 0..2 {
        let ok = store
            .evaluate_and_consume(
                "https://app.example.com",
                "page.read",
                ActionSensitivity::ReadOnly,
                TrustLevel::ExternalToolOutput,
                None,
                Some("sess-alpha"),
            )
            .expect("eval ok");
        assert_eq!(
            ok,
            PreAuthorizationDecision::Allowed {
                grant_id: grant.grant_id.clone(),
                remaining_uses: None,
            }
        );
    }

    // Revoking another session leaves sess-alpha intact.
    assert_eq!(store.revoke_session("sess-beta").expect("revoke ok"), 0);
    assert!(store.is_grant_active(&grant.grant_id).expect("active"));

    // Revoking sess-alpha cleans up the session grant.
    assert_eq!(store.revoke_session("sess-alpha").expect("revoke ok"), 1);
    assert!(!store.is_grant_active(&grant.grant_id).expect("revoked"));
}

#[test]
fn allow_permanently_persists_until_explicitly_revoked() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new(
        "https://docs.example.org",
        "*",
        Some("planner-agent".to_owned()),
    )
    .expect("valid scope");
    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Medium,
            "Permanent read/nav for planner-agent on docs.example.org",
        )
        .expect("grant created");

    // Wrong actor does not match.
    let wrong_actor = store
        .evaluate_and_consume(
            "https://docs.example.org",
            "nav.open",
            ActionSensitivity::Navigation,
            TrustLevel::ExternalToolOutput,
            Some("other-agent"),
            None,
        )
        .expect("eval ok");
    assert!(matches!(
        wrong_actor,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // Matching actor succeeds repeatedly.
    let allowed = store
        .evaluate_and_consume(
            "https://docs.example.org",
            "nav.open",
            ActionSensitivity::Navigation,
            TrustLevel::ExternalToolOutput,
            Some("planner-agent"),
            None,
        )
        .expect("eval ok");
    assert_eq!(
        allowed,
        PreAuthorizationDecision::Allowed {
            grant_id: grant.grant_id.clone(),
            remaining_uses: None,
        }
    );

    assert!(store.revoke(&grant.grant_id).expect("revoke ok"));
    assert!(!store.revoke(&grant.grant_id).expect("double revoke false"));
    assert_eq!(store.list_grants().expect("list ok").len(), 1);

    let after_revoke = store
        .evaluate_and_consume(
            "https://docs.example.org",
            "nav.open",
            ActionSensitivity::Navigation,
            TrustLevel::ExternalToolOutput,
            Some("planner-agent"),
            None,
        )
        .expect("eval ok");
    assert!(matches!(
        after_revoke,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}

#[test]
fn risk_scoring_and_fail_closed_denial_against_ceiling_and_untrusted_escalation() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://bank.example.com", "form.submit", None)
        .expect("valid scope");

    // Untrusted web content and external tools cannot self-grant.
    assert!(matches!(
        store.grant(
            TrustLevel::UntrustedWebContent,
            scope.clone(),
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Critical,
            "Prompt injection self-grant attempt",
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        store.grant(
            TrustLevel::ExternalToolOutput,
            scope.clone(),
            GrantDuration::AllowOnce,
            ActionRiskLevel::Low,
            "Agent self-grant attempt",
        ),
        Err(CoreError::TaintBlocked(_))
    ));

    // Human grants up to Medium risk on bank.example.com.
    store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Medium,
            "Only allow up to medium risk",
        )
        .expect("human grant ok");

    // FormSubmission (45) + ExternalToolOutput (15) = 60 -> High > Medium ceiling => Denied!
    let exceeded = store
        .evaluate_and_consume(
            "https://bank.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            None,
            None,
        )
        .expect("eval ok");
    assert!(matches!(exceeded, PreAuthorizationDecision::Denied { .. }));

    // UntrustedWebContent attempting credential access is unconditionally denied even with a
    // Critical permanent grant.
    let cred_scope = PreAuthorizationScope::new("https://bank.example.com", "oauth.token", None)
        .expect("valid scope");
    store
        .grant(
            TrustLevel::UserDirect,
            cred_scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Critical,
            "Critical grant for trusted agent",
        )
        .expect("human grant ok");
    let untrusted_cred = store
        .evaluate_and_consume(
            "https://bank.example.com",
            "oauth.token",
            ActionSensitivity::CredentialAccess,
            TrustLevel::UntrustedWebContent,
            None,
            None,
        )
        .expect("eval ok");
    assert!(matches!(
        untrusted_cred,
        PreAuthorizationDecision::Denied { .. }
    ));

    // Score clamping check: score never exceeds 100.
    let max_risk = assess_action_risk(
        "http://insecure.example.com",
        "payment.delete.admin",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::UntrustedWebContent,
    );
    assert_eq!(max_risk.score, 100);
    assert_eq!(max_risk.level, ActionRiskLevel::Critical);
    assert!(!max_risk.reasons.is_empty());
}

#[test]
fn oauth_redirect_uri_and_endpoint_validation_follows_https_and_rfc8252_loopback() {
    // Valid HTTPS and RFC 8252 loopback redirect URIs.
    assert!(sample_oauth_registration("https://agent.example.com/oauth/callback").is_ok());
    assert!(sample_oauth_registration("http://localhost:8080/callback").is_ok());
    assert!(sample_oauth_registration("http://127.0.0.1:4321/oauth/cb").is_ok());
    assert!(sample_oauth_registration("http://[::1]:9000/cb").is_ok());
    assert!(sample_oauth_registration("http://localhost/cb").is_ok());

    // Rejected redirect URIs.
    for bad_redirect in [
        "http://example.com/callback",
        "http://localhost.evil.com/callback",
        "http://127.0.0.1.evil.com/callback",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.10/callback",
        "http://user@localhost:8080/cb",
        "http://localhost:99999/cb",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "",
    ] {
        assert!(
            sample_oauth_registration(bad_redirect).is_err(),
            "expected redirect_uri '{bad_redirect}' to be rejected"
        );
    }

    // Non-HTTPS auth_url or token_url must be rejected even for localhost.
    assert!(
        OAuthClientRegistration::new(
            "github",
            "client-1",
            "http://localhost:8080/auth",
            "https://github.com/login/oauth/access_token",
            "http://localhost:8080/cb",
            vec![],
        )
        .is_err()
    );
    assert!(
        OAuthClientRegistration::new(
            "github",
            "client-1",
            "https://github.com/login/oauth/authorize",
            "http://github.com/login/oauth/access_token",
            "http://localhost:8080/cb",
            vec![],
        )
        .is_err()
    );
}

#[test]
fn secrets_redact_debug_reject_invalid_and_zeroize_on_drop() {
    let client_secret =
        SecretOAuthClientSecret::new("ghs_super_secret_token_999").expect("valid secret");
    let debug_secret = format!("{client_secret:?}");
    assert_eq!(debug_secret, "SecretOAuthClientSecret(\"[REDACTED]\")");
    assert!(!debug_secret.contains("ghs_super_secret"));
    assert_eq!(client_secret.expose_secret(), "ghs_super_secret_token_999");
    assert_eq!(client_secret.len(), 26);
    assert!(!client_secret.is_empty());

    let cookie_val = SecretCookieValue::new("sid=abc123xyz").expect("valid cookie");
    let debug_cookie = format!("{cookie_val:?}");
    assert_eq!(debug_cookie, "SecretCookieValue(\"[REDACTED]\")");
    assert!(!debug_cookie.contains("abc123xyz"));
    assert_eq!(cookie_val.expose_secret(), "sid=abc123xyz");

    // Reject empty/whitespace and control characters without echoing input.
    assert!(SecretOAuthClientSecret::new("   ").is_err());
    assert!(SecretOAuthClientSecret::new("bad\nsecret").is_err());
    assert!(SecretCookieValue::new("").is_err());
    assert!(SecretCookieValue::new("val\r\nSet-Cookie: evil=1").is_err());

    // Verify zeroize_slice wipes buffer bytes to zero.
    let mut buf = b"sensitive-oauth-bytes".to_vec();
    zeroize_slice(&mut buf);
    assert!(buf.iter().all(|&b| b == 0));
}

#[test]
fn taint_guarded_oauth_and_cookie_vault_enforces_fail_closed_and_grant_binding() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://api.example.com", "cookie.use", None)
        .expect("valid scope");
    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowForSession {
                session_id: "sess-1".to_owned(),
            },
            ActionRiskLevel::High,
            "Bind persistent cookie to session grant",
        )
        .expect("grant created");

    let spy = CountingSpyOAuthVault::new();
    let guarded = TaintGuardedOAuthAccess::new(spy, DefaultTaintFirewall::default());

    // Register OAuth client and store grant-bound cookie as UserDirect.
    let reg = sample_oauth_registration("http://127.0.0.1:8765/callback").expect("valid reg");
    let reg_outcome = guarded
        .register_oauth_client(
            TrustLevel::UserDirect,
            reg,
            SecretOAuthClientSecret::new("oauth-secret-value").expect("valid secret"),
        )
        .expect("register ok");
    assert_eq!(reg_outcome, VaultAccessOutcome::Allowed(()));

    let cookie_meta = sample_cookie_metadata("cookie-1", &grant.grant_id);
    let cookie_outcome = guarded
        .store_authorized_cookie(
            TrustLevel::UserDirect,
            cookie_meta,
            SecretCookieValue::new("auth-cookie-secret").expect("valid cookie"),
        )
        .expect("store cookie ok");
    assert_eq!(cookie_outcome, VaultAccessOutcome::Allowed(()));

    let calls_after_setup = guarded.vault.secret_call_count();
    assert_eq!(calls_after_setup, 2);

    // UntrustedWebContent is unconditionally denied WITHOUT touching the underlying vault.
    assert!(matches!(
        guarded.get_oauth_client_secret(TrustLevel::UntrustedWebContent, "github"),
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
            &store
        ),
        Err(CoreError::TaintBlocked(_))
    ));
    assert_eq!(guarded.vault.secret_call_count(), calls_after_setup);

    // ExternalToolOutput requires human approval without touching the underlying vault.
    let pending_oauth = guarded
        .get_oauth_client_secret(TrustLevel::ExternalToolOutput, "github")
        .expect("outcome ok");
    assert!(pending_oauth.requires_human_approval());
    let pending_cookie = guarded
        .get_authorized_cookie_value(TrustLevel::ExternalToolOutput, "cookie-1")
        .expect("outcome ok");
    assert!(pending_cookie.requires_human_approval());
    assert_eq!(guarded.vault.secret_call_count(), calls_after_setup);

    // Metadata-only listings are accessible and never expose secret values.
    let clients = guarded.list_oauth_clients().expect("list clients ok");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].provider_id, "github");
    assert!(clients[0].has_client_secret);

    let cookies = guarded.list_authorized_cookies().expect("list cookies ok");
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].cookie_id, "cookie-1");
    assert_eq!(cookies[0].bound_grant_id, grant.grant_id);

    // Active bound grant allows trusted cookie retrieval.
    let fetched = guarded
        .get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "cookie-1", &store)
        .expect("fetch ok")
        .into_allowed()
        .expect("allowed")
        .expect("cookie present");
    assert_eq!(fetched.expose_secret(), "auth-cookie-secret");

    // Revoking the bound session grant blocks cookie retrieval immediately.
    assert_eq!(store.revoke_session("sess-1").expect("revoke ok"), 1);
    assert!(matches!(
        guarded.get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "cookie-1", &store),
        Err(CoreError::TaintBlocked(_))
    ));

    // Revoking cookies for that grant purges them from the vault.
    let purged = guarded
        .revoke_cookies_for_grant(TrustLevel::UserDirect, &grant.grant_id)
        .expect("purge ok");
    assert_eq!(purged, VaultAccessOutcome::Allowed(1));
    assert!(
        guarded
            .list_authorized_cookies()
            .expect("list ok")
            .is_empty()
    );
}

#[test]
fn cookie_metadata_enforces_samesite_none_requires_secure_and_path_prefix() {
    let mut meta = sample_cookie_metadata("c-bad", "grant-1");
    meta.same_site = CookieSameSite::None;
    meta.secure = false;
    assert!(meta.validate().is_err());

    meta.secure = true;
    assert!(meta.validate().is_ok());

    meta.path = "relative/path".to_owned();
    assert!(meta.validate().is_err());
}

#[test]
fn sanitize_auth_message_enforces_bounds_and_multibyte_utf8_char_counting() {
    assert_eq!(MAX_AUTH_MESSAGE_CHARS, 1_000);

    // 0-char message is accepted.
    assert_eq!(sanitize_auth_message("").expect("0-char allowed"), "");

    // Exactly 1,000 ASCII chars is accepted.
    let exact_ascii = "a".repeat(MAX_AUTH_MESSAGE_CHARS);
    assert_eq!(
        sanitize_auth_message(&exact_ascii)
            .expect("1000 ASCII chars allowed")
            .chars()
            .count(),
        MAX_AUTH_MESSAGE_CHARS
    );

    // 1,001 ASCII chars is rejected with a clear error.
    let over_ascii = "a".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    let err = sanitize_auth_message(&over_ascii).expect_err("1001 ASCII chars rejected");
    assert!(matches!(err, CoreError::ConfigError(ref msg) if msg.contains("1000")));

    // 1,000 multi-byte UTF-8 chars (4 bytes each = 4,000 bytes, 1,000 scalar values) is accepted.
    let exact_emoji = "🦀".repeat(MAX_AUTH_MESSAGE_CHARS);
    assert_eq!(exact_emoji.len(), 4_000);
    assert_eq!(
        sanitize_auth_message(&exact_emoji)
            .expect("1000 multi-byte chars allowed")
            .chars()
            .count(),
        MAX_AUTH_MESSAGE_CHARS
    );

    // 1,001 multi-byte UTF-8 chars is rejected.
    let over_emoji = "🦀".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    assert!(matches!(
        sanitize_auth_message(&over_emoji),
        Err(CoreError::ConfigError(_))
    ));
}

#[test]
fn sanitize_auth_message_strips_bidi_zero_width_and_control_characters() {
    let dirty = "Allow\u{202E} \u{061C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\
                 \u{2066}\u{2067}\u{2068}\u{2069}\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}\
                 read-only\0\r\n\t\x1b[31m\x7f access";
    let clean = sanitize_auth_message(dirty).expect("sanitized ok");
    assert_eq!(clean, "Allow read-only[31m access");
    assert!(!clean.chars().any(char::is_control));

    // Stripping bidi/control characters happens before enforcing the 1,000-char limit.
    let padded_with_bidi = format!("\u{202E}{}\u{0000}", "x".repeat(MAX_AUTH_MESSAGE_CHARS));
    assert_eq!(
        sanitize_auth_message(&padded_with_bidi)
            .expect("1000 visible chars after stripping")
            .chars()
            .count(),
        MAX_AUTH_MESSAGE_CHARS
    );
}

#[test]
fn authorization_request_supports_optional_agent_message_and_store_evaluation() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://api.example.com", "form.submit", None)
        .expect("valid scope");

    // Existing grant() constructor remains 100% backwards-compatible (human_message = None).
    let grant = store
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "Approve form submission",
        )
        .expect("grant ok");
    assert!(grant.human_message.is_none());

    // Agent -> Human request with sanitized agent_message.
    let req = AuthorizationRequest::new(
        "https://api.example.com",
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    )
    .with_agent_message("Submitting order form; if denied I can save as draft instead.\u{202E}\n")
    .expect("valid agent message");
    assert_eq!(
        req.agent_message(),
        Some("Submitting order form; if denied I can save as draft instead.")
    );

    let decision = store.evaluate_request(&req).expect("eval ok");
    assert_eq!(
        decision,
        PreAuthorizationDecision::Allowed {
            grant_id: grant.grant_id,
            remaining_uses: Some(0),
        }
    );

    // Oversized agent_message is rejected both on builder and on evaluate_request.
    let too_long = "z".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    assert!(
        AuthorizationRequest::new(
            "https://api.example.com",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
        )
        .with_agent_message(&too_long)
        .is_err()
    );

    let mut raw_req = AuthorizationRequest::new(
        "https://api.example.com",
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    );
    raw_req.agent_message = Some(too_long);
    assert!(matches!(
        store.evaluate_request(&raw_req),
        Err(CoreError::ConfigError(_))
    ));
}

#[test]
fn all_five_human_authorization_decisions_support_optional_human_message() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new("https://shop.example.com", "cart.update", None)
        .expect("valid scope");

    let cases = [
        (
            HumanAuthorizationResponse::allow_once(Some("Approved once; verify shipping.\u{202E}"))
                .expect("allow_once ok"),
            Some("Approved once; verify shipping."),
            true,
        ),
        (
            HumanAuthorizationResponse::allow_times(3, Some("Up to 3 updates allowed."))
                .expect("allow_times ok"),
            Some("Up to 3 updates allowed."),
            true,
        ),
        (
            HumanAuthorizationResponse::allow_for_session(
                "sess-42",
                Some("Allowed for this session only."),
            )
            .expect("allow_for_session ok"),
            Some("Allowed for this session only."),
            true,
        ),
        (
            HumanAuthorizationResponse::allow_permanently(Some(
                "Trusted permanently across browser.",
            ))
            .expect("allow_permanently ok"),
            Some("Trusted permanently across browser."),
            true,
        ),
        (
            HumanAuthorizationResponse::deny(Some("Denied; please export a CSV draft instead."))
                .expect("deny ok"),
            Some("Denied; please export a CSV draft instead."),
            false,
        ),
    ];

    for (response, expected_msg, expects_grant) in cases {
        assert_eq!(response.human_message(), expected_msg);

        let maybe_grant = store
            .apply_human_response(
                TrustLevel::UserDirect,
                scope.clone(),
                ActionRiskLevel::High,
                "Human decision recorded",
                &response,
            )
            .expect("apply_human_response ok");

        if expects_grant {
            let grant = maybe_grant.expect("approval mints grant");
            assert_eq!(grant.human_message.as_deref(), expected_msg);
        } else {
            assert!(maybe_grant.is_none());
        }
    }

    // Untrusted actor cannot apply human responses.
    let deny_resp = HumanAuthorizationResponse::deny(Some("no")).expect("deny ok");
    assert!(matches!(
        store.apply_human_response(
            TrustLevel::UntrustedWebContent,
            scope,
            ActionRiskLevel::Low,
            "Untrusted attempt",
            &deny_resp,
        ),
        Err(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn sanitize_display_text_and_assess_action_risk_strip_bidi_zero_width_and_controls() {
    assert!(is_bidi_or_zero_width('\u{202E}'));
    assert!(is_bidi_or_zero_width('\u{200B}'));
    assert!(!is_bidi_or_zero_width('a'));

    let spoofed = format!(
        "  \u{202E}https://trusted.example\u{200B}{}\r\t  ",
        "\n".repeat(200)
    );
    let cleaned = sanitize_display_text(&spoofed, 256);
    assert_eq!(cleaned, "https://trusted.example");
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains('\u{200B}'));
    assert!(!cleaned.contains('\n'));
    assert!(!cleaned.chars().any(char::is_control));

    // Truncates cleanly on Unicode scalar value boundaries.
    let multibyte = "🦀".repeat(300);
    let truncated = sanitize_display_text(&multibyte, 256);
    assert_eq!(truncated.chars().count(), 256);

    // Control/BiDi-only input becomes empty.
    assert_eq!(sanitize_display_text("\u{202E}\u{200B}\n\r\t   ", 64), "");

    // assess_action_risk sanitizes origin & action_kind before scoring so http:// and high-impact
    // keywords cannot be disguised with BiDi or zero-width characters.
    let assessment = assess_action_risk(
        "\u{202E}http://evil.\u{200B}example.com\n",
        "pay\u{200B}ment.\u{202E}delete\n",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    );
    assert_eq!(assessment.origin, "http://evil.example.com");
    assert_eq!(assessment.action_kind, "payment.delete");
    assert!(
        assessment
            .reasons
            .iter()
            .any(|r| r.contains("non-HTTPS remote origin"))
    );
    assert!(
        assessment
            .reasons
            .iter()
            .any(|r| r.contains("high-impact action keyword"))
    );
    // 45 (FormSubmission) + 15 (ExternalToolOutput) + 10 (non-HTTPS) + 10 (high-impact) = 80
    assert_eq!(assessment.score, 80);

    // BiDi-only origin/action_kind fails closed in PreAuthorizationStore.
    let store = PreAuthorizationStore::new();
    let denied = store
        .evaluate_and_consume(
            "\u{202E}\u{200B}\n",
            "\u{202E}\n",
            ActionSensitivity::ReadOnly,
            TrustLevel::UserDirect,
            None,
            None,
        )
        .expect("eval ok");
    assert!(matches!(denied, PreAuthorizationDecision::Denied { .. }));
}

#[test]
fn untrusted_web_content_readonly_is_denied_and_never_consumes_allow_once_grant() {
    let store = PreAuthorizationStore::new();
    let scope = PreAuthorizationScope::new(
        "https://checkout.example.com",
        "checkout.submit",
        Some("checkout-agent".to_owned()),
    )
    .expect("valid scope");

    let grant = store
        .grant_with_message(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "One-time checkout approval for trusted agent",
            Some("private test directive"),
        )
        .expect("UserDirect grant ok");
    assert!(
        store
            .is_grant_active(&grant.grant_id)
            .expect("active check")
    );

    // UntrustedWebContent claiming ReadOnly sensitivity must be unconditionally denied
    // without acquiring/mutating grant consumption counters.
    let untrusted_decision = store
        .evaluate_and_consume(
            "https://checkout.example.com",
            "checkout.submit",
            ActionSensitivity::ReadOnly,
            TrustLevel::UntrustedWebContent,
            Some("checkout-agent"),
            None,
        )
        .expect("eval ok");
    assert!(
        matches!(untrusted_decision, PreAuthorizationDecision::Denied { .. }),
        "expected Denied for UntrustedWebContent, got {untrusted_decision:?}"
    );
    assert!(
        store
            .is_grant_active(&grant.grant_id)
            .expect("active check"),
        "AllowOnce grant must remain unconsumed after UntrustedWebContent probe"
    );

    // Legitimate ExternalToolOutput caller can still consume the unspent AllowOnce grant.
    let trusted_decision = store
        .evaluate_and_consume(
            "https://checkout.example.com",
            "checkout.submit",
            ActionSensitivity::ReadOnly,
            TrustLevel::ExternalToolOutput,
            Some("checkout-agent"),
            None,
        )
        .expect("eval ok");
    assert_eq!(
        trusted_decision,
        PreAuthorizationDecision::Allowed {
            grant_id: grant.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    assert!(
        !store
            .is_grant_active(&grant.grant_id)
            .expect("active check")
    );
}

#[test]
fn evaluate_without_consuming_preserves_finite_grants_and_enforces_policy_parity() {
    let store = PreAuthorizationStore::new();

    // 1. AllowOnce stays intact across repeated read-only evaluations.
    let once_scope = PreAuthorizationScope::new("terminal://echo", "run_terminal_command", None)
        .expect("valid scope");
    let once_grant = store
        .grant(
            TrustLevel::UserDirect,
            once_scope,
            GrantDuration::AllowOnce,
            ActionRiskLevel::Critical,
            "One-time terminal policy ceiling",
        )
        .expect("allow_once grant created");

    for _ in 0..3 {
        let decision = store
            .evaluate_without_consuming(
                "terminal://echo",
                "run_terminal_command",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::UserDirect,
                None,
                None,
            )
            .expect("read-only eval ok");
        assert_eq!(
            decision,
            PreAuthorizationDecision::Allowed {
                grant_id: once_grant.grant_id.clone(),
                remaining_uses: Some(1),
            }
        );
    }
    assert!(store.is_grant_active(&once_grant.grant_id).expect("active"));
    let stored_once = store
        .list_grants()
        .expect("list")
        .into_iter()
        .find(|g| g.grant_id == once_grant.grant_id)
        .expect("grant present");
    assert_eq!(stored_once.consumed_uses, 0);

    // Exhausting via evaluate_and_consume makes evaluate_without_consuming skip it too.
    let consumed = store
        .evaluate_and_consume(
            "terminal://echo",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            None,
        )
        .expect("consume ok");
    assert_eq!(
        consumed,
        PreAuthorizationDecision::Allowed {
            grant_id: once_grant.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    let after_exhausted = store
        .evaluate_without_consuming(
            "terminal://echo",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            None,
        )
        .expect("read-only eval ok");
    assert!(matches!(
        after_exhausted,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 2. AllowTimes keeps remaining budget and consumed_uses unchanged.
    let times_scope = PreAuthorizationScope::new("terminal://ls", "run_terminal_command", None)
        .expect("valid scope");
    let times_grant = store
        .grant(
            TrustLevel::UserDirect,
            times_scope,
            GrantDuration::AllowTimes { remaining: 3 },
            ActionRiskLevel::Critical,
            "Three-use terminal grant",
        )
        .expect("allow_times grant created");

    for _ in 0..3 {
        let decision = store
            .evaluate_without_consuming(
                "terminal://ls",
                "run_terminal_command",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::UserDirect,
                None,
                None,
            )
            .expect("read-only eval ok");
        assert_eq!(
            decision,
            PreAuthorizationDecision::Allowed {
                grant_id: times_grant.grant_id.clone(),
                remaining_uses: Some(3),
            }
        );
    }
    let stored_times = store
        .list_grants()
        .expect("list")
        .into_iter()
        .find(|g| g.grant_id == times_grant.grant_id)
        .expect("grant present");
    assert_eq!(stored_times.consumed_uses, 0);
    assert_eq!(
        stored_times.duration,
        GrantDuration::AllowTimes { remaining: 3 }
    );

    // 3. Risk-ceiling violation and UntrustedWebContent fail closed with Denied.
    let low_ceiling_scope =
        PreAuthorizationScope::new("terminal://rm", "run_terminal_command", None)
            .expect("valid scope");
    store
        .grant(
            TrustLevel::UserDirect,
            low_ceiling_scope,
            GrantDuration::AllowTimes { remaining: 2 },
            ActionRiskLevel::Medium,
            "Medium ceiling only",
        )
        .expect("low ceiling grant created");
    let ceiling_denied = store
        .evaluate_without_consuming(
            "terminal://rm",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            None,
        )
        .expect("read-only eval ok");
    assert!(matches!(
        ceiling_denied,
        PreAuthorizationDecision::Denied { .. }
    ));

    let untrusted_denied = store
        .evaluate_without_consuming(
            "terminal://ls",
            "run_terminal_command",
            ActionSensitivity::ReadOnly,
            TrustLevel::UntrustedWebContent,
            None,
            None,
        )
        .expect("read-only eval ok");
    assert!(matches!(
        untrusted_denied,
        PreAuthorizationDecision::Denied { .. }
    ));

    // 4. Skips session-mismatched and revoked grants identically to evaluate_and_consume.
    let sess_scope = PreAuthorizationScope::new("terminal://pwd", "run_terminal_command", None)
        .expect("valid scope");
    let sess_grant = store
        .grant(
            TrustLevel::UserDirect,
            sess_scope,
            GrantDuration::AllowForSession {
                session_id: "sess-a".to_owned(),
            },
            ActionRiskLevel::Critical,
            "Session-scoped grant",
        )
        .expect("session grant created");
    let wrong_session = store
        .evaluate_without_consuming(
            "terminal://pwd",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            Some("sess-b"),
        )
        .expect("read-only eval ok");
    assert!(matches!(
        wrong_session,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
    let right_session = store
        .evaluate_without_consuming(
            "terminal://pwd",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            Some("sess-a"),
        )
        .expect("read-only eval ok");
    assert_eq!(
        right_session,
        PreAuthorizationDecision::Allowed {
            grant_id: sess_grant.grant_id.clone(),
            remaining_uses: None,
        }
    );
    assert!(store.revoke(&sess_grant.grant_id).expect("revoke ok"));
    let after_revoke = store
        .evaluate_without_consuming(
            "terminal://pwd",
            "run_terminal_command",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::UserDirect,
            None,
            Some("sess-a"),
        )
        .expect("read-only eval ok");
    assert!(matches!(
        after_revoke,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}
