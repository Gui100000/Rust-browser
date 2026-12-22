#![forbid(unsafe_code)]

//! Wave 34G integration tests for `browser-app`:
//! 1. Custom repeat-count stepper (`AllowTimes(7)`) minting `GrantDuration::AllowTimes { remaining: 7 }`.
//! 2. `sync_shell_from_app` populating grant `actor`, `human_rationale`, `oauth_clients`, and
//!    `authorized_cookies` without ever exposing raw client secrets or cookie values.
//! 3. `BrowserApp::revoke_all_pre_authorizations` and `ChromeRenderAction::RevokeAllPreAuthorizations`
//!    revoking all active grants, wiping all grant-bound cookies while preserving OAuth clients,
//!    syncing the live shell, and recording redacted audit + action logs.

use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::authorization::{
    AuthorizedCookieMetadata, CookieSameSite, GrantDuration, OAuthClientRegistration,
    SecretCookieValue, SecretOAuthClientSecret,
};
use browser_core::{
    ActionSensitivity, AuditEventKind, AuditOutcome, BrowserConfig, PreAuthorizationDecision,
    TrustLevel, ViewportSize,
};
use browser_ui::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};

fn make_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    )
}

fn sample_oauth_registration(
    provider_id: &str,
    client_id: &str,
    scopes: Vec<String>,
) -> OAuthClientRegistration {
    OAuthClientRegistration {
        provider_id: provider_id.to_owned(),
        client_id: client_id.to_owned(),
        auth_url: format!("https://{provider_id}.example.com/oauth/authorize"),
        token_url: format!("https://{provider_id}.example.com/oauth/token"),
        redirect_uri: "http://127.0.0.1:8787/callback".to_owned(),
        scopes,
    }
}

fn sample_cookie(domain: &str, name: &str, grant_id: &str) -> AuthorizedCookieMetadata {
    AuthorizedCookieMetadata {
        cookie_id: format!("cookie-{domain}-{name}"),
        domain: domain.to_owned(),
        path: "/".to_owned(),
        name: name.to_owned(),
        http_only: true,
        secure: true,
        same_site: CookieSameSite::Strict,
        expires_epoch_secs: None,
        bound_grant_id: grant_id.to_owned(),
    }
}

#[test]
fn custom_stepper_allow_times_mints_exact_remaining_count_grant() {
    let mut app = make_app();
    let req = PreAuthRequest::new(
        "https://shop.example.org",
        "cart.update",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
        "Update cart quantity",
    )
    .with_actor("shopping-agent");

    let decision = app
        .evaluate_agent_action_pre_auth(req)
        .expect("evaluate pre-auth");
    assert!(matches!(
        decision,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    let payload = PreAuthDecisionWithMessage::new(
        PreAuthDecisionCommand::AllowTimes(7),
        Some("Approved for 7 cart updates"),
    )
    .expect("valid decision");
    let outcome = app
        .handle_pre_auth_decision_with_message(
            payload,
            TrustLevel::UserDirect,
            "Approved for 7 cart updates",
        )
        .expect("resolve pre-auth");
    let grant = outcome.grant.expect("AllowTimes(7) must mint a grant");
    assert_eq!(
        grant.duration,
        GrantDuration::AllowTimes { remaining: 7 },
        "minted grant must carry exact stepper remaining count"
    );
    assert_eq!(grant.scope.actor.as_deref(), Some("shopping-agent"));
    assert_eq!(grant.human_rationale, "Approved for 7 cart updates");
}

#[test]
fn revoke_all_pre_authorizations_clears_grants_and_bound_cookies_preserves_oauth_clients_and_audits()
 {
    let mut app = make_app();

    // Register an OAuth client (must survive bulk grant revocation).
    app.register_oauth_client(
        TrustLevel::UserDirect,
        sample_oauth_registration("linear", "lin-01", vec!["read".to_owned()]),
        SecretOAuthClientSecret::new("oauth-client-secret-placeholder".to_owned())
            .expect("valid oauth secret"),
    )
    .expect("register oauth client");

    // Mint two active grants and bind cookies to both.
    for (origin, action, domain, cookie_name) in [
        (
            "https://a.example.org",
            "form_submit",
            "a.example.org",
            "sid_a",
        ),
        (
            "https://b.example.org",
            "oauth.read",
            "b.example.org",
            "sid_b",
        ),
    ] {
        let _ = app
            .evaluate_agent_action_pre_auth(PreAuthRequest::new(
                origin,
                action,
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
                "Test grant",
            ))
            .expect("evaluate");
        let outcome = app
            .handle_pre_auth_decision_with_message(
                PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowTimes(4), None)
                    .expect("payload"),
                TrustLevel::UserDirect,
                "Test rationale",
            )
            .expect("approve");
        let grant_id = outcome.grant.expect("grant").grant_id;
        app.store_authorized_cookie(
            TrustLevel::UserDirect,
            sample_cookie(domain, cookie_name, &grant_id),
            SecretCookieValue::new("sensitive-cookie-bytes".to_owned()).expect("valid cookie"),
        )
        .expect("store cookie");
    }

    assert_eq!(
        app.pre_authorization_store()
            .list_grants()
            .expect("list")
            .len(),
        2
    );
    assert_eq!(app.list_authorized_cookies().expect("cookies").len(), 2);
    assert_eq!(app.list_oauth_clients().expect("oauth").len(), 1);

    // Bulk revoke all active grants.
    let (revoked_grants, wiped_cookies) = app
        .revoke_all_pre_authorizations()
        .expect("revoke_all_pre_authorizations");
    assert_eq!(revoked_grants, 2);
    assert_eq!(wiped_cookies, 2);

    // All grants are marked revoked and bound cookies are empty; OAuth clients are preserved.
    assert!(
        app.pre_authorization_store()
            .list_grants()
            .expect("list")
            .iter()
            .all(|g| g.revoked),
        "every pre-authorization grant must be marked revoked"
    );
    assert!(app.list_authorized_cookies().expect("cookies").is_empty());
    assert_eq!(
        app.list_oauth_clients().expect("oauth").len(),
        1,
        "OAuth client registrations must remain intact after revoking grants"
    );

    // Audit sink and action log recorded the bulk revocation.
    let audits = app.orchestrator().audit_sink().snapshot();
    assert!(
        audits.iter().any(|record| {
            record.event == AuditEventKind::SensitiveAction
                && record.outcome == AuditOutcome::Allowed
                && record
                    .summary
                    .contains("pre_auth revoked_all grants_revoked=2 cookies_revoked=2")
        }),
        "audit sink must record bulk pre-authorization revocation"
    );
    let action_logs = app.action_log_store().snapshot();
    assert!(
        action_logs.iter().any(|entry| {
            entry
                .summary
                .contains("pre_auth revoked_all grants_revoked=2 cookies_revoked=2")
        }),
        "action log must record bulk pre-authorization revocation"
    );

    // Calling revoke_all again when empty is a clean no-op returning (0, 0).
    let (revoked_again, wiped_again) = app
        .revoke_all_pre_authorizations()
        .expect("idempotent empty revoke_all");
    assert_eq!((revoked_again, wiped_again), (0, 0));
}

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_sync_tests {
    use browser_app::PreAuthRequest;
    use browser_app::desktop_host::{process_desktop_frame, sync_shell_from_app};
    use browser_core::authorization::{CookieSameSite, SecretCookieValue, SecretOAuthClientSecret};
    use browser_core::{ActionSensitivity, TrustLevel};
    use browser_ui::ChromeRenderAction;
    use browser_ui::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};

    use super::{make_app, sample_cookie, sample_oauth_registration};

    #[test]
    fn sync_shell_populates_grant_actor_rationale_and_vault_and_dispatch_revoke_all_clears_them() {
        let mut app = make_app();
        let mut live_shell = app.ui().clone();

        // 1. Register an OAuth client with a secret.
        let raw_secret = "super-secret-oauth-client-credential-98765";
        app.register_oauth_client(
            TrustLevel::UserDirect,
            sample_oauth_registration(
                "github",
                "client-gh-001",
                vec!["read:user".to_owned(), "repo".to_owned()],
            ),
            SecretOAuthClientSecret::new(raw_secret.to_owned()).expect("valid oauth secret"),
        )
        .expect("register oauth client");

        // 2. Mint a pre-authorization grant with actor & rationale.
        let req = PreAuthRequest::new(
            "https://api.github.com",
            "repo.read",
            ActionSensitivity::ReadOnly,
            TrustLevel::ExternalToolOutput,
            "Read repository metadata",
        )
        .with_actor("triage-agent");
        let _ = app
            .evaluate_agent_action_pre_auth(req)
            .expect("evaluate pre-auth");
        let outcome = app
            .handle_pre_auth_decision_with_message(
                PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowForSession, None)
                    .expect("payload"),
                TrustLevel::UserDirect,
                "Approved for issue triage",
            )
            .expect("mint grant");
        let grant_id = outcome.grant.expect("grant").grant_id;

        // 3. Store a grant-bound cookie with a sensitive value.
        let raw_cookie_value = "gh_sess_raw_secret_cookie_value_xyz";
        app.store_authorized_cookie(
            TrustLevel::UserDirect,
            sample_cookie("api.github.com", "gh_session", &grant_id),
            SecretCookieValue::new(raw_cookie_value.to_owned()).expect("valid cookie"),
        )
        .expect("store authorized cookie");

        // 4. Sync into HeadlessUiShell and verify metadata + zero secret exposure.
        sync_shell_from_app(&app, &mut live_shell);

        assert_eq!(live_shell.pre_auth_grants().len(), 1);
        let summary = &live_shell.pre_auth_grants()[0];
        assert_eq!(summary.grant_id, grant_id);
        assert_eq!(summary.actor.as_deref(), Some("triage-agent"));
        assert_eq!(summary.human_rationale, "Approved for issue triage");

        assert_eq!(live_shell.oauth_clients().len(), 1);
        let client = &live_shell.oauth_clients()[0];
        assert_eq!(client.provider_id, "github");
        assert_eq!(client.client_id, "client-gh-001");
        assert!(client.has_client_secret);

        assert_eq!(live_shell.authorized_cookies().len(), 1);
        let cookie = &live_shell.authorized_cookies()[0];
        assert_eq!(cookie.domain, "api.github.com");
        assert_eq!(cookie.name, "gh_session");
        assert!(cookie.http_only);
        assert!(cookie.secure);
        assert_eq!(cookie.same_site, CookieSameSite::Strict);
        assert_eq!(cookie.bound_grant_id, grant_id);

        // Ensure Debug output of synced snapshots never contains raw secrets or cookie values.
        let oauth_debug = format!("{:?}", live_shell.oauth_clients());
        let cookie_debug = format!("{:?}", live_shell.authorized_cookies());
        assert!(
            !oauth_debug.contains(raw_secret),
            "OAuth client summary must never expose raw client secret"
        );
        assert!(
            !cookie_debug.contains(raw_cookie_value),
            "Authorized cookie metadata must never expose raw cookie bytes"
        );

        // 5. Dispatch ChromeRenderAction::RevokeAllPreAuthorizations through desktop host.
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RevokeAllPreAuthorizations],
            None,
        );

        assert!(
            live_shell.pre_auth_grants().is_empty(),
            "RevokeAllPreAuthorizations must clear synced grants"
        );
        assert!(
            live_shell.authorized_cookies().is_empty(),
            "RevokeAllPreAuthorizations must wipe synced grant-bound cookies"
        );
        assert_eq!(
            live_shell.oauth_clients().len(),
            1,
            "RevokeAllPreAuthorizations must preserve registered OAuth clients"
        );
    }
}
