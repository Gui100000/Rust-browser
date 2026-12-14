//! Regression & security proof tests for scope- and risk-cap-verified pre-authorization resolution.

use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionRiskLevel, ActionSensitivity, AuditEventKind, AuditOutcome, BrowserConfig,
    PreAuthorizationDecision, TrustLevel, ViewportSize,
};
use browser_ui::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};

fn make_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    )
}

#[test]
fn prompt_replacement_attack_fails_closed_with_redacted_audit_and_zero_grants() {
    let mut app = make_app();

    // 1. Open a Low-risk prompt for https://docs.example / read.page.
    let low_req = PreAuthRequest::new(
        "https://docs.example",
        "read.page",
        ActionSensitivity::ReadOnly,
        TrustLevel::ExternalToolOutput,
        "Read documentation page",
    );
    let low_decision = app
        .evaluate_agent_action_pre_auth(low_req)
        .expect("low-risk pre-auth evaluation must succeed");
    assert!(matches!(
        low_decision,
        PreAuthorizationDecision::RequiresHumanApproval { ref assessment }
            if assessment.level == ActionRiskLevel::Low
    ));
    assert!(app.has_pending_pre_auth());

    // 2. Replace pending_pre_auth with a Critical-risk prompt for https://bank.example / payment.confirm.
    let critical_req = PreAuthRequest::new(
        "https://bank.example",
        "payment.confirm",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::ExternalToolOutput,
        "Confirm wire transfer payment",
    );
    let critical_decision = app
        .evaluate_agent_action_pre_auth(critical_req)
        .expect("critical-risk pre-auth evaluation must succeed");
    assert!(matches!(
        critical_decision,
        PreAuthorizationDecision::RequiresHumanApproval { ref assessment }
            if assessment.level == ActionRiskLevel::Critical
    ));

    // 3. Submit AllowPermanently scoped to the stale Low-risk prompt -> must fail closed.
    let payload = PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowPermanently, None)
        .expect("valid decision payload");
    let err = app
        .handle_pre_auth_decision_with_message_checked(
            payload,
            TrustLevel::UserDirect,
            "https://docs.example",
            "read.page",
            ActionRiskLevel::Low,
            "Approve docs read",
        )
        .expect_err("mismatched scope/risk approval must fail closed");
    assert!(
        err.to_string().contains("mismatch"),
        "error should explain scope/risk mismatch, got: {err}"
    );

    // Pending critical prompt must remain intact and zero grants may be minted.
    assert!(app.has_pending_pre_auth());
    assert!(
        app.pre_authorization_store()
            .list_grants()
            .expect("list grants")
            .is_empty(),
        "zero grants must be minted on mismatch"
    );

    // A redacted audit entry must record the blocked mismatch.
    let audits = app.orchestrator().audit_sink().snapshot();
    assert!(
        audits.iter().any(|record| {
            record.event == AuditEventKind::SensitiveAction
                && matches!(record.outcome, AuditOutcome::Denied { .. })
                && record
                    .summary
                    .contains("pre_auth scope/risk verification blocked")
        }),
        "audit sink must record blocked scope/risk mismatch"
    );

    // Subsequent evaluation of payment.confirm on https://bank.example must still require approval.
    let recheck = app
        .evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://bank.example",
            "payment.confirm",
            ActionSensitivity::PaymentOrDestructive,
            TrustLevel::ExternalToolOutput,
            "Confirm wire transfer payment",
        ))
        .expect("recheck evaluation must succeed");
    assert!(matches!(
        recheck,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}

#[test]
fn checked_resolution_enforces_risk_cap_trust_level_and_case_insensitive_matching() {
    let mut app = make_app();

    let req = PreAuthRequest::new(
        "https://bank.example",
        "payment.confirm",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::ExternalToolOutput,
        "Confirm payment",
    );
    let _ = app
        .evaluate_agent_action_pre_auth(req)
        .expect("evaluation must succeed");

    // Non-human trust fails closed with TaintDenied even before scope checks.
    let spoof = PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowOnce, None)
        .expect("valid payload");
    let err = app
        .handle_pre_auth_decision_with_message_checked(
            spoof,
            TrustLevel::ExternalToolOutput,
            "https://bank.example",
            "payment.confirm",
            ActionRiskLevel::Critical,
            "Spoofed approval",
        )
        .expect_err("non-human approver must fail closed");
    assert!(matches!(err, browser_app::AgentError::TaintDenied(_)));
    assert!(app.has_pending_pre_auth());

    // Exact scope but insufficient max_risk_level (High < Critical) fails closed.
    let under_capped =
        PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowPermanently, None)
            .expect("valid payload");
    assert!(
        app.handle_pre_auth_decision_with_message_checked(
            under_capped,
            TrustLevel::UserDirect,
            "https://bank.example",
            "payment.confirm",
            ActionRiskLevel::High,
            "Under-capped approval",
        )
        .is_err()
    );
    assert!(app.has_pending_pre_auth());

    // ASCII case-insensitive origin & action_kind with sufficient risk cap succeeds.
    let matching = PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowPermanently, None)
        .expect("valid payload");
    let outcome = app
        .handle_pre_auth_decision_with_message_checked(
            matching,
            TrustLevel::UserDirect,
            "https://BANK.EXAMPLE",
            "PAYMENT.CONFIRM",
            ActionRiskLevel::Critical,
            "Explicit human approval",
        )
        .expect("matching approval must succeed");
    assert!(!app.has_pending_pre_auth());
    let grant = outcome.grant.expect("grant must be minted");
    assert_eq!(grant.scope.origin, "https://bank.example");
    assert_eq!(grant.scope.action_kind, "payment.confirm");
    assert_eq!(grant.max_risk_level, ActionRiskLevel::Critical);
}
