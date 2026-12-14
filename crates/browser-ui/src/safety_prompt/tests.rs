use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, HumanAuthorizationDecision,
    MAX_AUTH_MESSAGE_CHARS, PreAuthorizationDecision, TaintDecision, TrustLevel, ViewportSize,
};

use super::*;
use crate::layout::SafeAreaInsets;

fn sample_taint_prompt() -> SafetyPromptModel {
    let decision = TaintDecision::RequireHumanApproval {
        reason: "untrusted form submission".to_owned(),
    };
    SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
        .expect("taint decision should build prompt")
}

fn sample_assessment() -> AuthorizationRiskAssessment {
    AuthorizationRiskAssessment {
        origin: "https://payments.example".to_owned(),
        action_kind: "form_submit".to_owned(),
        score: 82,
        level: ActionRiskLevel::Critical,
        source_trust: TrustLevel::UntrustedWebContent,
        reasons: vec!["Untrusted origin attempting payment submission".to_owned()],
    }
}

#[test]
fn phone_safety_prompt_computes_bottom_sheet_above_chrome_bar_with_48px_buttons() {
    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    let prompt = sample_taint_prompt();
    let geom = prompt.compute_layout(&layout);

    assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
    assert_eq!(geom.dialog_rect.width, layout.safe_area_rect.width);
    assert_eq!(geom.dialog_rect.bottom(), layout.chrome_bar_rect.y);
    assert!(!geom.dialog_rect.intersects(&layout.chrome_bar_rect));
    assert_eq!(geom.action_rects.len(), 2);

    for rect in &geom.action_rects {
        assert!(geom.dialog_rect.contains_rect(rect));
        assert!(rect.width >= 48);
        assert!(rect.height >= 48);
    }
    assert!(!geom.action_rects[0].intersects(&geom.action_rects[1]));
    // Stacked vertically: Deny (0) above Approve (1).
    assert!(geom.action_rects[0].bottom() <= geom.action_rects[1].y);

    let (dx, dy) = geom.action_rects[0].center();
    assert_eq!(prompt.hit_test_action(&layout, dx, dy), Some(0));
    let (ax, ay) = geom.action_rects[1].center();
    assert_eq!(prompt.hit_test_action(&layout, ax, ay), Some(1));
}

#[test]
fn desktop_and_tablet_safety_prompts_compute_centered_modals() {
    for (viewport, expected_min_target) in [
        (ViewportSize::new(1440, 900, 1.0), 32_u32),
        (ViewportSize::new(820, 1180, 2.0), 44_u32),
    ] {
        let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
        let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::PaymentConfirmation);
        let geom = prompt.compute_layout(&layout);

        assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
        assert!(geom.dialog_rect.x > layout.safe_area_rect.x);
        assert!(geom.dialog_rect.y > layout.safe_area_rect.y);
        assert_eq!(geom.action_rects.len(), 2);

        for rect in &geom.action_rects {
            assert!(geom.dialog_rect.contains_rect(rect));
            assert!(rect.width >= expected_min_target);
            assert!(rect.height >= expected_min_target);
        }
        assert!(!geom.action_rects[0].intersects(&geom.action_rects[1]));
    }
}

#[test]
fn safety_prompt_layout_handles_zero_and_tiny_viewports_without_panic() {
    let zero = ResponsiveLayout::from_viewport(
        ViewportSize {
            width: 0,
            height: 0,
            scale_factor: 1.0,
        },
        SafeAreaInsets::default(),
    );
    let prompt = sample_taint_prompt();
    let zero_geom = prompt.compute_layout(&zero);
    assert!(zero_geom.dialog_rect.is_empty());
    assert_eq!(zero_geom.action_rects.len(), 2);
    assert_eq!(prompt.hit_test_action(&zero, 0.0, 0.0), None);

    let tiny =
        ResponsiveLayout::from_viewport(ViewportSize::new(1, 1, 1.0), SafeAreaInsets::default());
    let tiny_geom = prompt.compute_layout(&tiny);
    assert!(tiny.safe_area_rect.contains_rect(&tiny_geom.dialog_rect));
    assert_eq!(prompt.hit_test_action(&tiny, f32::NAN, f32::INFINITY), None);
}

#[test]
fn pre_authorization_prompt_exposes_risk_details_and_all_five_human_choices() {
    let assessment = sample_assessment();
    let prompt = SafetyPromptModel::from_pre_authorization_decision(
        &PreAuthorizationDecision::RequiresHumanApproval { assessment },
        "Submit wire transfer form",
        Some("dom:form#wire".to_owned()),
        3,
    )
    .expect("RequiresHumanApproval produces a safety prompt");

    assert!(matches!(
        prompt.source,
        SafetyPromptSource::PreAuthorization { .. }
    ));
    let details = prompt.pre_auth_details.as_ref().expect("pre_auth_details");
    assert_eq!(details.risk_level, ActionRiskLevel::Critical);
    assert_eq!(details.risk_score, 82);
    assert_eq!(details.trust_score, 18);
    assert_eq!(details.origin, "https://payments.example");
    assert_eq!(details.taint_source.as_deref(), Some("dom:form#wire"));
    assert_eq!(prompt.actions.len(), 5);
    assert!(prompt.actions[0].is_default_safe);
    assert_eq!(
        prompt
            .actions
            .iter()
            .map(|a| a.pre_auth_decision)
            .collect::<Vec<_>>(),
        vec![
            Some(PreAuthDecisionCommand::Deny),
            Some(PreAuthDecisionCommand::AllowOnce),
            Some(PreAuthDecisionCommand::AllowTimes(3)),
            Some(PreAuthDecisionCommand::AllowForSession),
            Some(PreAuthDecisionCommand::AllowPermanently),
        ]
    );

    // Allowed and Denied core decisions do not open a prompt.
    assert!(
        SafetyPromptModel::from_pre_authorization_decision(
            &PreAuthorizationDecision::Allowed {
                grant_id: "grant-1".to_owned(),
                remaining_uses: Some(1),
            },
            "Submit wire transfer form",
            None,
            3,
        )
        .is_none()
    );
    assert!(
        SafetyPromptModel::from_pre_authorization_decision(
            &PreAuthorizationDecision::Denied {
                reason: "blocked".to_owned(),
            },
            "Submit wire transfer form",
            None,
            3,
        )
        .is_none()
    );

    // Verify non-overlapping 5-button layout across Desktop, Tablet, and Phone.
    for vp in [
        ViewportSize::new(1440, 900, 1.0),
        ViewportSize::new(820, 1180, 2.0),
        ViewportSize::new(390, 844, 3.0),
    ] {
        let layout = ResponsiveLayout::from_viewport(vp, SafeAreaInsets::default());
        let geom = prompt.compute_layout(&layout);
        assert_eq!(geom.action_rects.len(), 5);
        assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
        for (i, rect) in geom.action_rects.iter().enumerate() {
            assert!(geom.dialog_rect.contains_rect(rect));
            assert!(rect.width >= 24 && rect.height >= 24);
            for other in &geom.action_rects[i + 1..] {
                assert!(!rect.intersects(other));
            }
        }
    }
}

#[test]
fn bidirectional_auth_messages_enforce_1000_char_limit_and_sanitization() {
    let assessment = sample_assessment();

    // Valid Agent -> Human message (with bidi/zero-width stripped) attaches cleanly.
    let agent_msg = "Need approval to submit.\u{202E}\u{200B} Alternative: save draft.";
    let mut prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
        &assessment,
        "Submit wire transfer form",
        Some("dom:form#wire".to_owned()),
        3,
        Some(agent_msg),
    )
    .expect("valid agent message should succeed");
    assert_eq!(
        prompt.agent_message.as_deref(),
        Some("Need approval to submit. Alternative: save draft.")
    );
    assert_eq!(prompt.human_message_char_count(), 0);
    assert_eq!(
        prompt.human_message_remaining_chars(),
        MAX_AUTH_MESSAGE_CHARS
    );
    assert!(!prompt.is_human_message_over_limit());

    // Exact 1,000-char Agent -> Human message succeeds; 1,001-char is rejected.
    let exact_1000 = "a".repeat(MAX_AUTH_MESSAGE_CHARS);
    let over_1001 = "a".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    assert!(prompt.set_agent_message(Some(&exact_1000)).is_ok());
    assert!(prompt.set_agent_message(Some(&over_1001)).is_err());

    // Exact 1,000-char Human -> Agent draft succeeds with 0 remaining chars.
    let remaining = prompt
        .set_human_message_draft(&exact_1000)
        .expect("1000-char human message should succeed");
    assert_eq!(remaining, 0);
    assert_eq!(prompt.human_message_char_count(), MAX_AUTH_MESSAGE_CHARS);
    assert_eq!(prompt.human_message_remaining_chars(), 0);
    assert!(!prompt.is_human_message_over_limit());
    assert!(prompt.human_message_counter_label().contains("0 / 1000"));

    // 1,001-char Human -> Agent draft is rejected by strict setter and flagged by unvalidated setter.
    assert!(prompt.set_human_message_draft(&over_1001).is_err());
    assert_eq!(prompt.human_message_char_count(), MAX_AUTH_MESSAGE_CHARS);

    prompt.update_human_message_draft_unvalidated(&over_1001);
    assert!(prompt.is_human_message_over_limit());
    assert_eq!(prompt.human_message_remaining_chars(), 0);
    assert!(
        prompt
            .human_message_counter_label()
            .contains("Over limit by 1")
    );
    assert!(prompt.validated_human_message().is_err());
    assert!(
        prompt
            .build_pre_auth_decision_with_message(PreAuthDecisionCommand::AllowOnce)
            .is_err()
    );
}

#[test]
fn all_five_pre_auth_decisions_attach_human_message_and_map_to_core_response() {
    let assessment = sample_assessment();
    let mut prompt = SafetyPromptModel::from_pre_authorization(
        &assessment,
        "Submit wire transfer form",
        None,
        4,
    );
    prompt
        .set_human_message_draft("Use sandbox endpoint instead.\u{202E}")
        .expect("valid draft");

    let cases = [
        (
            PreAuthDecisionCommand::AllowOnce,
            HumanAuthorizationDecision::AllowOnce,
        ),
        (
            PreAuthDecisionCommand::AllowTimes(4),
            HumanAuthorizationDecision::AllowTimes { remaining: 4 },
        ),
        (
            PreAuthDecisionCommand::AllowForSession,
            HumanAuthorizationDecision::AllowForSession {
                session_id: "sess-99".to_owned(),
            },
        ),
        (
            PreAuthDecisionCommand::AllowPermanently,
            HumanAuthorizationDecision::AllowPermanently,
        ),
        (
            PreAuthDecisionCommand::Deny,
            HumanAuthorizationDecision::Deny,
        ),
    ];

    for (cmd, expected_decision) in cases {
        let payload = prompt
            .build_pre_auth_decision_with_message(cmd)
            .expect("decision with message should validate");
        assert_eq!(payload.decision, cmd);
        assert_eq!(
            payload.human_message.as_deref(),
            Some("Use sandbox endpoint instead.")
        );
        let response = payload
            .to_human_authorization_response("sess-99")
            .expect("core response should validate");
        assert_eq!(response.decision, expected_decision);
        assert_eq!(
            response.human_message(),
            Some("Use sandbox endpoint instead.")
        );
    }
}
