#![forbid(unsafe_code)]

//! Wave 34G regression tests for:
//! 1. Safety Prompt inline repeat-count stepper (`1..=100`), live `Allow N Times` button label,
//!    `same_prompt_identity` preservation, and AccessKit `SpinButton` node/bounds.
//! 2. `PreAuthGrantSummary` actor/rationale fields and case-insensitive search filtering.
//! 3. Settings drawer search filtering, two-step confirmed `Revoke All`, and display-safe
//!    collapsible OAuth Clients & Authorized Cookies vault sections.

use browser_core::authorization::{AuthorizedCookieMetadata, CookieSameSite, OAuthClientSummary};
use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, ControlMode, HandoffState, TrustLevel,
    ViewportSize,
};
use browser_ui::safety_prompt::{
    MAX_ALLOW_TIMES_COUNT, MIN_ALLOW_TIMES_COUNT, PreAuthDecisionCommand, SafetyPromptModel,
    format_allow_times_label,
};
use browser_ui::{HeadlessUiShell, PreAuthGrantSummary};

fn sample_assessment() -> AuthorizationRiskAssessment {
    AuthorizationRiskAssessment {
        score: 72,
        level: ActionRiskLevel::High,
        reasons: vec!["Agent requested checkout form submission".to_owned()],
        origin: "https://shop.example.org".to_owned(),
        action_kind: "form_submit".to_owned(),
        source_trust: TrustLevel::UntrustedWebContent,
    }
}

fn sample_pre_auth_prompt(default_count: u32) -> SafetyPromptModel {
    SafetyPromptModel::from_pre_authorization_with_agent_message(
        &sample_assessment(),
        "Submit order form on shop.example.org",
        Some("dom:form#checkout".to_owned()),
        default_count,
        Some("Ready to submit once approved."),
    )
    .expect("valid pre-auth safety prompt")
}

fn sample_oauth_summary(provider_id: &str, client_id: &str) -> OAuthClientSummary {
    OAuthClientSummary {
        provider_id: provider_id.to_owned(),
        client_id: client_id.to_owned(),
        auth_url: format!("https://{provider_id}.example.com/oauth/authorize"),
        token_url: format!("https://{provider_id}.example.com/oauth/token"),
        redirect_uri: "http://127.0.0.1:8787/callback".to_owned(),
        scopes: vec!["read:user".to_owned(), "repo".to_owned()],
        has_client_secret: true,
    }
}

fn sample_cookie_metadata(domain: &str, name: &str, grant_id: &str) -> AuthorizedCookieMetadata {
    AuthorizedCookieMetadata {
        cookie_id: format!("cookie-{name}"),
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
fn safety_prompt_stepper_clamps_updates_label_and_preserves_identity() {
    let mut prompt = sample_pre_auth_prompt(3);
    assert_eq!(prompt.allow_times_count, 3);
    assert_eq!(format_allow_times_label(1), "Allow 1 Times");
    assert_eq!(format_allow_times_label(3), "Allow 3 Times");

    let synced_from_app = sample_pre_auth_prompt(3);

    // Clamping lower bound (0 -> 1, decrement at 1 stays 1).
    prompt.set_allow_times_count(0);
    assert_eq!(prompt.allow_times_count, MIN_ALLOW_TIMES_COUNT);
    prompt.decrement_allow_times_count();
    assert_eq!(prompt.allow_times_count, 1);

    // Increment and live button label sync.
    prompt.increment_allow_times_count();
    assert_eq!(prompt.allow_times_count, 2);
    prompt.set_allow_times_count(12);
    assert_eq!(prompt.allow_times_count, 12);
    let allow_times_action = prompt
        .actions
        .iter()
        .find(|a| {
            matches!(
                a.pre_auth_decision,
                Some(PreAuthDecisionCommand::AllowTimes(_))
            )
        })
        .expect("AllowTimes action must exist");
    assert_eq!(
        allow_times_action.pre_auth_decision,
        Some(PreAuthDecisionCommand::AllowTimes(12))
    );
    assert_eq!(allow_times_action.label, "Allow 12 Times");

    // Clamping upper bound (999 -> 100, increment at 100 stays 100).
    prompt.set_allow_times_count(999);
    assert_eq!(prompt.allow_times_count, MAX_ALLOW_TIMES_COUNT);
    prompt.increment_allow_times_count();
    assert_eq!(prompt.allow_times_count, 100);

    // Changing stepper count and human message draft must preserve prompt identity so
    // `sync_shell_from_app` does not overwrite live user input on the next frame.
    let _ = prompt.set_human_message_draft("Use the sandbox test card.");
    assert!(
        prompt.same_prompt_identity(&synced_from_app),
        "live stepper edits must preserve same_prompt_identity"
    );
}

#[test]
fn pre_auth_grant_search_matches_origin_action_actor_and_rationale_case_insensitively() {
    let grant = PreAuthGrantSummary {
        grant_id: "grant-42".to_owned(),
        origin: "https://api.Example.org".to_owned(),
        action_kind: "oauth.token_exchange".to_owned(),
        actor: Some("Checkout-Agent".to_owned()),
        human_rationale: "Approved for nightly billing sync".to_owned(),
        duration_label: "Allow 5 times".to_owned(),
        max_risk_label: "Medium".to_owned(),
    };

    assert!(grant.matches_search_query(""));
    assert!(grant.matches_search_query("   "));
    assert!(grant.matches_search_query("EXAMPLE.ORG"));
    assert!(grant.matches_search_query("TOKEN_EXCHANGE"));
    assert!(grant.matches_search_query("checkout-agent"));
    assert!(grant.matches_search_query("NIGHTLY BILLING"));
    assert!(!grant.matches_search_query("unrelated-domain"));
}

#[test]
fn headless_ui_shell_syncs_oauth_and_cookie_vault_metadata_without_secrets() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    assert!(shell.oauth_clients().is_empty());
    assert!(shell.authorized_cookies().is_empty());

    shell.sync_oauth_clients(vec![sample_oauth_summary("github", "Iv1.123456")]);
    shell.sync_authorized_cookies(vec![sample_cookie_metadata(
        "github.com",
        "session_id",
        "grant-77",
    )]);

    assert_eq!(shell.oauth_clients().len(), 1);
    assert_eq!(shell.oauth_clients()[0].provider_id, "github");
    assert!(shell.oauth_clients()[0].has_client_secret);
    assert_eq!(shell.authorized_cookies().len(), 1);
    assert_eq!(shell.authorized_cookies()[0].bound_grant_id, "grant-77");
}

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_tests {
    use std::sync::{Arc, Mutex};

    use browser_core::authorization::CookieSameSite;
    use browser_core::{ControlMode, HandoffState, ViewportSize};
    use browser_ui::{
        AccessKitForwardingSink, ChromeRenderAction, HeadlessUiShell, PreAuthGrantSummary, UiHost,
        WgpuEguiUiHost,
    };

    use super::{
        PreAuthDecisionCommand, sample_cookie_metadata, sample_oauth_summary,
        sample_pre_auth_prompt,
    };

    const STEPPER_NODE_ID: accesskit::NodeId = accesskit::NodeId(34);

    #[derive(Default, Clone)]
    struct SharedAccessKitSink {
        updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
    }

    impl SharedAccessKitSink {
        fn snapshot(&self) -> Vec<accesskit::TreeUpdate> {
            self.updates.lock().expect("sink lock").clone()
        }
    }

    impl AccessKitForwardingSink for SharedAccessKitSink {
        fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
            self.updates.lock().expect("sink lock").push(update);
        }
    }

    fn collect_text_shapes<'a>(
        shapes: &'a [egui::epaint::ClippedShape],
        out: &mut Vec<&'a egui::epaint::TextShape>,
    ) {
        for clipped in shapes {
            collect_shape_text(&clipped.shape, out);
        }
    }

    fn collect_shape_text<'a>(shape: &'a egui::Shape, out: &mut Vec<&'a egui::epaint::TextShape>) {
        match shape {
            egui::Shape::Text(text) => out.push(text),
            egui::Shape::Vec(children) => {
                for child in children {
                    collect_shape_text(child, out);
                }
            }
            _ => {}
        }
    }

    fn raw_input(width: f32, height: f32, events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, height),
            )),
            events,
            ..egui::RawInput::default()
        }
    }

    fn click_point(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        width: f32,
        height: f32,
        pos: egui::Pos2,
    ) -> (egui::FullOutput, browser_ui::ChromeRenderResult) {
        let down_events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let (mut down_out, _) =
            host.render_chrome_frame(shell, raw_input(width, height, down_events));
        down_out.textures_delta.clear();

        let up_events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let (mut up_out, up_res) =
            host.render_chrome_frame(shell, raw_input(width, height, up_events));
        up_out.textures_delta.clear();
        (up_out, up_res)
    }

    fn find_text_center(out: &egui::FullOutput, label: &str) -> egui::Pos2 {
        let mut texts = Vec::new();
        collect_text_shapes(&out.shapes, &mut texts);
        let shape = texts
            .iter()
            .find(|t| t.galley.text() == label)
            .unwrap_or_else(|| panic!("expected rendered text label `{label}`"));
        egui::pos2(
            shape.pos.x + shape.galley.size().x * 0.5,
            shape.pos.y + shape.galley.size().y * 0.5,
        )
    }

    #[test]
    fn safety_prompt_stepper_updates_allow_times_button_emits_custom_count_and_exposes_accesskit_spinbutton()
     {
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host.attach_surface(viewport).expect("attach surface");
        let mut shell = HeadlessUiShell::new(
            viewport,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let sink = SharedAccessKitSink::default();
        let _ = host
            .accesskit_adapter_mut()
            .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));

        shell.open_safety_prompt(sample_pre_auth_prompt(3));

        // Warm up egui::Window auto-sizing, then inspect settled frame.
        let (mut warmup_out, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 800.0, vec![]));
        warmup_out.textures_delta.clear();
        let (mut out1, _) = host.render_chrome_frame(&mut shell, raw_input(1280.0, 800.0, vec![]));
        out1.textures_delta.clear();
        let mut texts = Vec::new();
        collect_text_shapes(&out1.shapes, &mut texts);
        assert!(
            texts.iter().any(|t| t.galley.text() == "Allow 3 Times"),
            "initial safety prompt must render Allow 3 Times"
        );
        let plus_pos = find_text_center(&out1, "+");

        // Verify AccessKit SpinButton node was emitted with value 3.0 and bounds.
        let updates = sink.snapshot();
        let stepper_node = updates
            .iter()
            .rev()
            .flat_map(|u| u.nodes.iter())
            .find(|(id, _)| *id == STEPPER_NODE_ID)
            .map(|(_, node)| node)
            .expect("AccessKit tree must expose SAFETY_PROMPT_ALLOW_TIMES_STEPPER node");
        assert_eq!(stepper_node.role(), accesskit::Role::SpinButton);
        assert_eq!(stepper_node.numeric_value(), Some(3.0));
        assert!(stepper_node.bounds().is_some());

        // Click '+' twice -> count becomes 5, button label updates live to "Allow 5 Times".
        let _ = click_point(&mut host, &mut shell, 1280.0, 800.0, plus_pos);
        let _ = click_point(&mut host, &mut shell, 1280.0, 800.0, plus_pos);
        let (mut out2, _) = host.render_chrome_frame(&mut shell, raw_input(1280.0, 800.0, vec![]));
        out2.textures_delta.clear();
        assert_eq!(
            shell.active_safety_prompt().map(|p| p.allow_times_count),
            Some(5),
            "clicking '+' twice must increment allow_times_count to 5"
        );
        let allow_5_pos = find_text_center(&out2, "Allow 5 Times");

        // Click "Allow 5 Times" -> emits PreAuthDecisionCommand::AllowTimes(5).
        let (_, click_res) = click_point(&mut host, &mut shell, 1280.0, 800.0, allow_5_pos);
        assert!(
            click_res.actions.iter().any(|action| matches!(
                action,
                ChromeRenderAction::ResolveSafetyPrompt {
                    pre_auth: Some(PreAuthDecisionCommand::AllowTimes(5)),
                    ..
                }
            )),
            "clicking Allow 5 Times must emit PreAuthDecisionCommand::AllowTimes(5)"
        );
    }

    #[test]
    fn settings_privacy_search_filter_actor_rationale_and_two_step_revoke_all_confirmation() {
        let viewport = ViewportSize::new(1280, 1200, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host.attach_surface(viewport).expect("attach surface");
        let mut shell = HeadlessUiShell::new(
            viewport,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        shell.sync_pre_auth_grants(vec![
            PreAuthGrantSummary {
                grant_id: "grant-a".to_owned(),
                origin: "https://billing.example.org".to_owned(),
                action_kind: "invoice.export".to_owned(),
                actor: Some("finance-bot".to_owned()),
                human_rationale: "Monthly accounting sync".to_owned(),
                duration_label: "Allow 3 times".to_owned(),
                max_risk_label: "Medium".to_owned(),
            },
            PreAuthGrantSummary {
                grant_id: "grant-b".to_owned(),
                origin: "https://docs.example.net".to_owned(),
                action_kind: "page.read".to_owned(),
                actor: Some("research-agent".to_owned()),
                human_rationale: "Read public RFCs".to_owned(),
                duration_label: "Session".to_owned(),
                max_risk_label: "Low".to_owned(),
            },
        ]);
        host.drawer_state_mut().settings_open = true;

        // 1. Both grants + actor + rationale render when search query is empty.
        let (mut out_all, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1200.0, vec![]));
        out_all.textures_delta.clear();
        let mut texts = Vec::new();
        collect_text_shapes(&out_all.shapes, &mut texts);
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "https://billing.example.org")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Actor: finance-bot")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Rationale: Monthly accounting sync")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "https://docs.example.net")
        );

        // 2. Filtering by actor hides the non-matching grant.
        host.drawer_state_mut().pre_auth_search_query = "FINANCE-BOT".to_owned();
        let (mut out_filtered, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1200.0, vec![]));
        out_filtered.textures_delta.clear();
        let mut filtered_texts = Vec::new();
        collect_text_shapes(&out_filtered.shapes, &mut filtered_texts);
        assert!(
            filtered_texts
                .iter()
                .any(|t| t.galley.text() == "https://billing.example.org")
        );
        assert!(
            !filtered_texts
                .iter()
                .any(|t| t.galley.text() == "https://docs.example.net"),
            "non-matching grant must be hidden by search query"
        );

        // 3. First click on "Revoke All" opens confirmation without emitting action.
        let revoke_all_pos = find_text_center(&out_filtered, "Revoke All");
        let (_, step1_res) = click_point(&mut host, &mut shell, 1280.0, 1200.0, revoke_all_pos);
        assert!(
            !step1_res
                .actions
                .contains(&ChromeRenderAction::RevokeAllPreAuthorizations),
            "first click on Revoke All must only open confirmation"
        );
        assert!(host.drawer_state_mut().confirm_revoke_all_pre_auth);

        // 4. Clicking "Cancel" dismisses confirmation without emitting action.
        let (mut out_confirm, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1200.0, vec![]));
        out_confirm.textures_delta.clear();
        let cancel_pos = find_text_center(&out_confirm, "Cancel");
        let (_, cancel_res) = click_point(&mut host, &mut shell, 1280.0, 1200.0, cancel_pos);
        assert!(
            !cancel_res
                .actions
                .contains(&ChromeRenderAction::RevokeAllPreAuthorizations)
        );
        assert!(!host.drawer_state_mut().confirm_revoke_all_pre_auth);

        // 5. Re-open confirmation and click "Confirm Revoke All" -> emits action.
        let (mut out_ready, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1200.0, vec![]));
        out_ready.textures_delta.clear();
        let revoke_all_pos2 = find_text_center(&out_ready, "Revoke All");
        let _ = click_point(&mut host, &mut shell, 1280.0, 1200.0, revoke_all_pos2);
        let (mut out_confirm2, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1200.0, vec![]));
        out_confirm2.textures_delta.clear();
        let confirm_pos = find_text_center(&out_confirm2, "Confirm Revoke All");
        let (_, confirm_res) = click_point(&mut host, &mut shell, 1280.0, 1200.0, confirm_pos);
        assert!(
            confirm_res
                .actions
                .contains(&ChromeRenderAction::RevokeAllPreAuthorizations),
            "clicking Confirm Revoke All must emit ChromeRenderAction::RevokeAllPreAuthorizations"
        );
        assert!(!host.drawer_state_mut().confirm_revoke_all_pre_auth);
    }

    #[test]
    fn settings_privacy_vault_sections_render_display_safe_metadata_only() {
        let viewport = ViewportSize::new(1280, 1800, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host.attach_surface(viewport).expect("attach surface");
        let mut shell = HeadlessUiShell::new(
            viewport,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let mut client = sample_oauth_summary("linear", "lin-client-99");
        client.scopes = vec!["issues:read".to_owned(), "comments:write".to_owned()];
        let mut cookie = sample_cookie_metadata("linear.app", "auth_session", "grant-linear-1");
        cookie.same_site = CookieSameSite::Lax;
        shell.sync_oauth_clients(vec![client]);
        shell.sync_authorized_cookies(vec![cookie]);
        host.drawer_state_mut().settings_open = true;

        // Render initially collapsed, then click both headers to expand.
        let (mut out_collapsed, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1800.0, vec![]));
        out_collapsed.textures_delta.clear();
        let oauth_pos = find_text_center(&out_collapsed, "OAuth Clients (1)");
        let _ = click_point(&mut host, &mut shell, 1280.0, 1800.0, oauth_pos);

        let (mut out_oauth_open, _) =
            host.render_chrome_frame(&mut shell, raw_input(1280.0, 1800.0, vec![]));
        out_oauth_open.textures_delta.clear();
        let cookies_pos = find_text_center(&out_oauth_open, "Authorized Cookies (1)");
        let _ = click_point(&mut host, &mut shell, 1280.0, 1800.0, cookies_pos);

        let mut settled_input = raw_input(1280.0, 1800.0, vec![]);
        settled_input.time = Some(1.0);
        let (mut out_both_open, _) = host.render_chrome_frame(&mut shell, settled_input);
        out_both_open.textures_delta.clear();
        let mut texts = Vec::new();
        collect_text_shapes(&out_both_open.shapes, &mut texts);

        assert!(texts.iter().any(|t| t.galley.text() == "linear"));
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Client ID: lin-client-99")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Scopes: issues:read, comments:write")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Client secret: Stored (redacted)")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "linear.app — auth_session")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Flags: HttpOnly, Secure, SameSite=Lax")
        );
        assert!(
            texts
                .iter()
                .any(|t| t.galley.text() == "Bound grant: grant-linear-1")
        );
    }
}
