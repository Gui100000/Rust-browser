#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

//! Headless `WgpuEguiUiHost` regression tests for:
//! 1. Modal focus ring (`Tab`/`Shift+Tab`) visiting `SafetyPromptMessageInput` and all
//!    `SafetyPromptAction` buttons in a closed loop with `egui` and `AccessKitBridge` sync.
//! 2. Typing text + Enter/Space/arrows in `SafetyPromptMessageInput` without dismissing, and
//!    `Escape` dismissal working from both message input and action buttons (WCAG 2.2 SC 2.1.2).
//! 3. Unified keyboard pre-auth activation via Enter/Space preserving drafted human message.
//! 4. 200% zoom (`font_scale = 2.0`) scrollable modal layout keeping the modal and all 5 action
//!    buttons completely inside `1280x720`, `1280x800`, and `390x844` viewports.

use std::sync::{Arc, Mutex};

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, ControlMode, HandoffState, TrustLevel,
    ViewportSize,
};
use browser_ui::{
    AccessKitBridge, AccessKitForwardingSink, ChromeFocusTarget, ChromeRenderAction,
    ChromeRenderResult, HeadlessUiShell, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    SafetyPromptActionKind, SafetyPromptModel, ShellActionCommand, UiHost, UiShell, WgpuEguiUiHost,
};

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

fn render_frame(
    host: &mut WgpuEguiUiHost,
    shell: &mut HeadlessUiShell,
    width: f32,
    height: f32,
    events: Vec<egui::Event>,
) -> ChromeRenderResult {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, height),
        )),
        events,
        ..egui::RawInput::default()
    };
    let (mut out, res) = host.render_chrome_frame(shell, raw);
    out.textures_delta.clear();
    res
}

fn key_press(key: egui::Key, shift: bool) -> egui::Event {
    egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers {
            shift,
            ..egui::Modifiers::NONE
        },
    }
}

fn rich_pre_auth_prompt() -> SafetyPromptModel {
    let assessment = AuthorizationRiskAssessment {
        score: 88,
        level: ActionRiskLevel::High,
        reasons: vec![
            "Sensitive payment form submission requested by autonomous agent".to_owned(),
            "Origin has not been previously authorized for destructive or payment actions"
                .to_owned(),
            "Request originated from untrusted DOM form element".to_owned(),
            "Cross-origin redirect chain observed during checkout preparation".to_owned(),
            "Elevated risk score exceeds automatic approval threshold".to_owned(),
        ],
        origin: "https://checkout.example.com".to_owned(),
        action_kind: "payment.submit".to_owned(),
        source_trust: TrustLevel::UntrustedWebContent,
    };
    SafetyPromptModel::from_pre_authorization_with_agent_message(
        &assessment,
        "Submit order payment of $49.99 on checkout.example.com using the saved sandbox card.",
        Some("dom:form#checkout-payment".to_owned()),
        5,
        Some(
            "I verified the cart totals and shipping address. Please approve once or deny with instructions if you prefer a different payment method.",
        ),
    )
    .expect("pre-auth prompt with agent message")
}

fn build_shell_with_sink(
    viewport: ViewportSize,
) -> (WgpuEguiUiHost, HeadlessUiShell, SharedAccessKitSink) {
    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(viewport)
        .expect("attach should succeed");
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
    (host, shell, sink)
}

#[test]
fn tab_and_shift_tab_modal_focus_ring_visits_message_input_and_all_actions_with_accesskit_sync() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let (mut host, mut shell, sink) = build_shell_with_sink(viewport);
    shell.open_safety_prompt(rich_pre_auth_prompt());

    // Initial frame settles modal layout and initial focus on Action(0).
    let _ = render_frame(&mut host, &mut shell, 1280.0, 800.0, Vec::new());
    let _ = host.accesskit_adapter_mut().flush_pending();
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );

    // Forward Tab loop visits Action(1..=4) -> SafetyPromptMessageInput -> Action(0).
    let forward_expected = [
        (
            ChromeFocusTarget::SafetyPromptAction(1),
            AccessKitBridge::safety_prompt_action_node_id(1),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(2),
            AccessKitBridge::safety_prompt_action_node_id(2),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(3),
            AccessKitBridge::safety_prompt_action_node_id(3),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(4),
            AccessKitBridge::safety_prompt_action_node_id(4),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptMessageInput,
            AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
            true,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(0),
            AccessKitBridge::safety_prompt_action_node_id(0),
            false,
        ),
    ];

    for (expected_target, expected_node_id, expected_wants_kb) in forward_expected {
        let res = render_frame(
            &mut host,
            &mut shell,
            1280.0,
            800.0,
            vec![key_press(egui::Key::Tab, false)],
        );
        let _ = host.accesskit_adapter_mut().flush_pending();
        assert!(res.safety_prompt_visible);
        assert_eq!(shell.focus_state().active_target, expected_target);
        assert_eq!(
            host.egui_ctx().egui_wants_keyboard_input(),
            expected_wants_kb,
            "egui_wants_keyboard_input mismatch for {expected_target:?}"
        );
        let latest = sink
            .snapshot()
            .pop()
            .expect("AccessKit update emitted on Tab");
        assert_eq!(
            latest.focus, expected_node_id,
            "AccessKit focus mismatch for {expected_target:?}"
        );
    }

    // Backward Shift+Tab loop visits SafetyPromptMessageInput -> Action(4..=0).
    let backward_expected = [
        (
            ChromeFocusTarget::SafetyPromptMessageInput,
            AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
            true,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(4),
            AccessKitBridge::safety_prompt_action_node_id(4),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(3),
            AccessKitBridge::safety_prompt_action_node_id(3),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(2),
            AccessKitBridge::safety_prompt_action_node_id(2),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(1),
            AccessKitBridge::safety_prompt_action_node_id(1),
            false,
        ),
        (
            ChromeFocusTarget::SafetyPromptAction(0),
            AccessKitBridge::safety_prompt_action_node_id(0),
            false,
        ),
    ];

    for (expected_target, expected_node_id, expected_wants_kb) in backward_expected {
        let res = render_frame(
            &mut host,
            &mut shell,
            1280.0,
            800.0,
            vec![key_press(egui::Key::Tab, true)],
        );
        let _ = host.accesskit_adapter_mut().flush_pending();
        assert!(res.safety_prompt_visible);
        assert_eq!(shell.focus_state().active_target, expected_target);
        assert_eq!(
            host.egui_ctx().egui_wants_keyboard_input(),
            expected_wants_kb,
            "egui_wants_keyboard_input mismatch on Shift+Tab for {expected_target:?}"
        );
        let latest = sink
            .snapshot()
            .pop()
            .expect("AccessKit update emitted on Shift+Tab");
        assert_eq!(
            latest.focus, expected_node_id,
            "AccessKit focus mismatch on Shift+Tab for {expected_target:?}"
        );
    }
}

#[test]
fn typing_text_enter_space_and_arrows_in_message_input_never_dismisses_and_escape_works() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let (mut host, mut shell, _sink) = build_shell_with_sink(viewport);
    shell.open_safety_prompt(rich_pre_auth_prompt());

    // Frame 1: initial render, then Shift+Tab into SafetyPromptMessageInput.
    let _ = render_frame(&mut host, &mut shell, 1280.0, 800.0, Vec::new());
    let _ = render_frame(
        &mut host,
        &mut shell,
        1280.0,
        800.0,
        vec![key_press(egui::Key::Tab, true)],
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptMessageInput
    );

    // Type text + Space + Enter + Arrow keys while message input has focus.
    let res = render_frame(
        &mut host,
        &mut shell,
        1280.0,
        800.0,
        vec![
            egui::Event::Text("Hold".to_owned()),
            key_press(egui::Key::Space, false),
            egui::Event::Text(" on".to_owned()),
            key_press(egui::Key::Enter, false),
            key_press(egui::Key::ArrowLeft, false),
            key_press(egui::Key::ArrowRight, false),
            egui::Event::Text("please".to_owned()),
        ],
    );
    assert!(
        res.safety_prompt_visible,
        "Typing + Enter/Space/Arrows in message input must never dismiss modal"
    );
    assert!(
        res.actions.is_empty(),
        "No modal resolution/dismissal actions may be emitted while typing: {:?}",
        res.actions
    );
    assert!(shell.drain_shell_commands().is_empty());
    let draft = shell
        .active_safety_prompt()
        .expect("modal must remain active")
        .human_message_draft
        .clone();
    assert!(
        draft.contains("Hold") && draft.contains("please"),
        "expected typed draft in human_message_draft, got: {draft:?}"
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptMessageInput
    );

    // Escape from SafetyPromptMessageInput dismisses cleanly without approving.
    let esc_res = render_frame(
        &mut host,
        &mut shell,
        1280.0,
        800.0,
        vec![key_press(egui::Key::Escape, false)],
    );
    assert!(
        esc_res
            .actions
            .contains(&ChromeRenderAction::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
    assert!(shell.drain_shell_commands().is_empty());

    // Re-open and verify Escape from an action button also dismisses cleanly.
    shell.open_safety_prompt(rich_pre_auth_prompt());
    let _ = render_frame(&mut host, &mut shell, 1280.0, 800.0, Vec::new());
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );
    let esc_action_res = render_frame(
        &mut host,
        &mut shell,
        1280.0,
        800.0,
        vec![key_press(egui::Key::Escape, false)],
    );
    assert!(
        esc_action_res
            .actions
            .contains(&ChromeRenderAction::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
    assert!(shell.drain_shell_commands().is_empty());
}

#[test]
fn keyboard_enter_and_space_activate_pre_auth_with_message_and_unified_action() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    for (activate_key, tabs_after_input, expected_kind, expected_decision, note) in [
        (
            egui::Key::Enter,
            1usize,
            SafetyPromptActionKind::Deny,
            PreAuthDecisionCommand::Deny,
            "Deny via Enter with note",
        ),
        (
            egui::Key::Space,
            2usize,
            SafetyPromptActionKind::Approve,
            PreAuthDecisionCommand::AllowOnce,
            "AllowOnce via Space with note",
        ),
    ] {
        let (mut host, mut shell, _sink) = build_shell_with_sink(viewport);
        shell.open_safety_prompt(rich_pre_auth_prompt());

        // Render initial frame, Shift+Tab to message input, type note.
        let _ = render_frame(&mut host, &mut shell, 1280.0, 800.0, Vec::new());
        let _ = render_frame(
            &mut host,
            &mut shell,
            1280.0,
            800.0,
            vec![key_press(egui::Key::Tab, true)],
        );
        let _ = render_frame(
            &mut host,
            &mut shell,
            1280.0,
            800.0,
            vec![egui::Event::Text(note.to_owned())],
        );

        // Tab to target action button (1 Tab -> Action(0) Deny, 2 Tabs -> Action(1) AllowOnce).
        for _ in 0..tabs_after_input {
            let _ = render_frame(
                &mut host,
                &mut shell,
                1280.0,
                800.0,
                vec![key_press(egui::Key::Tab, false)],
            );
        }

        // Activate via Enter or Space.
        let res = render_frame(
            &mut host,
            &mut shell,
            1280.0,
            800.0,
            vec![key_press(activate_key, false)],
        );
        assert!(shell.active_safety_prompt().is_none());
        assert_eq!(
            res.actions,
            vec![ChromeRenderAction::ResolveSafetyPrompt {
                action: expected_kind,
                pre_auth: Some(expected_decision),
            }],
            "keyboard {activate_key:?} must emit unified ResolveSafetyPrompt with pre_auth: Some({expected_decision:?})"
        );
        assert_eq!(
            shell.drain_shell_commands(),
            vec![ShellActionCommand::PreAuthDecisionWithMessage(
                PreAuthDecisionWithMessage {
                    decision: expected_decision,
                    human_message: Some(note.to_owned()),
                }
            )],
            "keyboard {activate_key:?} must queue exactly one PreAuthDecisionWithMessage with drafted note"
        );
    }
}

#[test]
fn safety_prompt_modal_and_all_five_actions_fit_inside_viewport_at_200_percent_zoom() {
    for (label, width, height) in [
        ("desktop-1280x720", 1280_u32, 720_u32),
        ("desktop-1280x800", 1280_u32, 800_u32),
        ("phone-390x844", 390_u32, 844_u32),
    ] {
        let viewport = ViewportSize::new(width, height, 1.0);
        let (mut host, mut shell, _sink) = build_shell_with_sink(viewport);
        let mut settings = shell.settings().clone();
        settings.font_scale = 2.0;
        shell.update_settings(settings);
        shell.open_safety_prompt(rich_pre_auth_prompt());

        // Render three frames: frame 1 applies set_zoom_factor(2.0), frame 2 lays out at 200%
        // zoom, and frame 3 centers egui::Modal's Area with the settled 200% size.
        // Mirror egui-winit by supplying RawInput.screen_rect in logical points
        // (physical_px / pixels_per_point).
        let mut res = ChromeRenderResult::default();
        for _ in 0..3 {
            let ppp = host.egui_ctx().pixels_per_point();
            res = render_frame(
                &mut host,
                &mut shell,
                width as f32 / ppp,
                height as f32 / ppp,
                Vec::new(),
            );
        }
        assert!(res.safety_prompt_visible, "{label}: modal must be visible");

        let max_w = width as f32;
        let max_h = height as f32;
        let modal_bounds = res
            .chrome_bounds
            .get(&AccessKitBridge::SAFETY_PROMPT_NODE_ID)
            .unwrap_or_else(|| panic!("{label}: missing SAFETY_PROMPT_NODE_ID bounds"));
        assert!(
            modal_bounds.width > 0.0 && modal_bounds.height > 0.0,
            "{label}: modal bounds must be positive: {modal_bounds:?}"
        );
        assert!(
            modal_bounds.x >= -0.5
                && modal_bounds.y >= -0.5
                && modal_bounds.x + modal_bounds.width <= max_w + 0.5
                && modal_bounds.y + modal_bounds.height <= max_h + 0.5,
            "{label} @ 200% zoom: modal bounds {modal_bounds:?} overflow viewport {width}x{height}"
        );

        for action_idx in 0..5 {
            let node_id = AccessKitBridge::safety_prompt_action_node_id(action_idx);
            let btn_bounds = res
                .chrome_bounds
                .get(&node_id)
                .unwrap_or_else(|| panic!("{label}: missing action button {action_idx} bounds"));
            assert!(
                btn_bounds.width > 0.0 && btn_bounds.height > 0.0,
                "{label}: action button {action_idx} bounds must be positive: {btn_bounds:?}"
            );
            assert!(
                btn_bounds.x >= -0.5
                    && btn_bounds.y >= -0.5
                    && btn_bounds.x + btn_bounds.width <= max_w + 0.5
                    && btn_bounds.y + btn_bounds.height <= max_h + 0.5,
                "{label} @ 200% zoom: action button {action_idx} bounds {btn_bounds:?} overflow viewport {width}x{height}"
            );
        }
    }
}
