//! Integration tests covering bidirectional 1,000-character authorization messages,
//! per-tab Dual/Secondary Browser Context controls, responsive Desktop/Tablet/Phone
//! ergonomics, AccessKit node non-collision, and `gui-wgpu` headless egui rendering.

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, ControlMode, HandoffState,
    HumanAuthorizationDecision, InMemoryTabManager, MAX_AUTH_MESSAGE_CHARS, SecondaryTabContext,
    SelectiveCopyItem, TabContextMode, TabId, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    ChromeFocusTarget, DUAL_ISOLATED_BADGE_LABEL, HeadlessUiShell, InputEvent, InputOutcome,
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, ResponsiveLayout,
    SANDBOX_AND_HITL_INVARIANT_BADGE, SafeAreaInsets, SafetyPromptModel, ShellActionCommand,
    TabContextCommand, TabContextPanelModel, UNIFIED_SHARED_BADGE_LABEL, UiCommand,
};

fn sample_assessment() -> AuthorizationRiskAssessment {
    AuthorizationRiskAssessment {
        origin: "https://shop.example.com".to_owned(),
        action_kind: "checkout_submit".to_owned(),
        score: 82,
        level: ActionRiskLevel::High,
        source_trust: TrustLevel::UntrustedWebContent,
        reasons: vec!["Submitting checkout form with shipping address".to_owned()],
    }
}

fn new_shell_with_tab() -> (HeadlessUiShell, TabId) {
    let mut tabs = InMemoryTabManager::new("tab-context-test-session");
    let tab_id = tabs
        .create_tab("https://shop.example.com/checkout")
        .unwrap();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    (shell, tab_id)
}

#[test]
fn bidirectional_auth_message_input_and_all_five_decisions_work_in_shell() {
    let all_decisions = [
        (
            PreAuthDecisionCommand::AllowOnce,
            HumanAuthorizationDecision::AllowOnce,
        ),
        (
            PreAuthDecisionCommand::AllowTimes(3),
            HumanAuthorizationDecision::AllowTimes { remaining: 3 },
        ),
        (
            PreAuthDecisionCommand::AllowForSession,
            HumanAuthorizationDecision::AllowForSession {
                session_id: "sess-1".to_owned(),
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

    for (cmd, expected_core_decision) in all_decisions {
        let (mut shell, _) = new_shell_with_tab();
        let agent_msg = "Need to submit the shipping address to complete checkout.";
        let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
            &sample_assessment(),
            "Submit shipping form",
            None,
            3,
            Some(agent_msg),
        )
        .expect("valid agent message must construct prompt");
        shell.open_safety_prompt(prompt);

        assert_eq!(
            shell
                .active_safety_prompt()
                .and_then(|p| p.agent_message.as_deref()),
            Some(agent_msg)
        );

        let human_note = "Use express\u{0007}\u{202E} shipping only".to_owned();
        let expected_sanitized = "Use express shipping only";
        let update_outcome = shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
            message: human_note,
        });
        assert_eq!(
            update_outcome,
            InputOutcome::SafetyPromptMessageUpdated {
                char_count: expected_sanitized.chars().count(),
                remaining_chars: MAX_AUTH_MESSAGE_CHARS - expected_sanitized.chars().count(),
                valid: true,
            }
        );

        let resolved = shell
            .resolve_pre_auth_prompt_with_message(cmd, None)
            .expect("valid human message must resolve")
            .expect("prompt must be active");
        assert_eq!(
            resolved,
            PreAuthDecisionWithMessage {
                decision: cmd,
                human_message: Some(expected_sanitized.to_owned()),
            }
        );
        assert!(shell.active_safety_prompt().is_none());

        let queued = shell.drain_shell_commands();
        assert_eq!(
            queued,
            vec![ShellActionCommand::PreAuthDecisionWithMessage(resolved)]
        );

        let core_resp = cmd
            .to_human_authorization_response("sess-1", Some("Use express shipping only"))
            .expect("core response conversion must succeed");
        assert_eq!(core_resp.decision, expected_core_decision);
        assert_eq!(
            core_resp.human_message.as_deref(),
            Some("Use express shipping only")
        );
    }
}

#[test]
fn over_limit_human_auth_message_fails_closed_but_escape_still_dismisses() {
    let (mut shell, _) = new_shell_with_tab();
    let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
        &sample_assessment(),
        "Submit shipping form",
        None,
        3,
        Some("Agent explanation"),
    )
    .expect("valid agent message");
    shell.open_safety_prompt(prompt);

    // Exactly 1,000 characters is valid.
    let exact_limit = "a".repeat(MAX_AUTH_MESSAGE_CHARS);
    assert_eq!(
        shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
            message: exact_limit,
        }),
        InputOutcome::SafetyPromptMessageUpdated {
            char_count: MAX_AUTH_MESSAGE_CHARS,
            remaining_chars: 0,
            valid: true,
        }
    );

    // 1,001 characters is over limit and must fail closed on activation or resolution.
    let over_limit = "b".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    assert_eq!(
        shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
            message: over_limit,
        }),
        InputOutcome::SafetyPromptMessageUpdated {
            char_count: MAX_AUTH_MESSAGE_CHARS + 1,
            remaining_chars: 0,
            valid: false,
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Unhandled
    );
    assert!(shell.active_safety_prompt().is_some());
    assert!(
        shell
            .resolve_pre_auth_prompt_with_message(PreAuthDecisionCommand::AllowOnce, None)
            .is_err()
    );
    assert!(shell.active_safety_prompt().is_some());

    // Escape (DismissOverlay) always dismisses safely even while draft is over limit.
    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
}

#[test]
fn dual_tab_context_settings_selective_copy_and_mode_toggle_preserve_sandbox_invariants() {
    let (mut shell, tab_id) = new_shell_with_tab();

    // Default mode is DualIsolated and invariant badges are always enforced.
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );
    assert_eq!(
        shell.tab_context_panel().active_mode_badge(),
        DUAL_ISOLATED_BADGE_LABEL
    );
    assert!(shell.tab_context_panel().is_terminal_sandbox_enforced());
    assert!(shell.tab_context_panel().is_hitl_terminal_gate_enforced());
    assert_eq!(
        shell.tab_context_panel().sandbox_invariant_badge(),
        SANDBOX_AND_HITL_INVARIANT_BADGE
    );

    // Shortcut Ctrl+Shift+C opens the Dual Tab Context panel and focuses it.
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Shift+C".to_owned(),
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabContextPanel,
        }
    );
    assert!(shell.is_tab_context_panel_open());

    // Inspect, set, update, and remove per-tab agent settings.
    assert!(
        shell
            .tab_context_panel_mut()
            .apply_set_agent_setting("   ", "bad")
            .is_err()
    );
    assert!(shell.tab_context_panel().last_error.is_some());

    let set_cmd = shell
        .tab_context_panel_mut()
        .apply_set_agent_setting("agent.timezone", "UTC")
        .expect("valid setting must succeed");
    assert_eq!(
        set_cmd,
        TabContextCommand::SetAgentSetting {
            tab_id,
            key: "agent.timezone".to_owned(),
            value: "UTC".to_owned(),
        }
    );
    let inspected = shell
        .tab_context_panel()
        .inspect_agent_settings()
        .expect("human inspection must succeed");
    assert_eq!(
        inspected.get("agent.timezone").map(String::as_str),
        Some("UTC")
    );

    let rm_cmd = shell
        .tab_context_panel_mut()
        .apply_remove_agent_setting("agent.timezone")
        .expect("remove setting must succeed");
    assert_eq!(
        rm_cmd,
        TabContextCommand::RemoveAgentSetting {
            tab_id,
            key: "agent.timezone".to_owned(),
        }
    );
    assert!(
        shell
            .tab_context_panel()
            .inspect_agent_settings()
            .expect("inspect after remove")
            .is_empty()
    );

    // Selective copy for all 4 SelectiveCopyItem variants from Human -> Agent.
    let items = [
        SelectiveCopyItem::Setting {
            key: "theme".to_owned(),
            value: "dark".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "shop.example.com".to_owned(),
            name: "locale".to_owned(),
            partition_id: "p-shop".to_owned(),
        },
        SelectiveCopyItem::OAuthHandleRef {
            provider_id: "github".to_owned(),
            handle_id: "gh-handle-1".to_owned(),
            scopes: vec!["read:user".to_owned()],
        },
        SelectiveCopyItem::StorageEntry {
            origin: "https://shop.example.com".to_owned(),
            key: "cart_id".to_owned(),
            value: "c-42".to_owned(),
        },
    ];

    for item in items {
        let (record, cmd) = shell
            .tab_context_panel_mut()
            .apply_selective_copy(item.clone())
            .expect("selective copy item must succeed");
        assert_eq!(record.tab_id, tab_id);
        assert_eq!(
            cmd,
            TabContextCommand::SelectiveCopyFromHuman { tab_id, item }
        );
    }

    let summary = shell
        .tab_context_panel()
        .accessibility_summary(shell.is_tab_context_panel_open());
    assert_eq!(summary.agent_settings_count, 1);
    assert_eq!(summary.copy_audit_count, 4);

    // Opting into UnifiedShared requires a non-empty risk acknowledgment string.
    assert!(
        shell
            .tab_context_panel_mut()
            .apply_opt_in_unified_shared("   ")
            .is_err()
    );
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );

    let ack_note = "I understand Unified Shared shares browser state with the agent";
    let (ack, opt_in_cmd) = shell
        .tab_context_panel_mut()
        .apply_opt_in_unified_shared(ack_note)
        .expect("explicit risk ack must allow UnifiedShared");
    assert_eq!(ack.acknowledgment_note, ack_note);
    assert_eq!(
        opt_in_cmd,
        TabContextCommand::OptInUnifiedShared {
            tab_id,
            risk_acknowledgment: ack_note.to_owned(),
        }
    );
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::UnifiedShared
    );
    assert_eq!(
        shell.tab_context_panel().active_mode_badge(),
        UNIFIED_SHARED_BADGE_LABEL
    );

    // Un-bypassable invariant holds even in UnifiedShared mode.
    assert!(shell.tab_context_panel().is_terminal_sandbox_enforced());
    assert!(shell.tab_context_panel().is_hitl_terminal_gate_enforced());
    let unified_summary = shell.tab_context_panel().accessibility_summary(true);
    assert!(unified_summary.terminal_sandbox_enforced);
    assert!(unified_summary.hitl_terminal_gate_enforced);
    assert_eq!(
        unified_summary.sandbox_invariant_badge,
        SANDBOX_AND_HITL_INVARIANT_BADGE
    );

    // Restore back to DualIsolated.
    let restore_cmd = shell
        .tab_context_panel_mut()
        .apply_restore_dual_isolated()
        .expect("restore DualIsolated must succeed");
    assert_eq!(
        restore_cmd,
        TabContextCommand::RestoreDualIsolated { tab_id }
    );
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );

    // Escape closes the panel.
    assert!(matches!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::FocusChanged { .. }
    ));
    assert!(!shell.is_tab_context_panel_open());
}

#[test]
fn tab_context_panel_responsive_layout_enforces_24px_targets_across_devices_and_orientations() {
    let viewports = [
        // Desktop Landscape & Portrait
        (ViewportSize::new(1440, 900, 1.0), SafeAreaInsets::default()),
        (
            ViewportSize::new(1080, 1440, 1.0),
            SafeAreaInsets::default(),
        ),
        // Tablet Landscape & Portrait
        (
            ViewportSize::new(1024, 768, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
        ),
        (
            ViewportSize::new(768, 1024, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
        ),
        // Phone Portrait & Landscape
        (
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        ),
        (
            ViewportSize::new(844, 390, 3.0),
            SafeAreaInsets {
                top: 0,
                bottom: 21,
                left: 47,
                right: 47,
            },
        ),
    ];

    let mut panel = TabContextPanelModel::default();
    panel.sync_context(SecondaryTabContext::new(TabId(1)));

    for (viewport, insets) in viewports {
        let layout = ResponsiveLayout::from_viewport(viewport, insets);
        let panel_layout = panel.compute_layout(&layout);
        let safe = layout.safe_area_rect;

        assert!(
            panel_layout.panel_rect.x >= safe.x
                && panel_layout.panel_rect.y >= safe.y
                && panel_layout.panel_rect.right() <= safe.right()
                && panel_layout.panel_rect.bottom() <= safe.bottom(),
            "panel_rect {:?} must fit inside safe_area_rect {:?} for viewport {:?}",
            panel_layout.panel_rect,
            safe,
            viewport
        );

        for rect in [
            panel_layout.sandbox_badge_rect,
            panel_layout.mode_toggle_rect,
            panel_layout.setting_submit_rect,
            panel_layout.copy_submit_rect,
        ] {
            assert!(
                rect.width >= 24 && rect.height >= 24,
                "interactive control {:?} must be >= 24px for viewport {:?}",
                rect,
                viewport
            );
            assert!(
                rect.x >= panel_layout.panel_rect.x
                    && rect.y >= panel_layout.panel_rect.y
                    && rect.right() <= panel_layout.panel_rect.right()
                    && rect.bottom() <= panel_layout.panel_rect.bottom(),
                "control {:?} must fit inside panel_rect {:?} for viewport {:?}",
                rect,
                panel_layout.panel_rect,
                viewport
            );
        }
    }
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_tree_exposes_auth_messages_and_tab_context_without_node_id_collisions() {
    use std::collections::HashSet;

    use browser_ui::AccessKitBridge;

    let (mut shell, _) = new_shell_with_tab();
    let mut prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
        &sample_assessment(),
        "Submit shipping form",
        None,
        3,
        Some("Agent requests approval to submit form."),
    )
    .expect("valid agent message");
    prompt
        .set_human_message_draft("Approved for this checkout only.")
        .expect("valid human draft");
    shell.open_safety_prompt(prompt);
    shell.open_tab_context_panel();

    let snapshot = shell.accessibility_snapshot();
    assert!(snapshot.tab_context.is_some());

    let update = AccessKitBridge::build_tree_update(&snapshot);

    // Every emitted NodeId must be unique (zero collisions).
    let mut seen_ids = HashSet::new();
    for (node_id, _) in &update.nodes {
        assert!(
            seen_ids.insert(*node_id),
            "duplicate AccessKit NodeId detected: {:?}",
            node_id
        );
    }

    // Verify dedicated nodes 19..=23 are present with expected labels.
    let find_node = |raw_id: u64| {
        update
            .nodes
            .iter()
            .find(|(id, _)| id.0 == raw_id)
            .map(|(_, node)| node)
    };

    assert!(find_node(19).is_some(), "TabContextPanel node (19) missing");
    let agent_msg_node = find_node(20).expect("SafetyPromptAgentMessage node (20) missing");
    assert_eq!(
        agent_msg_node.value(),
        Some("Agent requests approval to submit form.")
    );
    let human_msg_node = find_node(21).expect("SafetyPromptHumanMessage node (21) missing");
    assert_eq!(
        human_msg_node.value(),
        Some("Approved for this checkout only.")
    );
    let mode_badge_node = find_node(22).expect("TabContextModeBadge node (22) missing");
    assert_eq!(mode_badge_node.value(), Some(DUAL_ISOLATED_BADGE_LABEL));
    let sandbox_badge_node = find_node(23).expect("TabContextSandboxBadge node (23) missing");
    assert_eq!(
        sandbox_badge_node.value(),
        Some(SANDBOX_AND_HITL_INVARIANT_BADGE)
    );
}

#[cfg(feature = "gui-wgpu")]
#[test]
fn wgpu_host_egui_chrome_renders_auth_messages_and_dual_tab_context_panel_headlessly() {
    use browser_ui::{ChromeDrawerInputState, SurfaceAttachmentState, render_desktop_chrome};

    let (mut shell, _) = new_shell_with_tab();
    let mut prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
        &sample_assessment(),
        "Submit shipping form",
        None,
        3,
        Some("Agent wants to submit the order."),
    )
    .expect("valid agent message");
    prompt
        .set_human_message_draft("Confirm total is under $50.")
        .expect("valid draft");
    shell.open_safety_prompt(prompt);
    shell.open_tab_context_panel();

    let mut drawer_inputs = ChromeDrawerInputState::default();
    let ctx = egui::Context::default();
    let mut render_result = None;
    let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
        render_result = Some(render_desktop_chrome(
            ctx,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_inputs,
        ));
    });
    output.textures_delta.clear();

    let result = render_result.expect("render_desktop_chrome must run");
    assert!(result.safety_prompt_visible);
    assert!(result.right_drawer_visible);
}
