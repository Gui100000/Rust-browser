#![forbid(unsafe_code)]

//! Black-box adversarial UX, WCAG 2.2 accessibility, responsive ergonomics, and
//! deterministic Unicode fuzzing integration test suite for PR #166 (`bc4a1bec`).

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, ControlMode, DeviceFormFactor, GrantDuration,
    HandoffState, HumanAuthorizationDecision, InMemoryTabManager, MAX_AUTH_MESSAGE_CHARS,
    SecondaryTabContext, SelectiveCopyItem, TabContextMode, TabId, TabManager, TrustLevel,
    ViewportSize, sanitize_auth_message,
};
use browser_ui::{
    ArrowDirection, BrowserDrawerKind, ChromeFocusTarget, DUAL_ISOLATED_BADGE_LABEL,
    HITL_TERMINAL_GATE_INVARIANT_LABEL, HeadlessUiShell, InputEvent, InputOutcome, LivePoliteness,
    PointerButton, PreAuthDecisionCommand, PreAuthDecisionWithMessage, Rect, ResponsiveLayout,
    SANDBOX_AND_HITL_INVARIANT_BADGE, SafeAreaInsets, SafetyPromptActionKind, SafetyPromptModel,
    ShellActionCommand, SwipeDirection, TERMINAL_SANDBOX_INVARIANT_LABEL, TabContextCommand,
    TabContextPanelModel, UNIFIED_SHARED_BADGE_LABEL, UiCommand, UiShell, VIEWPORT_NODE_ID_BASE,
    ViewportOrientation,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn sample_assessment() -> AuthorizationRiskAssessment {
    AuthorizationRiskAssessment {
        origin: "https://vault.example.org".to_owned(),
        action_kind: "payment.confirm".to_owned(),
        score: 88,
        level: ActionRiskLevel::High,
        source_trust: TrustLevel::UntrustedWebContent,
        reasons: vec!["untrusted_dom_trigger".to_owned()],
    }
}

fn pre_auth_prompt(allow_times: u32, agent_msg: Option<&str>) -> SafetyPromptModel {
    SafetyPromptModel::from_pre_authorization_with_agent_message(
        &sample_assessment(),
        "Confirm transfer",
        Some("dom:form#pay".to_owned()),
        allow_times,
        agent_msg,
    )
    .expect("valid pre-auth prompt")
}

fn new_shell_with_two_tabs() -> (HeadlessUiShell, TabId, TabId) {
    let mut tabs = InMemoryTabManager::new("adv-tab-context-session");
    let tab_a = tabs
        .create_tab("https://vault.example.org/account")
        .unwrap();
    let tab_b = tabs
        .create_child_tab(tab_a, "https://docs.example.org/spec")
        .unwrap();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    (shell, tab_a, tab_b)
}

fn is_forbidden_auth_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{00AD}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
        )
}

const fn insets(top: u32, bottom: u32, left: u32, right: u32) -> SafeAreaInsets {
    SafeAreaInsets {
        top,
        bottom,
        left,
        right,
    }
}

fn rect_fits(inner: Rect, outer: Rect) -> bool {
    inner.x >= outer.x
        && inner.y >= outer.y
        && inner.right() <= outer.right()
        && inner.bottom() <= outer.bottom()
}

// 1. Dual/Secondary Tab Context Controls, Risk-Ack Gate & Selective Copy Routing

#[test]
fn tab_context_defaults_dual_isolated_enforces_risk_ack_and_isolates_per_tab() {
    let mut empty = TabContextPanelModel::default();
    assert_eq!(empty.active_mode(), TabContextMode::DualIsolated);
    assert_eq!(empty.active_mode_badge(), DUAL_ISOLATED_BADGE_LABEL);
    assert!(empty.is_terminal_sandbox_enforced() && empty.is_hitl_terminal_gate_enforced());
    assert_eq!(
        empty.sandbox_invariant_badge(),
        SANDBOX_AND_HITL_INVARIANT_BADGE
    );
    assert!(
        empty.inspect_agent_settings().is_err()
            && empty.apply_set_agent_setting("k", "v").is_err()
            && empty.apply_remove_agent_setting("k").is_err()
            && empty.apply_opt_in_unified_shared("explicit ack").is_err()
            && empty.apply_restore_dual_isolated().is_err()
            && empty
                .apply_selective_copy(SelectiveCopyItem::Setting {
                    key: "k".to_owned(),
                    value: "v".to_owned(),
                })
                .is_err()
    );

    let (mut shell, tab_a, tab_b) = new_shell_with_two_tabs();
    shell.sync_tab_context(SecondaryTabContext::new(tab_a));
    shell.sync_tab_context(SecondaryTabContext::new(tab_b));
    shell.tab_context_panel_mut().set_active_tab(Some(tab_a));

    for invalid_ack in ["", " ", "   \t\r\n  ", "\u{0009}\u{000A}\u{000D}"] {
        let p = shell.tab_context_panel_mut();
        assert!(p.apply_opt_in_unified_shared(invalid_ack).is_err());
        assert_eq!(p.active_mode(), TabContextMode::DualIsolated);
        assert!(p.last_error.is_some());
        assert!(shell.drain_shell_commands().is_empty());
    }

    let ack_text = "I acknowledge Unified Shared risk for tab A";
    shell.tab_context_panel_mut().risk_ack_draft = ack_text.to_owned();
    let (ack, opt_in_cmd) = shell
        .tab_context_panel_mut()
        .apply_opt_in_unified_shared(ack_text)
        .expect("explicit risk ack must succeed");
    assert_eq!(ack.acknowledgment_note, ack_text);
    assert_eq!(
        opt_in_cmd,
        TabContextCommand::OptInUnifiedShared {
            tab_id: tab_a,
            risk_acknowledgment: ack_text.to_owned(),
        }
    );
    shell.push_tab_context_command(opt_in_cmd.clone());

    let p = shell.tab_context_panel();
    assert_eq!(p.active_mode(), TabContextMode::UnifiedShared);
    assert_eq!(p.active_mode_badge(), UNIFIED_SHARED_BADGE_LABEL);
    assert!(p.last_error.is_none());
    assert!(p.is_terminal_sandbox_enforced() && p.is_hitl_terminal_gate_enforced());
    assert!(TERMINAL_SANDBOX_INVARIANT_LABEL.contains("Strictly Enforced"));
    assert!(HITL_TERMINAL_GATE_INVARIANT_LABEL.contains("Strictly Enforced"));

    // Tab B remains strictly DualIsolated; restoring Tab A clears risk_ack_draft.
    shell.tab_context_panel_mut().set_active_tab(Some(tab_b));
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );
    shell.tab_context_panel_mut().set_active_tab(Some(tab_a));
    let restore_cmd = shell
        .tab_context_panel_mut()
        .apply_restore_dual_isolated()
        .unwrap();
    assert_eq!(
        restore_cmd,
        TabContextCommand::RestoreDualIsolated { tab_id: tab_a }
    );
    shell.push_tab_context_command(restore_cmd.clone());
    assert_eq!(
        shell.tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );
    assert!(shell.tab_context_panel().risk_ack_draft.is_empty());
    assert_eq!(
        shell.drain_shell_commands(),
        vec![
            ShellActionCommand::TabContext(opt_in_cmd),
            ShellActionCommand::TabContext(restore_cmd),
        ]
    );
}

#[test]
fn selective_copy_human_to_agent_validates_redacts_and_routes_commands_fifo() {
    let (mut shell, tab_a, _) = new_shell_with_two_tabs();
    shell.tab_context_panel_mut().set_active_tab(Some(tab_a));

    let invalid = [
        SelectiveCopyItem::Setting {
            key: "   ".to_owned(),
            value: "v".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: " ".to_owned(),
            name: "sid".to_owned(),
            partition_id: "p1".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "vault.example.org".to_owned(),
            name: String::new(),
            partition_id: "p1".to_owned(),
        },
        SelectiveCopyItem::OAuthHandleRef {
            provider_id: String::new(),
            handle_id: "h1".to_owned(),
            scopes: vec!["read".to_owned()],
        },
        SelectiveCopyItem::StorageEntry {
            origin: "   ".to_owned(),
            key: "token".to_owned(),
            value: "secret".to_owned(),
        },
    ];
    for bad in invalid {
        let p = shell.tab_context_panel_mut();
        assert!(p.apply_selective_copy(bad).is_err() && p.last_error.is_some());
    }
    assert_eq!(
        shell
            .tab_context_panel()
            .accessibility_summary(false)
            .copy_audit_count,
        0
    );

    let secret_handle = "opaque-oauth-handle-secret-777";
    let secret_storage = "eyJhbGciOiJIUzI1NiJ9.SECRET_PAYLOAD";
    let valid = [
        SelectiveCopyItem::Setting {
            key: "agent.api_hint".to_owned(),
            value: "Bearer sk-live-secret-999".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "vault.example.org".to_owned(),
            name: "session_pref".to_owned(),
            partition_id: "part-vault".to_owned(),
        },
        SelectiveCopyItem::OAuthHandleRef {
            provider_id: "oidc-corp".to_owned(),
            handle_id: secret_handle.to_owned(),
            scopes: vec!["profile".to_owned(), "email".to_owned()],
        },
        SelectiveCopyItem::StorageEntry {
            origin: "https://vault.example.org".to_owned(),
            key: "auth_state".to_owned(),
            value: secret_storage.to_owned(),
        },
    ];

    let mut expected = Vec::new();
    for item in valid {
        let (rec, cmd) = shell
            .tab_context_panel_mut()
            .apply_selective_copy(item.clone())
            .unwrap();
        assert_eq!(rec.tab_id, tab_a);
        assert!(
            !rec.redacted_summary.contains(secret_handle)
                && !rec.redacted_summary.contains(secret_storage)
        );
        assert_eq!(
            cmd,
            TabContextCommand::SelectiveCopyFromHuman {
                tab_id: tab_a,
                item
            }
        );
        shell.push_tab_context_command(cmd.clone());
        expected.push(ShellActionCommand::TabContext(cmd));
    }

    assert_eq!(shell.drain_shell_commands(), expected);
    let summary = shell.tab_context_panel().accessibility_summary(true);
    assert_eq!(
        (summary.copy_audit_count, summary.agent_settings_count),
        (4, 1)
    );
    assert!(summary.terminal_sandbox_enforced && summary.hitl_terminal_gate_enforced);
}

#[test]
fn tab_context_panel_shortcuts_drawer_exclusivity_and_modal_blocking() {
    let (mut shell, _, _) = new_shell_with_two_tabs();
    shell.open_drawer(BrowserDrawerKind::Bookmarks);
    let toggle = InputEvent::KeyboardShortcut {
        combo: "Ctrl+Shift+C".to_owned(),
    };
    assert_eq!(
        shell.handle_input_command(toggle.clone()),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabContextPanel,
        }
    );
    assert!(shell.is_tab_context_panel_open() && shell.active_drawer().is_none());

    shell.open_safety_prompt(pre_auth_prompt(2, None));
    assert_eq!(shell.handle_input_command(toggle), InputOutcome::Unhandled);

    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none() && shell.is_tab_context_panel_open());
    assert!(matches!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::FocusChanged { .. }
    ));
    assert!(!shell.is_tab_context_panel_open());
}

// 2. Bidirectional 1,000-Char Auth Messages & Deterministic Unicode Fuzzing

#[test]
fn safety_prompt_all_five_pre_auth_decisions_across_keyboard_pointer_and_direct_resolution() {
    let sid = "sess-adv";
    use {
        GrantDuration as Gd, HumanAuthorizationDecision as Had, PreAuthDecisionCommand as Pad,
        SafetyPromptActionKind as Kind,
    };
    let cases = [
        (0usize, Kind::Deny, Pad::Deny, None, Had::Deny),
        (
            1,
            Kind::Approve,
            Pad::AllowOnce,
            Some(Gd::AllowOnce),
            Had::AllowOnce,
        ),
        (
            2,
            Kind::Approve,
            Pad::AllowTimes(4),
            Some(Gd::AllowTimes { remaining: 4 }),
            Had::AllowTimes { remaining: 4 },
        ),
        (
            3,
            Kind::Approve,
            Pad::AllowForSession,
            Some(Gd::AllowForSession {
                session_id: sid.to_owned(),
            }),
            Had::AllowForSession {
                session_id: sid.to_owned(),
            },
        ),
        (
            4,
            Kind::Approve,
            Pad::AllowPermanently,
            Some(Gd::AllowPermanently),
            Had::AllowPermanently,
        ),
    ];

    for (idx, kind, cmd, grant, core_decision) in cases {
        let (mut shell, _, _) = new_shell_with_two_tabs();
        let prompt = pre_auth_prompt(4, Some("Agent\u{202E} explains\u{0000} fallback"));
        assert_eq!(
            prompt.agent_message.as_deref(),
            Some("Agent explains fallback")
        );
        shell.open_safety_prompt(prompt);

        let clean = format!("Note #{idx} verified");
        let ev = InputEvent::SetSafetyPromptHumanMessage {
            message: format!("Note #{idx}\u{0007}\u{200B}\u{2066} verified"),
        };
        assert_eq!(
            shell.handle_input_command(ev),
            InputOutcome::SafetyPromptMessageUpdated {
                char_count: clean.chars().count(),
                remaining_chars: MAX_AUTH_MESSAGE_CHARS - clean.chars().count(),
                valid: true,
            }
        );

        for _ in 0..idx {
            let arrow = InputEvent::ArrowMove {
                direction: ArrowDirection::Right,
            };
            assert!(matches!(
                shell.handle_input_command(arrow),
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::SafetyPromptAction(_),
                }
            ));
        }
        assert_eq!(
            shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt { action: kind })
        );
        let payload = PreAuthDecisionWithMessage {
            decision: cmd,
            human_message: Some(clean.clone()),
        };
        assert_eq!(
            shell.drain_shell_commands(),
            vec![ShellActionCommand::PreAuthDecisionWithMessage(
                payload.clone()
            )]
        );
        assert_eq!(payload.to_grant_duration(sid), grant);
        let resp = payload.to_human_authorization_response(sid).unwrap();
        assert_eq!(
            (resp.decision, resp.human_message.as_deref()),
            (core_decision, Some(clean.as_str()))
        );

        // Pointer click hit-testing on action_rects[idx].
        let p2 = pre_auth_prompt(4, Some("Agent context"));
        let rect = p2.compute_layout(&shell.layout()).action_rects[idx];
        shell.open_safety_prompt(p2);
        shell.set_safety_prompt_human_message("Pointer ok").unwrap();
        let click = InputEvent::PointerClick {
            x: rect.x as f32 + (rect.width as f32 / 2.0),
            y: rect.y as f32 + (rect.height as f32 / 2.0),
            button: PointerButton::Primary,
        };
        assert_eq!(
            shell.handle_input_command(click),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt { action: kind })
        );
        assert_eq!(
            shell.drain_shell_commands(),
            vec![ShellActionCommand::PreAuthDecisionWithMessage(
                PreAuthDecisionWithMessage {
                    decision: cmd,
                    human_message: Some("Pointer ok".to_owned()),
                }
            )]
        );
    }

    assert_eq!(
        PreAuthDecisionCommand::AllowTimes(0).to_grant_duration("s"),
        Some(GrantDuration::AllowTimes { remaining: 1 })
    );
    assert!(
        PreAuthDecisionCommand::AllowForSession
            .to_human_authorization_response("", Some("ok"))
            .is_err()
    );
}

#[test]
fn multibyte_utf8_cjk_emoji_exact_1000_char_boundaries_and_control_char_sanitization() {
    let samples = [('A', 1usize), ('Ж', 2), ('漢', 3), ('🦀', 4)];
    let inv = "\u{0000}\u{0007}\u{001B}\u{007F}\u{0085}\u{009F}\u{061C}\u{200E}\u{200F}\u{202A}\u{202E}\u{2066}\u{2069}\u{00AD}\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}";

    for (ch, utf8_bytes) in samples {
        assert_eq!(ch.len_utf8(), utf8_bytes);
        let exact: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS).collect();
        let over: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS + 1).collect();
        assert_eq!(exact.len(), MAX_AUTH_MESSAGE_CHARS * utf8_bytes);

        let mut prompt = pre_auth_prompt(2, Some(&exact));
        assert_eq!(prompt.agent_message.as_deref(), Some(exact.as_str()));
        assert!(
            SafetyPromptModel::from_pre_authorization_with_agent_message(
                &sample_assessment(),
                "Boundary",
                None,
                2,
                Some(&over),
            )
            .is_err()
        );

        assert_eq!(prompt.set_human_message_draft(&exact).unwrap(), 0);
        assert_eq!(prompt.human_message_char_count(), MAX_AUTH_MESSAGE_CHARS);
        assert!(!prompt.is_human_message_over_limit());
        assert_eq!(
            prompt.human_message_counter_label(),
            "0 / 1000 chars remaining"
        );
        assert!(prompt.set_human_message_draft(&over).is_err());
        assert_eq!(prompt.human_message_draft, exact);

        prompt.update_human_message_draft_unvalidated(format!("{inv}{exact}{inv}"));
        let validated = prompt.validated_human_message().unwrap().unwrap();
        assert_eq!(validated, exact);
        assert!(!validated.chars().any(is_forbidden_auth_char));

        prompt.update_human_message_draft_unvalidated(format!("{inv}{over}{inv}"));
        assert!(prompt.is_human_message_over_limit() && prompt.validated_human_message().is_err());
        assert_eq!(
            prompt.human_message_counter_label(),
            "Over limit by 1 chars (1001 / 1000 max)"
        );

        prompt.update_human_message_draft_unvalidated(inv);
        assert_eq!(prompt.human_message_char_count(), 0);
        assert_eq!(prompt.validated_human_message().unwrap(), None);
    }

    let (mut shell, _, _) = new_shell_with_two_tabs();
    let prompt = pre_auth_prompt(2, None);
    let btn0 = prompt.compute_layout(&shell.layout()).action_rects[0];
    shell.open_safety_prompt(prompt);
    let _ = shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
        message: "🦀".repeat(MAX_AUTH_MESSAGE_CHARS + 5),
    });
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: btn0.x as f32 + 4.0,
            y: btn0.y as f32 + 4.0,
            button: PointerButton::Primary,
        }),
        InputOutcome::Unhandled
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Down,
            distance_px: 120.0,
        }),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
}

#[test]
fn deterministic_unicode_fuzzer_auth_message_sanitization_and_bounds() {
    let alphabet: &[char] = &[
        'a', 'Z', '0', ' ', '.', '/', 'é', 'Ω', 'Ж', '漢', '語', '🦀', '🔒', 'א', 'ع', '\u{0301}',
        '\u{0000}', '\u{0007}', '\u{000A}', '\u{000D}', '\u{001B}', '\u{001F}', '\u{007F}',
        '\u{0080}', '\u{0085}', '\u{009B}', '\u{009F}', '\u{061C}', '\u{200E}', '\u{200F}',
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}',
        '\u{FEFF}',
    ];

    let mut rng = SplitMix64::new(0x5EED_A074_0166_CAFE);
    let mut prompt = pre_auth_prompt(3, None);

    for iter in 0..240 {
        let len = match iter % 6 {
            0 => 0,
            1 => rng.next_usize(32),
            2 => 995 + rng.next_usize(20),
            3 => 1_000 + rng.next_usize(120),
            _ => rng.next_usize(1_400),
        };
        let raw: String = (0..len)
            .map(|_| alphabet[rng.next_usize(alphabet.len())])
            .collect();

        prompt.update_human_message_draft_unvalidated(&raw);
        let expected: String = raw
            .chars()
            .filter(|ch| !is_forbidden_auth_char(*ch))
            .collect();
        let count = expected.chars().count();

        assert_eq!(prompt.human_message_char_count(), count);
        assert_eq!(
            prompt.is_human_message_over_limit(),
            count > MAX_AUTH_MESSAGE_CHARS
        );
        assert_eq!(
            prompt.human_message_remaining_chars(),
            MAX_AUTH_MESSAGE_CHARS.saturating_sub(count)
        );

        let (core_res, ui_res, agent_res) = (
            sanitize_auth_message(&raw),
            prompt.validated_human_message(),
            prompt.set_agent_message(Some(&raw)),
        );
        if count > MAX_AUTH_MESSAGE_CHARS {
            assert!(core_res.is_err() && ui_res.is_err() && agent_res.is_err());
            assert!(
                prompt
                    .human_message_counter_label()
                    .starts_with("Over limit")
            );
        } else {
            let core_clean = core_res.unwrap();
            assert_eq!(core_clean, expected);
            assert!(!core_clean.chars().any(is_forbidden_auth_char));
            let expected_opt = (!expected.is_empty()).then_some(expected);
            assert_eq!(ui_res.unwrap(), expected_opt);
            agent_res.unwrap();
            assert_eq!(prompt.agent_message, expected_opt);
        }
    }
}

// 3. Accessibility & AccessKit NodeId Collision-Free Partitioning

#[test]
fn portable_accessibility_snapshot_and_trap_free_focus_transitions() {
    const {
        assert!(VIEWPORT_NODE_ID_BASE > 1_000_000);
    }

    let (mut shell, tab_a, _) = new_shell_with_two_tabs();
    shell.sync_tab_context(SecondaryTabContext::new(tab_a));
    shell.set_focus(ChromeFocusTarget::UrlBar);

    shell.open_tab_context_panel();
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabContextPanel
    );
    let ctx = shell
        .accessibility_snapshot()
        .tab_context
        .expect("tab_context");
    assert!(
        ctx.panel_open
            && ctx.mode == TabContextMode::DualIsolated
            && ctx.terminal_sandbox_enforced
            && ctx.hitl_terminal_gate_enforced
    );

    let mut prompt = pre_auth_prompt(3, Some("Agent asks to confirm payment."));
    prompt.set_human_message_draft("Only if <= $25").unwrap();
    shell.open_safety_prompt(prompt);

    assert_eq!(
        shell
            .accessibility_snapshot()
            .latest_announcement
            .politeness,
        LivePoliteness::Assertive
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );

    for expected in [
        ChromeFocusTarget::SafetyPromptAction(1),
        ChromeFocusTarget::SafetyPromptAction(2),
        ChromeFocusTarget::SafetyPromptAction(3),
        ChromeFocusTarget::SafetyPromptAction(4),
        ChromeFocusTarget::SafetyPromptMessageInput,
        ChromeFocusTarget::SafetyPromptAction(0),
    ] {
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged { target: expected }
        );
    }
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusPrevious),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptMessageInput,
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusPrevious),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptAction(4),
        }
    );

    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(matches!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::FocusChanged { .. }
    ));
    assert!(!shell.is_tab_context_panel_open());

    for _ in 0..8 {
        assert!(matches!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged { .. }
        ));
    }
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_node_id_partitioning_zero_collisions_roles_labels_and_focus_integrity() {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use browser_ui::{
        AccessKitBridge, ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportNodeRole,
    };

    let (mut shell, tab_a, _) = new_shell_with_two_tabs();
    shell.sync_tab_context(SecondaryTabContext::new(tab_a));

    let local_ids = [
        0_u64, 1, 9, 10, 14, 18, 19, 20, 21, 22, 23, 1_000, 1_004, 1_000_000, 1_000_001,
    ];
    let vp_nodes: BTreeMap<_, _> = local_ids
        .iter()
        .map(|&id| {
            (
                id,
                ViewportAccessibilityNode::new(id, ViewportNodeRole::Button, format!("VP {id}")),
            )
        })
        .collect();
    shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
        url: "https://vault.example.org/account".to_owned(),
        title: "Vault Account".to_owned(),
        root_ids: local_ids.to_vec(),
        nodes: vp_nodes,
        focus_order: local_ids.to_vec(),
        ..ViewportAccessibilitySubtree::default()
    });

    let mut prompt = pre_auth_prompt(5, Some("Agent message: verify recipient"));
    prompt.set_human_message_draft("Human reply").unwrap();
    shell.open_safety_prompt(prompt);
    shell.open_tab_context_panel();

    // Dedicated nodes 19..=23 roles, labels, and values.
    type Ak = AccessKitBridge;
    let ids = [
        Ak::TAB_CONTEXT_PANEL_NODE_ID,
        Ak::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
        Ak::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
        Ak::TAB_CONTEXT_MODE_BADGE_NODE_ID,
        Ak::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
    ];
    for expected_badge in [DUAL_ISOLATED_BADGE_LABEL, UNIFIED_SHARED_BADGE_LABEL] {
        let update = Ak::build_tree_update(&shell.accessibility_snapshot());
        let mut by_id = HashMap::new();
        for (id, node) in &update.nodes {
            assert!(by_id.insert(*id, node).is_none(), "collision: {id:?}");
        }
        assert!(by_id.contains_key(&update.focus));
        assert_eq!(ids.map(|n| n.0), [19, 20, 21, 22, 23]);
        let [panel, agent, human, mode, sandbox] = ids.map(|id| by_id[&id]);
        assert_eq!(panel.role(), accesskit::Role::Region);
        assert_eq!(panel.label(), Some("Dual Tab Context Controls"));
        assert_eq!(agent.role(), accesskit::Role::Label);
        assert_eq!(agent.value(), Some("Agent message: verify recipient"));
        assert_eq!(human.role(), accesskit::Role::MultilineTextInput);
        assert!(human.label().is_some_and(|l| !l.is_empty()));
        assert_eq!(human.value(), Some("Human reply"));
        assert_eq!(mode.role(), accesskit::Role::Status);
        assert_eq!(mode.value(), Some(expected_badge));
        assert_eq!(sandbox.role(), accesskit::Role::Status);
        assert_eq!(sandbox.value(), Some(SANDBOX_AND_HITL_INVARIANT_BADGE));

        for id in local_ids {
            let ns = Ak::viewport_node_id(id);
            assert!(Ak::is_viewport_node_id(ns) && by_id.contains_key(&ns));
            assert_eq!(Ak::extract_viewport_node_id(ns), Some(id));
        }

        let valid: HashSet<accesskit::NodeId> = by_id.keys().copied().collect();
        for (_, node) in &update.nodes {
            for child in node.children() {
                assert!(valid.contains(child), "dangling child: {child:?}");
            }
        }

        if expected_badge == DUAL_ISOLATED_BADGE_LABEL {
            shell
                .tab_context_panel_mut()
                .apply_opt_in_unified_shared("ack for accesskit audit")
                .unwrap();
        }
    }

    shell.set_focus(ChromeFocusTarget::SafetyPromptMessageInput);
    assert_eq!(
        Ak::build_tree_update(&shell.accessibility_snapshot()).focus,
        Ak::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID
    );

    shell.dismiss_safety_prompt();
    shell.close_tab_context_panel();
    for stale in [
        ChromeFocusTarget::TabContextPanel,
        ChromeFocusTarget::SafetyPromptMessageInput,
        ChromeFocusTarget::SafetyPromptAction(0),
    ] {
        let mut snap = shell.accessibility_snapshot();
        snap.focus.active_target = stale;
        assert_eq!(Ak::build_tree_update(&snap).focus, Ak::ROOT_NODE_ID);
    }
}

// 4. Responsive Ergonomics (Desktop/Tablet/Phone x Landscape/Portrait x 100%/200%)

#[test]
fn responsive_ergonomics_desktop_tablet_phone_both_orientations_100_and_200_zoom() {
    use DeviceFormFactor as Dff;
    let matrix = [
        ("D-L", 1440, 900, 1.0, [0, 0, 0, 0], Dff::Desktop),
        ("D-P", 1080, 1440, 1.0, [0, 0, 0, 0], Dff::Desktop),
        ("T-L", 1024, 768, 2.0, [24, 20, 0, 0], Dff::Tablet),
        ("T-P", 768, 1024, 2.0, [24, 20, 0, 0], Dff::Tablet),
        ("P-L", 844, 390, 3.0, [0, 21, 47, 47], Dff::Phone),
        ("P-P", 390, 844, 3.0, [47, 34, 0, 0], Dff::Phone),
    ];

    let mut panel = TabContextPanelModel::default();
    panel.sync_context(SecondaryTabContext::new(TabId(1)));
    let mut prompt = pre_auth_prompt(5, Some(&"漢".repeat(MAX_AUTH_MESSAGE_CHARS)));
    prompt.set_human_message_draft("Approved once").unwrap();

    for (label, w, h, scale, [t, b, l, r], ff) in matrix {
        let vp = ViewportSize::new(w, h, scale);
        let ins = insets(t, b, l, r);
        let orient = if w >= h {
            ViewportOrientation::Landscape
        } else {
            ViewportOrientation::Portrait
        };
        for zoom in [1.0_f32, 2.0_f32] {
            let layout = ResponsiveLayout::from_viewport_and_font_scale(vp, ins, Some(ff), zoom);
            assert_eq!(
                (layout.form_factor, layout.orientation),
                (ff, orient),
                "{label} @{zoom}x"
            );
            let safe = layout.safe_area_rect;
            assert!(!safe.is_empty());

            let tc = panel.compute_layout(&layout);
            assert!(rect_fits(tc.panel_rect, safe), "{label} @{zoom}x panel");
            for ctrl in [
                tc.sandbox_badge_rect,
                tc.mode_toggle_rect,
                tc.setting_submit_rect,
                tc.copy_submit_rect,
            ] {
                assert!(ctrl.width >= 24 && ctrl.height >= 24 && rect_fits(ctrl, tc.panel_rect));
            }

            let sp = prompt.compute_layout(&layout);
            assert_eq!(sp.action_rects.len(), 5);
            assert!(rect_fits(sp.dialog_rect, safe), "{label} @{zoom}x dialog");
            for (i, btn) in sp.action_rects.iter().enumerate() {
                assert!(btn.width >= 24 && btn.height >= 24 && rect_fits(*btn, sp.dialog_rect));
                for other in sp.action_rects.iter().skip(i + 1) {
                    assert!(!btn.intersects(other), "{label} @{zoom}x overlap");
                }
            }
        }
    }

    for (vp, ins) in [
        (ViewportSize::new(0, 0, 1.0), insets(0, 0, 0, 0)),
        (ViewportSize::new(320, 480, 1.0), insets(999, 999, 999, 999)),
    ] {
        let layout = ResponsiveLayout::from_viewport(vp, ins);
        let _ = panel.compute_layout(&layout);
        let _ = prompt.compute_layout(&layout);
    }
}

// 5. Feature-Gated Headless `egui::Context` Rendering (`gui-wgpu`)

#[cfg(feature = "gui-wgpu")]
#[test]
fn headless_egui_renders_tab_context_panel_and_bidirectional_auth_modal_across_devices() {
    use browser_core::BrowserConfig;
    use browser_ui::{
        ChromeDrawerInputState, ChromeRenderAction, ChromeRenderResult, SurfaceAttachmentState,
        render_desktop_chrome,
    };

    fn run_frame(
        ctx: &egui::Context,
        shell: &mut HeadlessUiShell,
        drawer: &mut ChromeDrawerInputState,
        screen: egui::Rect,
        events: Vec<egui::Event>,
    ) -> (ChromeRenderResult, usize) {
        let mut res = None;
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..egui::RawInput::default()
            },
            |ui| {
                res = Some(render_desktop_chrome(
                    ui,
                    shell,
                    SurfaceAttachmentState::Detached,
                    None,
                    drawer,
                ));
            },
        );
        out.textures_delta.clear();
        (res.expect("frame"), out.shapes.len())
    }

    use DeviceFormFactor as Dff;
    let viewports = [
        ("Desktop-L", 1440_u32, 900_u32, 1.0_f32, Dff::Desktop),
        ("Desktop-P", 1080, 1440, 1.0, Dff::Desktop),
        ("Tablet-L", 1024, 768, 2.0, Dff::Tablet),
        ("Tablet-P", 768, 1024, 2.0, Dff::Tablet),
        ("Phone-L", 844, 390, 3.0, Dff::Phone),
        ("Phone-P", 390, 844, 3.0, Dff::Phone),
    ];

    let exact_cjk: String = std::iter::repeat_n('漢', MAX_AUTH_MESSAGE_CHARS).collect();
    let over_emoji: String = std::iter::repeat_n('🦀', MAX_AUTH_MESSAGE_CHARS + 3).collect();

    for (label, w, h, scale, ff) in viewports {
        for (zoom, unified, over_limit, hc) in
            [(1.0_f32, false, false, false), (2.0_f32, true, true, true)]
        {
            let mut tabs = InMemoryTabManager::new("egui-adv-session");
            let tab_a = tabs.create_tab("https://vault.example.org/pay").unwrap();
            let cfg = BrowserConfig {
                form_factor_override: Some(ff),
                ..BrowserConfig::default()
            };
            let mut shell = HeadlessUiShell::from_config(
                ViewportSize::new(w, h, scale),
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                },
                &cfg,
            );
            shell.settings_mut().font_scale = zoom;
            shell.settings_mut().high_contrast_mode = hc;
            shell.sync_tabs(&tabs.list_tabs());
            shell.sync_tab_context(SecondaryTabContext::new(tab_a));

            let panel = shell.tab_context_panel_mut();
            panel.set_active_tab(Some(tab_a));
            let _ = panel.apply_set_agent_setting("locale", "ja-JP");
            let _ = panel.apply_selective_copy(SelectiveCopyItem::CookiePartitionEntry {
                domain: "vault.example.org".to_owned(),
                name: "pref".to_owned(),
                partition_id: "p-1".to_owned(),
            });
            let _ = panel.apply_opt_in_unified_shared(if unified { "Explicit ack" } else { " " });
            shell.open_tab_context_panel();

            let mut prompt = pre_auth_prompt(3, Some(&exact_cjk));
            if over_limit {
                prompt.update_human_message_draft_unvalidated(over_emoji.clone());
            } else {
                prompt.set_human_message_draft("Approved 🦀").unwrap();
            }
            shell.open_safety_prompt(prompt);

            let ctx = egui::Context::default();
            let mut drawer = ChromeDrawerInputState::default();
            let screen =
                egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w as f32, h as f32));

            let (r, shape_count) = run_frame(&ctx, &mut shell, &mut drawer, screen, Vec::new());
            assert!(
                r.right_drawer_visible && r.safety_prompt_visible && shape_count > 0,
                "{label} @{zoom}x"
            );
            let vp = r.viewport_rect_points.expect("vp");
            assert!(
                vp.iter().all(|v| v.is_finite()) && vp[2] >= 0.0 && vp[3] >= 0.0,
                "{label} @{zoom}x {vp:?}"
            );

            let esc = vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }];
            let (esc_res, _) = run_frame(&ctx, &mut shell, &mut drawer, screen, esc);
            assert!(
                esc_res
                    .actions
                    .contains(&ChromeRenderAction::DismissSafetyPrompt)
            );
            assert!(shell.active_safety_prompt().is_none());
        }
    }
}
