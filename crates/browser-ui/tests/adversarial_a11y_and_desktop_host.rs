#![forbid(unsafe_code)]

//! Comprehensive `#![forbid(unsafe_code)]` adversarial security, focus-trap, and accessibility
//! regression test suite for recent `browser-ui` subsystems:
//!
//! 1. **PR #237 — AccessKit `ActionRequested` security & fail-closed modal gating** +
//!    malformed/spoofed/stale `NodeId` fuzzing across chrome, tabs, drawers, and viewport trees.
//! 2. **PR #243 — `ViewportNodeRole::Group`, `description`, and `lang` projection** with
//!    BiDi / zero-width / control-character sanitization and zero node-ID collisions.
//! 3. **PR #222 & PR #237 — Focus-trap resistance, all 16 WCAG 2.2 SC 2.1.4 shortcuts,
//!    mutually exclusive drawer toggling, `EmergencyStop` modal preemption/recovery, and rapid
//!    `Headless <-> Gui` hot-swap runner invariants** — all runnable headlessly without a display
//!    server.

use std::collections::BTreeMap;

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, ControlMode, ExecutionMode, HandoffReason,
    HandoffState, InMemoryTabManager, TabId, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    AccessibilityActionKind, BrowserDrawerKind, ChromeFocusTarget, FocusExitDirection,
    GraphicsStackProfile, HeadlessStubUiHost, HeadlessUiShell, HostBridgeState, InputEvent,
    InputOutcome, SafetyPromptModel, ShortcutAction, ShortcutBinding, ShortcutMap,
    SurfaceAttachmentState, TabNavigationState, UiCommand, UiHost, UiShell, VIEWPORT_NODE_ID_BASE,
    ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
};

// Mirror internal deterministic node ID ranges for black-box fuzzing.
const NODE_ROOT: u64 = 1;
const NODE_URL_BAR: u64 = 2;
const NODE_TAB_TREE: u64 = 3;
const NODE_HANDOFF_SWITCH: u64 = 4;
const NODE_EMERGENCY_STOP: u64 = 5;
const NODE_SETTINGS_PANEL: u64 = 6;
const NODE_WEB_VIEWPORT: u64 = 7;
const NODE_LIVE_ANNOUNCEMENT: u64 = 8;
const NODE_SAFETY_PROMPT: u64 = 9;
const NODE_BACK_BUTTON: u64 = 10;
const NODE_FORWARD_BUTTON: u64 = 11;
const NODE_RELOAD_STOP_BUTTON: u64 = 12;
const NODE_NEW_TAB_BUTTON: u64 = 13;
const NODE_BOOKMARKS_DRAWER: u64 = 14;
const NODE_HISTORY_DRAWER: u64 = 15;
const NODE_DOWNLOADS_DRAWER: u64 = 16;
const NODE_AI_INSPECTOR_PANEL: u64 = 17;
const NODE_ACTION_LOG_PANEL: u64 = 18;
const NODE_TAB_CONTEXT_PANEL: u64 = 19;
const NODE_SAFETY_PROMPT_AGENT_MESSAGE: u64 = 20;
const NODE_SAFETY_PROMPT_HUMAN_MESSAGE: u64 = 21;
const NODE_TRANSLATION_OVERRIDE_SECTION: u64 = 24;
const NODE_TRANSLATION_OVERRIDE_LANGUAGE_INPUT: u64 = 26;
const NODE_MEDIA_EDITOR_SECTION: u64 = 29;
const NODE_METADATA_INSPECTOR_SECTION: u64 = 31;
const SAFETY_PROMPT_ACTION_BASE: u64 = 1_000;
const TAB_NODE_BASE: u64 = 1_000_000;

fn sample_pre_auth_prompt() -> SafetyPromptModel {
    let assessment = AuthorizationRiskAssessment {
        level: ActionRiskLevel::High,
        score: 88,
        source_trust: TrustLevel::UntrustedWebContent,
        origin: "https://payments.example".to_owned(),
        action_kind: "form.submit".to_owned(),
        reasons: vec!["Untrusted DOM form submission".to_owned()],
    };
    SafetyPromptModel::from_pre_authorization(
        &assessment,
        "Submit payment form on payments.example",
        Some("dom:form#checkout".to_owned()),
        3,
    )
}

fn sample_emergency_stop_prompt() -> SafetyPromptModel {
    SafetyPromptModel::from_handoff_reason(HandoffReason::ManualEmergencyStop)
}

fn build_shell_with_tabs_and_viewport() -> (HeadlessUiShell, Vec<TabId>) {
    let mut tabs = InMemoryTabManager::new("adv-a11y-session");
    let t1 = tabs
        .create_tab("https://example.org/start")
        .expect("tab 1 should be created");
    let t2 = tabs
        .create_child_tab(t1, "https://example.org/child")
        .expect("tab 2 should be created");
    let t3 = tabs
        .create_tab("https://example.org/other")
        .expect("tab 3 should be created");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    shell.set_navigation_state(TabNavigationState {
        can_go_back: true,
        can_go_forward: true,
        is_loading: false,
    });

    let mut group = ViewportAccessibilityNode::new(10, ViewportNodeRole::Group, "Checkout Fields");
    group.description = Some("Grouped shipping controls".to_owned());
    group.children = vec![11, 12, 13];
    group.viewport_bounds = Some(ViewportBounds::new(16.0, 24.0, 400.0, 180.0));

    let mut postal = ViewportAccessibilityNode::new(11, ViewportNodeRole::TextBox, "Postal Code");
    postal.description = Some("5-digit postal code".to_owned());
    postal.viewport_bounds = Some(ViewportBounds::new(24.0, 48.0, 200.0, 32.0));

    let mut disabled_btn =
        ViewportAccessibilityNode::new(12, ViewportNodeRole::Button, "Disabled Pay");
    disabled_btn.disabled = true;
    disabled_btn.viewport_bounds = Some(ViewportBounds::new(24.0, 92.0, 120.0, 32.0));

    let mut submit_btn =
        ViewportAccessibilityNode::new(13, ViewportNodeRole::Button, "Place Order");
    submit_btn.viewport_bounds = Some(ViewportBounds::new(160.0, 92.0, 120.0, 32.0));

    let mut hidden_link =
        ViewportAccessibilityNode::new(14, ViewportNodeRole::Link, "Hidden Promo");
    hidden_link.hidden = true;

    let mut nodes = BTreeMap::new();
    nodes.insert(10, group);
    nodes.insert(11, postal);
    nodes.insert(12, disabled_btn);
    nodes.insert(13, submit_btn);
    nodes.insert(14, hidden_link);

    shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
        url: "https://example.org/start".to_owned(),
        title: "Checkout".to_owned(),
        root_ids: vec![10, 14],
        nodes,
        focus_order: vec![11, 12, 13, 14],
        focused_node_id: None,
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "en-US".to_owned(),
        ..Default::default()
    });
    let _ = shell.drain_shell_commands();
    (shell, vec![t1, t2, t3])
}

// ============================================================================
// 1. Portable Adversarial Tests (--no-default-features, default, accesskit, gui-wgpu)
// ============================================================================

#[test]
fn blocking_safety_prompts_fail_closed_against_background_accessibility_actions() {
    for (label, prompt) in [
        ("pre_auth_modal", sample_pre_auth_prompt()),
        ("emergency_stop_modal", sample_emergency_stop_prompt()),
    ] {
        let (mut shell, tab_ids) = build_shell_with_tabs_and_viewport();
        shell.open_drawer(BrowserDrawerKind::Bookmarks);
        let _ = shell.drain_shell_commands();

        let action_count = prompt.actions.len();
        shell.open_safety_prompt(prompt);
        let initial_focus = shell.focus_state().active_target;
        assert_eq!(
            initial_focus,
            ChromeFocusTarget::SafetyPromptAction(0),
            "{label}: opening modal must focus default safe action 0"
        );

        let background_targets: Vec<u64> = vec![
            0,
            NODE_ROOT,
            NODE_URL_BAR,
            NODE_TAB_TREE,
            NODE_HANDOFF_SWITCH,
            NODE_EMERGENCY_STOP,
            NODE_SETTINGS_PANEL,
            NODE_WEB_VIEWPORT,
            NODE_LIVE_ANNOUNCEMENT,
            NODE_BACK_BUTTON,
            NODE_FORWARD_BUTTON,
            NODE_RELOAD_STOP_BUTTON,
            NODE_NEW_TAB_BUTTON,
            NODE_BOOKMARKS_DRAWER,
            NODE_HISTORY_DRAWER,
            NODE_DOWNLOADS_DRAWER,
            NODE_AI_INSPECTOR_PANEL,
            NODE_ACTION_LOG_PANEL,
            NODE_TAB_CONTEXT_PANEL,
            NODE_SAFETY_PROMPT_AGENT_MESSAGE,
            NODE_TRANSLATION_OVERRIDE_SECTION,
            NODE_TRANSLATION_OVERRIDE_LANGUAGE_INPUT,
            NODE_MEDIA_EDITOR_SECTION,
            NODE_METADATA_INSPECTOR_SECTION,
            // Out-of-bounds safety prompt action indices
            SAFETY_PROMPT_ACTION_BASE + action_count as u64,
            SAFETY_PROMPT_ACTION_BASE + 99,
            TAB_NODE_BASE - 1,
            // Valid & invalid tab IDs
            TAB_NODE_BASE + tab_ids[0].0,
            TAB_NODE_BASE + tab_ids[1].0,
            TAB_NODE_BASE + 999_999,
            // Viewport nodes (namespaced & legacy raw IDs) & boundary values
            VIEWPORT_NODE_ID_BASE - 1,
            VIEWPORT_NODE_ID_BASE,
            VIEWPORT_NODE_ID_BASE + 10,
            VIEWPORT_NODE_ID_BASE + 11,
            VIEWPORT_NODE_ID_BASE + 13,
            u64::MAX - 1,
            u64::MAX,
        ];

        let actions = [
            AccessibilityActionKind::Focus,
            AccessibilityActionKind::Click,
            AccessibilityActionKind::ScrollIntoView,
            AccessibilityActionKind::SetValue {
                value: "https://evil.example".to_owned(),
            },
        ];

        for &node_id in &background_targets {
            for action in &actions {
                let outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
                    target_node_id: node_id,
                    action: action.clone(),
                });
                assert_eq!(
                    outcome,
                    InputOutcome::Unhandled,
                    "{label}: background node {node_id} with action {action:?} must fail closed"
                );
                assert!(
                    shell.active_safety_prompt().is_some(),
                    "{label}: background action on node {node_id} must not dismiss safety prompt"
                );
                assert_eq!(
                    shell.focus_state().active_target,
                    initial_focus,
                    "{label}: background action on node {node_id} must not steal modal focus"
                );
                assert!(
                    shell.pending_shell_commands().is_empty(),
                    "{label}: background action on node {node_id} must not enqueue shell commands"
                );
            }
        }

        // Clicking the dialog container itself or scrolling it must also fail closed.
        assert_eq!(
            shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: NODE_SAFETY_PROMPT,
                action: AccessibilityActionKind::Click,
            }),
            InputOutcome::Unhandled,
            "{label}: clicking dialog root must not dismiss modal"
        );
        assert!(shell.active_safety_prompt().is_some());

        // Legitimate human-message input inside the modal accepts SetValue without bypassing.
        let msg_outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: NODE_SAFETY_PROMPT_HUMAN_MESSAGE,
            action: AccessibilityActionKind::SetValue {
                value: "Operator verified request".to_owned(),
            },
        });
        assert!(matches!(
            msg_outcome,
            InputOutcome::SafetyPromptMessageUpdated { valid: true, .. }
        ));
        assert!(shell.active_safety_prompt().is_some());

        // Legitimate action: focusing and clicking action 0 (default safe choice) resolves cleanly.
        assert_eq!(
            shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: SAFETY_PROMPT_ACTION_BASE,
                action: AccessibilityActionKind::Focus,
            }),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SafetyPromptAction(0),
            }
        );
        let resolve_outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: SAFETY_PROMPT_ACTION_BASE,
            action: AccessibilityActionKind::Click,
        });
        assert!(
            matches!(
                resolve_outcome,
                InputOutcome::Command(UiCommand::ResolveSafetyPrompt { .. })
            ),
            "{label}: clicking default safe modal action must resolve prompt, got {resolve_outcome:?}"
        );
        assert!(shell.active_safety_prompt().is_none());
    }
}

#[test]
fn fuzz_malformed_out_of_range_and_stale_node_ids_never_panic() {
    let (mut shell, tab_ids) = build_shell_with_tabs_and_viewport();

    // Verify disabled (12) and hidden (14) viewport nodes fail closed even without a modal.
    for blocked_vp_id in [12_u64, 14_u64] {
        for action in [
            AccessibilityActionKind::Focus,
            AccessibilityActionKind::Click,
            AccessibilityActionKind::ScrollIntoView,
            AccessibilityActionKind::SetValue {
                value: "injected".to_owned(),
            },
        ] {
            assert_eq!(
                shell.handle_input_command(InputEvent::AccessibilityAction {
                    target_node_id: VIEWPORT_NODE_ID_BASE + blocked_vp_id,
                    action,
                }),
                InputOutcome::Unhandled,
                "disabled/hidden viewport node {blocked_vp_id} must return Unhandled"
            );
        }
    }

    // Focus a valid viewport node, then simulate navigation/tab switch clearing the viewport.
    assert_eq!(
        shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: VIEWPORT_NODE_ID_BASE + 11,
            action: AccessibilityActionKind::Focus,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(11),
        }
    );

    // Clear viewport (navigation) and shrink tab list (tab close) to make IDs stale.
    shell.clear_viewport_accessibility();
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport,
        "clearing viewport must reconcile stale ViewportNode focus back to WebViewport"
    );

    let mut remaining_tabs = InMemoryTabManager::new("adv-a11y-session-2");
    let _only_tab = remaining_tabs
        .create_tab("https://example.org/new")
        .expect("tab should be created");
    shell.sync_tabs(&remaining_tabs.list_tabs());
    let _ = shell.drain_shell_commands();

    let fuzz_ids: [u64; 24] = [
        0,
        33,
        64,
        999,
        SAFETY_PROMPT_ACTION_BASE,
        SAFETY_PROMPT_ACTION_BASE + 1,
        TAB_NODE_BASE - 1,
        TAB_NODE_BASE,
        TAB_NODE_BASE + tab_ids[1].0 + 100,
        TAB_NODE_BASE + u64::from(u32::MAX) - 1,
        VIEWPORT_NODE_ID_BASE - 2,
        VIEWPORT_NODE_ID_BASE - 1,
        VIEWPORT_NODE_ID_BASE,
        VIEWPORT_NODE_ID_BASE + 1,
        VIEWPORT_NODE_ID_BASE + 10,
        VIEWPORT_NODE_ID_BASE + 11,
        VIEWPORT_NODE_ID_BASE + 13,
        VIEWPORT_NODE_ID_BASE + u64::from(u32::MAX),
        u64::MAX - 2,
        u64::MAX - 1,
        u64::MAX,
        // Closed drawers must not accept focus when inactive.
        NODE_BOOKMARKS_DRAWER,
        NODE_HISTORY_DRAWER,
        NODE_TAB_CONTEXT_PANEL,
    ];

    for &node_id in &fuzz_ids {
        for action in [
            AccessibilityActionKind::Focus,
            AccessibilityActionKind::Click,
            AccessibilityActionKind::ScrollIntoView,
            AccessibilityActionKind::SetValue {
                value: "\u{202E}\x00fuzz-payload\r\n".to_owned(),
            },
        ] {
            let outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: node_id,
                action,
            });
            assert_eq!(
                outcome,
                InputOutcome::Unhandled,
                "malformed/stale node ID {node_id} must fail closed without panicking"
            );
        }
    }
}

#[test]
fn all_16_wcag_214_shortcuts_and_trap_free_tab_traversal_and_mutually_exclusive_drawers() {
    let shortcuts = ShortcutMap::default();
    assert_eq!(
        shortcuts.bindings.len(),
        20,
        "ShortcutMap::default must define all 20 WCAG 2.2 SC 2.1.4 shortcuts"
    );
    for (action, binding) in &shortcuts.bindings {
        assert!(
            binding.is_wcag_214_compliant(),
            "default binding for {action:?} must be WCAG 2.2 SC 2.1.4 compliant"
        );
    }

    let (mut shell, _tabs) = build_shell_with_tabs_and_viewport();

    // Exercise all 20 default shortcut combos on HeadlessUiShell.
    let shortcut_combos: [(&str, ShortcutAction); 20] = [
        ("Ctrl+L", ShortcutAction::FocusUrlBar),
        ("Ctrl+B", ShortcutAction::ToggleTabSidebar),
        ("Alt+Left", ShortcutAction::NavigateBack),
        ("Alt+Right", ShortcutAction::NavigateForward),
        ("Ctrl+R", ShortcutAction::ReloadPage),
        ("Ctrl+Shift+S", ShortcutAction::StopLoading),
        ("Ctrl+T", ShortcutAction::NewTab),
        ("Ctrl+W", ShortcutAction::CloseTab),
        ("Ctrl+Shift+O", ShortcutAction::ToggleBookmarksDrawer),
        ("Ctrl+H", ShortcutAction::ToggleHistoryDrawer),
        ("Ctrl+J", ShortcutAction::ToggleDownloadsDrawer),
        ("Ctrl+Shift+I", ShortcutAction::ToggleAiInspector),
        ("Ctrl+Shift+L", ShortcutAction::ToggleActionLog),
        ("Ctrl+Shift+C", ShortcutAction::ToggleTabContextPanel),
        ("Ctrl+F", ShortcutAction::FindInPage),
        ("Ctrl+=", ShortcutAction::ZoomIn),
        ("Ctrl+-", ShortcutAction::ZoomOut),
        ("Ctrl+0", ShortcutAction::ResetZoom),
        ("Escape", ShortcutAction::DismissOverlay),
        ("Ctrl+Shift+Escape", ShortcutAction::EmergencyStop),
    ];

    for (combo, expected_action) in shortcut_combos {
        assert_eq!(
            shell.settings().shortcuts.resolve_combo(combo),
            Some(expected_action),
            "combo {combo} should resolve to {expected_action:?}"
        );
        let outcome = shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: combo.to_owned(),
        });
        assert_ne!(
            outcome,
            InputOutcome::Unhandled,
            "shortcut {combo} ({expected_action:?}) must be handled"
        );
    }
    assert!(shell.emergency_stop_triggered());
    shell.reset_emergency_stop();
    assert!(!shell.emergency_stop_triggered());

    // Verify mutually exclusive shell drawers & Tab Context panel toggling.
    for drawer in [
        BrowserDrawerKind::Bookmarks,
        BrowserDrawerKind::History,
        BrowserDrawerKind::Downloads,
        BrowserDrawerKind::AiInspector,
        BrowserDrawerKind::ActionLog,
    ] {
        shell.open_drawer(drawer);
        assert_eq!(shell.active_drawer(), Some(drawer));
        assert!(!shell.is_tab_context_panel_open());
    }
    shell.open_tab_context_panel();
    assert!(shell.is_tab_context_panel_open());
    assert_eq!(
        shell.active_drawer(),
        None,
        "opening Tab Context panel must close any active utility drawer"
    );
    // Escape closes Tab Context cleanly.
    let esc_outcome = shell.handle_input_command(InputEvent::DismissOverlay);
    assert!(matches!(esc_outcome, InputOutcome::FocusChanged { .. }));
    assert!(!shell.is_tab_context_panel_open());

    // Verify full forward (Tab) and backward (Shift+Tab) focus round-trip across chrome +
    // mounted viewport subtree (nodes 11 & 13; skipping disabled 12 & hidden 14) with zero traps.
    shell.set_focus(ChromeFocusTarget::UrlBar);
    let mut forward_visited = vec![shell.focus_state().active_target];
    for _ in 0..32 {
        let outcome = shell.handle_input_command(InputEvent::FocusNext);
        assert!(matches!(outcome, InputOutcome::FocusChanged { .. }));
        let target = shell.focus_state().active_target;
        forward_visited.push(target);
        if target == ChromeFocusTarget::UrlBar {
            break;
        }
    }
    assert_eq!(
        forward_visited.last(),
        Some(&ChromeFocusTarget::UrlBar),
        "Tab cycle must return to UrlBar without getting trapped: {forward_visited:?}"
    );
    assert!(
        forward_visited.contains(&ChromeFocusTarget::ViewportNode(11))
            && forward_visited.contains(&ChromeFocusTarget::ViewportNode(13)),
        "Tab cycle must traverse focusable viewport nodes 11 and 13"
    );
    assert!(
        !forward_visited.contains(&ChromeFocusTarget::ViewportNode(12))
            && !forward_visited.contains(&ChromeFocusTarget::ViewportNode(14)),
        "Tab cycle must skip disabled (12) and hidden (14) viewport nodes"
    );

    // Backward Shift+Tab round-trip must also return to UrlBar without traps.
    let mut backward_visited = vec![shell.focus_state().active_target];
    for _ in 0..32 {
        let outcome = shell.handle_input_command(InputEvent::FocusPrevious);
        assert!(matches!(outcome, InputOutcome::FocusChanged { .. }));
        let target = shell.focus_state().active_target;
        backward_visited.push(target);
        if target == ChromeFocusTarget::UrlBar {
            break;
        }
    }
    assert_eq!(
        backward_visited.last(),
        Some(&ChromeFocusTarget::UrlBar),
        "Shift+Tab cycle must return to UrlBar without getting trapped: {backward_visited:?}"
    );

    // Explicit viewport boundary exit works in both directions, and fails closed during modal.
    shell.set_focus(ChromeFocusTarget::ViewportNode(11));
    assert!(matches!(
        shell.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Forward,
        }),
        InputOutcome::FocusChanged { .. }
    ));
    assert!(matches!(
        shell.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Backward,
        }),
        InputOutcome::FocusChanged { .. }
    ));

    // EmergencyStop modal preemption: Tab cycles only modal actions; non-stop shortcuts fail closed.
    shell.open_safety_prompt(sample_emergency_stop_prompt());
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Forward,
        }),
        InputOutcome::Unhandled
    );
    for _ in 0..6 {
        let outcome = shell.handle_input_command(InputEvent::FocusNext);
        assert!(matches!(
            outcome,
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SafetyPromptAction(_)
                    | ChromeFocusTarget::SafetyPromptMessageInput
            }
        ));
    }
    // Remap and disable check (WCAG 2.2 SC 2.1.4).
    shell.settings_mut().remap_shortcut(
        ShortcutAction::NewTab,
        ShortcutBinding::new("N", true, true, false, false),
    );
    assert_eq!(shell.settings().shortcuts.resolve_combo("Ctrl+T"), None);
    assert_eq!(
        shell.settings().shortcuts.resolve_combo("Ctrl+Alt+N"),
        Some(ShortcutAction::NewTab)
    );
    shell
        .settings_mut()
        .disable_shortcut(ShortcutAction::NewTab);
    assert_eq!(shell.settings().shortcuts.resolve_combo("Ctrl+Alt+N"), None);
}

#[test]
fn rapid_headless_gui_hot_swap_stress_preserves_single_event_loop_generation() {
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);

    let viewports = [
        ViewportSize::new(1440, 900, 1.0),
        ViewportSize::new(1280, 800, 2.0),
        ViewportSize::new(820, 1180, 2.0),
        ViewportSize::new(390, 844, 3.0),
    ];

    for cycle in 1_u64..=50 {
        let vp = viewports[(cycle as usize) % viewports.len()];
        assert!(
            bridge
                .request_mode_transition(ExecutionMode::Gui, vp)
                .expect("Gui transition should enqueue")
        );
        for cmd in bridge.drain_commands() {
            if let Some(ev) = host.apply_command(cmd).expect("attach should succeed") {
                bridge.apply_event(ev);
            }
        }
        assert!(host.attachment_state().is_attached());
        assert_eq!(host.attach_count(), cycle);
        assert_eq!(host.event_loop_generation(), 1);

        assert!(
            bridge
                .request_mode_transition(ExecutionMode::Headless, vp)
                .expect("Headless transition should enqueue")
        );
        for cmd in bridge.drain_commands() {
            if let Some(ev) = host.apply_command(cmd).expect("detach should succeed") {
                bridge.apply_event(ev);
            }
        }
        assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
        assert_eq!(host.detach_count(), cycle);
        assert_eq!(host.event_loop_generation(), 1);
    }

    assert_eq!(bridge.headless_to_gui_transitions(), 50);
    assert_eq!(bridge.gui_to_headless_transitions(), 50);
    assert_eq!(bridge.total_mode_transitions(), 100);
}

// ============================================================================
// 2. AccessKit Projection Tests (--features accesskit & --features gui-wgpu)
// ============================================================================

#[cfg(feature = "accesskit")]
mod accesskit_projection_tests {
    use std::collections::{BTreeMap, HashSet};

    use browser_core::{ControlMode, HandoffState, ViewportSize};
    use browser_ui::{
        AccessKitBridge, HeadlessUiShell, VIEWPORT_NODE_ID_BASE, ViewportAccessibilityNode,
        ViewportAccessibilitySubtree, ViewportNodeRole,
    };

    use super::{build_shell_with_tabs_and_viewport, sample_pre_auth_prompt};

    #[test]
    fn accesskit_viewport_group_description_and_lang_sanitization_and_inheritance() {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        shell.settings_mut().ui_language = "de-DE".to_owned();

        // Group node with BiDi override + control chars in name & description and valid explicit lang.
        let mut group = ViewportAccessibilityNode::new(
            10,
            ViewportNodeRole::Group,
            "Billing\u{202E} Address\x00\x1B[31m",
        );
        group.description = Some("  \u{202E}Required\u{200B} fields\r\n\tfor invoice  ".to_owned());
        group.lang = "fr-FR".to_owned();
        group.children = vec![11, 12, 13];

        // Child with empty lang must inherit subtree lang ("ja-JP").
        let mut inherit_child =
            ViewportAccessibilityNode::new(11, ViewportNodeRole::TextBox, "Street");
        inherit_child.lang = "   ".to_owned();
        inherit_child.description = Some("\u{202E}\u{200B}\x00\r\n   ".to_owned());

        // Child with poisoned/BiDi lang must fall back to subtree lang ("ja-JP").
        let mut poisoned_lang_child =
            ViewportAccessibilityNode::new(12, ViewportNodeRole::Button, "Save");
        poisoned_lang_child.lang = "en\u{202E}-US\x00".to_owned();
        poisoned_lang_child.description = Some("Save\u{2066} billing\u{2069} address".to_owned());

        // Child with valid override lang ("es-ES") preserves its own lang.
        let mut override_lang_child =
            ViewportAccessibilityNode::new(13, ViewportNodeRole::Button, "Cancelar");
        override_lang_child.lang = " es-ES ".to_owned();

        let mut nodes = BTreeMap::new();
        nodes.insert(10, group);
        nodes.insert(11, inherit_child);
        nodes.insert(12, poisoned_lang_child);
        nodes.insert(13, override_lang_child);

        shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
            url: "https://shop.example".to_owned(),
            title: "Checkout\u{202E}\x00 Page".to_owned(),
            root_ids: vec![10],
            nodes,
            focus_order: vec![11, 12, 13],
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "ja-JP".to_owned(),
            ..Default::default()
        });

        let snapshot = shell.accessibility_snapshot();
        let update = AccessKitBridge::build_tree_update(&snapshot);
        let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
            update.nodes.iter().map(|(id, n)| (*id, n)).collect();

        // Viewport host sanitizes title and preserves valid BCP-47 subtree lang.
        let vp_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
        assert_eq!(vp_host.language(), Some("ja-JP"));
        let host_label = vp_host.label().expect("viewport host must have label");
        assert!(!host_label.contains('\u{202E}') && !host_label.contains('\x00'));

        // Group role maps to accesskit::Role::Group with sanitized label & description.
        let ak_group = by_id[&AccessKitBridge::viewport_node_id(10)];
        assert_eq!(ak_group.role(), accesskit::Role::Group);
        assert_eq!(ak_group.language(), Some("fr-FR"));
        let group_label = ak_group.label().expect("group label present");
        assert!(!group_label.contains('\u{202E}') && !group_label.contains('\x00'));
        let group_desc = ak_group
            .description()
            .expect("sanitized non-empty description present");
        assert!(!group_desc.contains('\u{202E}'));
        assert!(!group_desc.contains('\u{200B}'));
        assert!(!group_desc.contains('\r') && !group_desc.contains('\n'));
        assert!(group_desc.contains("Required") && group_desc.contains("invoice"));

        // Blank-after-sanitization description is omitted (None); empty lang inherits "ja-JP".
        let ak_inherit = by_id[&AccessKitBridge::viewport_node_id(11)];
        assert_eq!(ak_inherit.language(), Some("ja-JP"));
        assert_eq!(ak_inherit.description(), None);

        // Poisoned lang falls back to subtree lang ("ja-JP"); BiDi isolates stripped from description.
        let ak_poisoned = by_id[&AccessKitBridge::viewport_node_id(12)];
        assert_eq!(ak_poisoned.language(), Some("ja-JP"));
        let desc12 = ak_poisoned
            .description()
            .expect("description should remain after stripping BiDi");
        assert!(!desc12.contains('\u{2066}') && !desc12.contains('\u{2069}'));

        // Explicit valid child lang ("es-ES") is trimmed and preserved.
        let ak_override = by_id[&AccessKitBridge::viewport_node_id(13)];
        assert_eq!(ak_override.language(), Some("es-ES"));

        // Poisoned subtree root lang falls back to shell UI language ("de-DE").
        let mut fallback_nodes = BTreeMap::new();
        let mut solo = ViewportAccessibilityNode::new(1, ViewportNodeRole::Group, "Solo");
        solo.lang = String::new();
        fallback_nodes.insert(1, solo);
        shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
            url: "https://shop.example/fallback".to_owned(),
            title: String::new(),
            root_ids: vec![1],
            nodes: fallback_nodes,
            focus_order: Vec::new(),
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "not_a_valid_lang!\u{202E}".to_owned(),
            ..Default::default()
        });
        let fallback_update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());
        let fallback_map: BTreeMap<accesskit::NodeId, &accesskit::Node> = fallback_update
            .nodes
            .iter()
            .map(|(id, n)| (*id, n))
            .collect();
        assert_eq!(
            fallback_map[&AccessKitBridge::WEB_VIEWPORT_NODE_ID].language(),
            Some("de-DE")
        );
        assert_eq!(
            fallback_map[&AccessKitBridge::viewport_node_id(1)].language(),
            Some("de-DE")
        );
    }

    #[test]
    fn accesskit_tree_has_zero_node_id_collisions_including_boundary_and_saturated_ids() {
        let (mut shell, _tabs) = build_shell_with_tabs_and_viewport();
        shell.open_safety_prompt(sample_pre_auth_prompt());

        // Mount an adversarial viewport subtree containing 0, 1, u64::MAX - 1, and u64::MAX
        // (both of the latter saturate to NodeId(u64::MAX) under saturating_add).
        let mut nodes = BTreeMap::new();
        for (id, role, name) in [
            (0_u64, ViewportNodeRole::Group, "Zero Group"),
            (1_u64, ViewportNodeRole::Button, "One Button"),
            (u64::MAX - 1, ViewportNodeRole::Link, "Saturated A"),
            (u64::MAX, ViewportNodeRole::Link, "Saturated B"),
        ] {
            nodes.insert(id, ViewportAccessibilityNode::new(id, role, name));
        }
        shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
            url: "https://boundary.example".to_owned(),
            title: "Boundary".to_owned(),
            root_ids: vec![0, 1, u64::MAX - 1, u64::MAX],
            nodes,
            focus_order: vec![1],
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "en-US".to_owned(),
            ..Default::default()
        });

        let update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());
        let mut seen = HashSet::new();
        for (node_id, _) in &update.nodes {
            assert!(
                seen.insert(*node_id),
                "duplicate accesskit::NodeId emitted in unified tree: {node_id:?}"
            );
        }
        assert!(
            seen.contains(&update.focus),
            "TreeUpdate.focus {:?} must reference a node present in TreeUpdate.nodes",
            update.focus
        );

        // Verify namespace boundary helpers around VIEWPORT_NODE_ID_BASE.
        assert!(!AccessKitBridge::is_viewport_node_id(accesskit::NodeId(0)));
        assert!(!AccessKitBridge::is_viewport_node_id(accesskit::NodeId(
            VIEWPORT_NODE_ID_BASE - 1
        )));
        assert!(AccessKitBridge::is_viewport_node_id(accesskit::NodeId(
            VIEWPORT_NODE_ID_BASE
        )));
        assert!(AccessKitBridge::is_viewport_node_id(accesskit::NodeId(
            u64::MAX
        )));
        assert_eq!(
            AccessKitBridge::extract_viewport_node_id(accesskit::NodeId(VIEWPORT_NODE_ID_BASE - 1)),
            None
        );
        assert_eq!(
            AccessKitBridge::extract_viewport_node_id(accesskit::NodeId(VIEWPORT_NODE_ID_BASE)),
            Some(0)
        );
        assert_eq!(
            AccessKitBridge::extract_viewport_node_id(accesskit::NodeId(u64::MAX)),
            Some(u64::MAX - VIEWPORT_NODE_ID_BASE)
        );
    }
}

// ============================================================================
// 3. Headless `gui-wgpu` Desktop Host, OS ActionRequested, 16-Shortcut Router,
//    Drawer Exclusivity, and Hot-Swap Stress Tests (--features gui-wgpu)
// ============================================================================

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_adversarial_tests {
    use std::sync::{Arc, Mutex};

    use browser_core::{ExecutionMode, ViewportSize};
    use browser_ui::wgpu_host::translate_accesskit_action_request;
    use browser_ui::{
        AccessKitBridge, AccessKitForwardingSink, BrowserControlCommand, BrowserDrawerKind,
        ChromeFocusTarget, ChromeRenderAction, GraphicsStackProfile, HostBridgeState, InputOutcome,
        SafetyPromptActionKind, ShellActionCommand, SurfaceAttachmentState, UiCommand, UiHost,
        UiHostCommand, VIEWPORT_NODE_ID_BASE, WgpuEguiUiHost, WgpuHostConfig, WgpuHostProxy,
    };

    use super::{
        build_shell_with_tabs_and_viewport, sample_emergency_stop_prompt, sample_pre_auth_prompt,
    };

    #[derive(Clone, Default)]
    struct SharedSink {
        updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
    }

    impl SharedSink {
        fn len(&self) -> usize {
            self.updates.lock().map_or(0, |g| g.len())
        }
    }

    impl AccessKitForwardingSink for SharedSink {
        fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
            if let Ok(mut guard) = self.updates.lock() {
                guard.push(update);
            }
        }
    }

    fn raw_input_with_key(
        width: f32,
        height: f32,
        key: egui::Key,
        modifiers: egui::Modifiers,
    ) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            events: vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers,
            }],
            ..egui::RawInput::default()
        }
    }

    fn plain_raw_input(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        }
    }

    #[test]
    fn os_accesskit_action_request_translation_and_fail_closed_modal_gating() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: viewport,
            ..WgpuHostConfig::default()
        });
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");
        let (mut shell, tab_ids) = build_shell_with_tabs_and_viewport();
        let sink = SharedSink::default();
        let _ = host
            .accesskit_adapter_mut()
            .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));

        // Unsupported OS actions and SetValue without ActionData::Value must translate to None.
        let unsupported_requests = [
            accesskit::ActionRequest {
                action: accesskit::Action::Blur,
                target_tree: accesskit::TreeId::ROOT,
                target_node: AccessKitBridge::URL_BAR_NODE_ID,
                data: None,
            },
            accesskit::ActionRequest {
                action: accesskit::Action::Expand,
                target_tree: accesskit::TreeId::ROOT,
                target_node: AccessKitBridge::TAB_TREE_NODE_ID,
                data: None,
            },
            accesskit::ActionRequest {
                action: accesskit::Action::SetValue,
                target_tree: accesskit::TreeId::ROOT,
                target_node: AccessKitBridge::URL_BAR_NODE_ID,
                data: None,
            },
            accesskit::ActionRequest {
                action: accesskit::Action::SetValue,
                target_tree: accesskit::TreeId::ROOT,
                target_node: AccessKitBridge::URL_BAR_NODE_ID,
                data: Some(accesskit::ActionData::NumericValue(42.0)),
            },
        ];
        for req in &unsupported_requests {
            assert_eq!(translate_accesskit_action_request(req), None);
            assert_eq!(
                host.handle_accesskit_action_request(&mut shell, req),
                InputOutcome::Unhandled
            );
        }

        // Open both pre-auth and EmergencyStop modals and bombard with OS ActionRequests.
        for (label, prompt) in [
            ("pre_auth", sample_pre_auth_prompt()),
            ("emergency_stop", sample_emergency_stop_prompt()),
        ] {
            shell.open_safety_prompt(prompt);
            let _ = shell.drain_shell_commands();

            let hostile_nodes = [
                accesskit::NodeId(0),
                AccessKitBridge::ROOT_NODE_ID,
                AccessKitBridge::URL_BAR_NODE_ID,
                AccessKitBridge::BACK_BUTTON_NODE_ID,
                AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
                AccessKitBridge::EMERGENCY_STOP_NODE_ID,
                AccessKitBridge::tab_node_id(tab_ids[0]),
                AccessKitBridge::viewport_node_id(11),
                AccessKitBridge::viewport_node_id(13),
                accesskit::NodeId(VIEWPORT_NODE_ID_BASE - 1),
                accesskit::NodeId(VIEWPORT_NODE_ID_BASE),
                accesskit::NodeId(u64::MAX),
                AccessKitBridge::safety_prompt_action_node_id(999),
            ];
            for target_node in hostile_nodes {
                for (action, data) in [
                    (accesskit::Action::Focus, None),
                    (accesskit::Action::Click, None),
                    (accesskit::Action::ScrollIntoView, None),
                    (
                        accesskit::Action::SetValue,
                        Some(accesskit::ActionData::Value(
                            "https://attacker.example".into(),
                        )),
                    ),
                ] {
                    let req = accesskit::ActionRequest {
                        action,
                        target_tree: accesskit::TreeId::ROOT,
                        target_node,
                        data,
                    };
                    assert_eq!(
                        host.handle_accesskit_action_request(&mut shell, &req),
                        InputOutcome::Unhandled,
                        "{label}: OS ActionRequest on {target_node:?} ({action:?}) must fail closed"
                    );
                    assert!(shell.active_safety_prompt().is_some());
                    assert!(shell.pending_shell_commands().is_empty());
                }
            }

            // Valid OS Click on action 0 resolves the modal cleanly and queues Core(ResolveSafetyPrompt).
            let resolve_req = accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: AccessKitBridge::safety_prompt_action_node_id(0),
                data: None,
            };
            let outcome = host.handle_accesskit_action_request(&mut shell, &resolve_req);
            assert!(matches!(
                outcome,
                InputOutcome::Command(UiCommand::ResolveSafetyPrompt { .. })
            ));
            assert!(shell.active_safety_prompt().is_none());
            let _ = shell.drain_shell_commands();
        }
        assert!(sink.len() > 0);
    }

    #[test]
    fn desktop_egui_16_shortcuts_modal_preemption_and_mutually_exclusive_drawers() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: viewport,
            ..WgpuHostConfig::default()
        });
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");
        let (mut shell, _tabs) = build_shell_with_tabs_and_viewport();

        let ctrl = egui::Modifiers {
            ctrl: true,
            ..egui::Modifiers::NONE
        };
        let ctrl_shift = egui::Modifiers {
            ctrl: true,
            shift: true,
            ..egui::Modifiers::NONE
        };
        let alt = egui::Modifiers {
            alt: true,
            ..egui::Modifiers::NONE
        };

        // 1. Verify blocking safety prompt prevents drawer shortcuts from mutating host drawer_state.
        host.drawer_state_mut().settings_open = true;
        shell.open_safety_prompt(sample_emergency_stop_prompt());
        let (mut out, res) = host.render_chrome_frame(
            &mut shell,
            raw_input_with_key(1440.0, 900.0, egui::Key::H, ctrl),
        );
        out.textures_delta.clear();
        assert!(res.safety_prompt_visible);
        assert!(
            host.drawer_state_mut().settings_open,
            "blocked Ctrl+H during active safety prompt must not mutate host drawer_state.settings_open"
        );
        assert_eq!(shell.active_drawer(), None);

        // Escape dismisses the EmergencyStop modal first while leaving host drawer_state intact.
        let (mut esc_out, esc_res) = host.render_chrome_frame(
            &mut shell,
            raw_input_with_key(1440.0, 900.0, egui::Key::Escape, egui::Modifiers::NONE),
        );
        esc_out.textures_delta.clear();
        assert!(
            esc_res
                .actions
                .contains(&ChromeRenderAction::DismissSafetyPrompt)
        );
        assert!(shell.active_safety_prompt().is_none());
        assert!(host.drawer_state_mut().settings_open);

        // Second Escape closes the host-owned Settings/Translation Override drawer.
        let (mut esc2_out, _) = host.render_chrome_frame(
            &mut shell,
            raw_input_with_key(1440.0, 900.0, egui::Key::Escape, egui::Modifiers::NONE),
        );
        esc2_out.textures_delta.clear();
        assert!(!host.drawer_state_mut().settings_open);

        // 2. Mutually exclusive toggling across all 8 right-hand panels/drawers headlessly:
        //    Bookmarks, History, Downloads, AI Inspector, Action Log, Settings/Translation Override,
        //    Media Editor, Metadata Inspector.
        for (key, mods, expected_drawer) in [
            (egui::Key::O, ctrl_shift, BrowserDrawerKind::Bookmarks),
            (egui::Key::H, ctrl, BrowserDrawerKind::History),
            (egui::Key::J, ctrl, BrowserDrawerKind::Downloads),
            (egui::Key::I, ctrl_shift, BrowserDrawerKind::AiInspector),
            (egui::Key::L, ctrl_shift, BrowserDrawerKind::ActionLog),
        ] {
            let (mut d_out, d_res) =
                host.render_chrome_frame(&mut shell, raw_input_with_key(1440.0, 900.0, key, mods));
            d_out.textures_delta.clear();
            assert!(d_res.right_drawer_visible);
            assert_eq!(shell.active_drawer(), Some(expected_drawer));
            assert!(!host.drawer_state_mut().settings_open);
            assert!(!host.drawer_state_mut().media_editor_open);
            assert!(!host.drawer_state_mut().metadata_inspector_open);
        }

        // Toggle host-owned Settings (includes Translation Override), Media Editor, and Metadata Inspector.
        for panel_idx in 0..3 {
            shell.close_drawer();
            host.drawer_state_mut().settings_open = panel_idx == 0;
            host.drawer_state_mut().media_editor_open = panel_idx == 1;
            host.drawer_state_mut().metadata_inspector_open = panel_idx == 2;
            let (mut p_out, p_res) =
                host.render_chrome_frame(&mut shell, plain_raw_input(1440.0, 900.0));
            p_out.textures_delta.clear();
            assert!(p_res.right_drawer_visible);
            assert_eq!(
                [
                    host.drawer_state_mut().settings_open,
                    host.drawer_state_mut().media_editor_open,
                    host.drawer_state_mut().metadata_inspector_open,
                ]
                .into_iter()
                .filter(|&open| open)
                .count(),
                1
            );
        }
        host.drawer_state_mut().metadata_inspector_open = false;

        // 3. Exercise remaining desktop keyboard shortcuts via egui::RawInput.
        let _ = shell.drain_shell_commands();
        for (key, mods) in [
            (egui::Key::ArrowLeft, alt),
            (egui::Key::ArrowRight, alt),
            (egui::Key::R, ctrl),
            (egui::Key::S, ctrl_shift),
            (egui::Key::T, ctrl),
            (egui::Key::W, ctrl),
            (egui::Key::L, ctrl),
            (egui::Key::B, ctrl),
            (egui::Key::C, ctrl_shift),
        ] {
            let (mut k_out, _) =
                host.render_chrome_frame(&mut shell, raw_input_with_key(1440.0, 900.0, key, mods));
            k_out.textures_delta.clear();
        }
        let queued = shell.drain_shell_commands();
        assert!(queued.contains(&ShellActionCommand::BrowserControl(
            BrowserControlCommand::NavigateBack
        )));
        assert!(queued.contains(&ShellActionCommand::BrowserControl(
            BrowserControlCommand::NavigateForward
        )));
        assert!(queued.contains(&ShellActionCommand::BrowserControl(
            BrowserControlCommand::ReloadPage
        )));
        assert!(queued.contains(&ShellActionCommand::BrowserControl(
            BrowserControlCommand::StopLoading
        )));
        assert!(queued.contains(&ShellActionCommand::BrowserControl(
            BrowserControlCommand::NewTab
        )));

        // Ctrl+Shift+Escape triggers EmergencyStop action.
        let (mut stop_out, stop_res) = host.render_chrome_frame(
            &mut shell,
            raw_input_with_key(1440.0, 900.0, egui::Key::Escape, ctrl_shift),
        );
        stop_out.textures_delta.clear();
        assert!(
            stop_res
                .actions
                .contains(&ChromeRenderAction::EmergencyStop)
        );
        assert!(shell.emergency_stop_triggered());

        // 4. Tab / Shift+Tab traversal through desktop egui keyboard router completes without focus traps.
        shell.close_tab_context_panel();
        shell.set_focus(ChromeFocusTarget::UrlBar);
        let mut returned = false;
        for _ in 0..32 {
            let (mut t_out, _) = host.render_chrome_frame(
                &mut shell,
                raw_input_with_key(1440.0, 900.0, egui::Key::Tab, egui::Modifiers::NONE),
            );
            t_out.textures_delta.clear();
            if shell.focus_state().active_target == ChromeFocusTarget::UrlBar {
                returned = true;
                break;
            }
        }
        assert!(
            returned,
            "egui Tab router must complete a full cycle back to UrlBar without trapping focus"
        );
    }

    #[test]
    fn wgpu_host_rapid_hot_swap_proxy_resize_and_emergency_stop_recovery() {
        let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
        let mut host = WgpuEguiUiHost::default();
        let proxy = WgpuHostProxy::recording();
        let (mut shell, _tabs) = build_shell_with_tabs_and_viewport();

        for cycle in 1_u64..=25 {
            let vp = if cycle % 2 == 0 {
                ViewportSize::new(1440, 900, 1.5)
            } else {
                ViewportSize::new(1280, 800, 1.0)
            };
            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Gui, vp)
                    .expect("Gui transition should enqueue")
            );
            for cmd in bridge.drain_commands() {
                proxy.send_command(cmd).expect("proxy send should succeed");
            }
            for cmd in proxy.drain_recorded_commands() {
                if let Some(ev) = host.apply_command(cmd).expect("attach should succeed") {
                    bridge.apply_event(ev);
                }
            }

            let sink = SharedSink::default();
            let _ = host
                .accesskit_adapter_mut()
                .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
            assert!(host.accesskit_adapter().is_attached());
            assert_eq!(host.event_loop_generation(), 1);

            // Adversarial resize inputs (including 0x0 and non-finite scales) must sanitize cleanly.
            let mut resized_seen = Vec::new();
            let sanitized = host.handle_window_resized(
                if cycle % 3 == 0 { 0 } else { 1920 },
                if cycle % 3 == 0 { 0 } else { 1080 },
                if cycle % 4 == 0 { f32::NAN } else { 2.0 },
                |v| resized_seen.push(v),
            );
            assert!(sanitized.width >= 1 && sanitized.height >= 1);
            assert!(sanitized.scale_factor.is_finite() && sanitized.scale_factor >= 1.0);
            assert_eq!(resized_seen.len(), 1);

            // Trigger EmergencyStop modal on odd cycles and recover via TakeManualControl or ResumeAgent.
            if cycle % 2 == 1 {
                shell.open_safety_prompt(sample_emergency_stop_prompt());
                let (mut m_out, m_res) =
                    host.render_chrome_frame(&mut shell, plain_raw_input(1280.0, 800.0));
                m_out.textures_delta.clear();
                assert!(m_res.safety_prompt_visible);

                let choice_idx = usize::from(cycle % 4 == 3); // 0 = TakeManualControl, 1 = ResumeAgent
                let req = accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: AccessKitBridge::safety_prompt_action_node_id(choice_idx),
                    data: None,
                };
                let expected_kind = if choice_idx == 0 {
                    SafetyPromptActionKind::TakeManualControl
                } else {
                    SafetyPromptActionKind::ResumeAgent
                };
                assert_eq!(
                    host.handle_accesskit_action_request(&mut shell, &req),
                    InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                        action: expected_kind,
                    })
                );
                assert!(shell.active_safety_prompt().is_none());
                let _ = shell.drain_shell_commands();
            }

            // Detach back to Headless and confirm AccessKit stops forwarding.
            host.accesskit_adapter_mut()
                .detach_accessibility_adapter(&mut shell);
            let count_at_detach = sink.len();
            assert!(!host.accesskit_adapter().is_attached());
            assert!(!shell.is_accessibility_attached());

            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Headless, vp)
                    .expect("Headless transition should enqueue")
            );
            for cmd in bridge.drain_commands() {
                proxy.send_command(cmd).expect("proxy send should succeed");
            }
            for cmd in proxy.drain_recorded_commands() {
                if let Some(ev) = host.apply_command(cmd).expect("detach should succeed") {
                    bridge.apply_event(ev);
                }
            }
            assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
            assert_eq!(host.detach_count(), cycle);
            assert_eq!(host.event_loop_generation(), 1);

            // Mutating shell while detached must not forward stale updates to the old sink.
            shell.announce_polite_status("Headless tick");
            assert_eq!(host.accesskit_adapter_mut().flush_pending(), 0);
            assert_eq!(sink.len(), count_at_detach);
        }

        // Shutdown via UiHostCommand::Shutdown fails closed cleanly.
        assert!(host.apply_command(UiHostCommand::Shutdown).is_ok());
        assert!(host.is_shut_down());
        assert_eq!(host.event_loop_generation(), 1);
    }
}
