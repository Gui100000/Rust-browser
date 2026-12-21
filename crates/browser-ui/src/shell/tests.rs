use browser_core::{ControlMode, HandoffReason, InMemoryTabManager, TabManager, TaintDecision};

use browser_core::{BrowserConfig, ExecutionMode};

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode, VIEWPORT_NODE_ID_BASE};
use crate::input::{
    AccessibilityActionKind, ArrowDirection, FocusExitDirection, ShortcutAction, SwipeDirection,
    UiCommand,
};

use super::*;
use crate::accessibility::{AccessibleRole, LivePoliteness};
use crate::input::{PointerButton, ShortcutBinding};
use crate::safety_prompt::SafetyPromptActionKind;

fn desktop_shell() -> HeadlessUiShell {
    HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    )
}

#[test]
fn syncs_tab_tree_depth_roles_names_and_url_bar() {
    let mut tabs = InMemoryTabManager::new("session-a11y");
    let root = tabs
        .create_tab("https://rust-lang.org")
        .expect("root tab created");
    let child = tabs
        .create_child_tab(root, "https://doc.rust-lang.org/std/")
        .expect("child tab created");
    let grandchild = tabs
        .create_child_tab(child, "http://example.org/insecure")
        .expect("grandchild tab created");

    let mut shell = desktop_shell();
    shell.sync_tabs(&tabs.list_tabs());

    assert_eq!(shell.tab_tree().role, AccessibleRole::Tree);
    assert!(!shell.tab_tree().accessible_name.is_empty());
    assert_eq!(shell.tab_tree().nodes.len(), 3);

    let root_node = shell.tab_tree().node(root).expect("root node");
    assert_eq!(root_node.role, AccessibleRole::TreeItem);
    assert_eq!(root_node.depth, 0);
    assert!(root_node.has_children);
    assert!(root_node.visible);
    assert!(!root_node.accessible_name.is_empty());

    let child_node = shell.tab_tree().node(child).expect("child node");
    assert_eq!(child_node.depth, 1);
    assert!(child_node.has_children);

    let grandchild_node = shell.tab_tree().node(grandchild).expect("grandchild node");
    assert_eq!(grandchild_node.depth, 2);
    assert!(!grandchild_node.has_children);
    assert!(grandchild_node.active);

    // URL bar reflects active tab with TextInput role and TLS indicator
    assert_eq!(shell.url_bar().role, AccessibleRole::TextInput);
    assert!(!shell.url_bar().accessible_name.is_empty());
    assert_eq!(shell.url_bar().active_tab_id, Some(grandchild));
    assert_eq!(shell.url_bar().value, "http://example.org/insecure");
    assert!(!shell.url_bar().is_secure);

    tabs.activate_tab(root).expect("activate root");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().active_tab_id, Some(root));
    assert!(shell.url_bar().is_secure);
}

#[test]
fn collapsing_ancestor_moves_keyboard_focus_to_collapsed_visible_ancestor() {
    let mut tabs = InMemoryTabManager::new("session-collapse");
    let root = tabs
        .create_tab("https://root.example")
        .expect("root tab created");
    let child = tabs
        .create_child_tab(root, "https://child.example")
        .expect("child created");
    let grandchild = tabs
        .create_child_tab(child, "https://grandchild.example")
        .expect("grandchild created");

    let mut shell = desktop_shell();
    shell.sync_tabs(&tabs.list_tabs());

    // Move focus to TabTree -> Down -> Down -> Down lands on grandchild
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabItem(root)
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabItem(child)
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabItem(grandchild)
        }
    );

    // Collapse root: both child and grandchild become hidden; focus must fall back to root
    tabs.set_tab_expanded(root, false).expect("collapse root");
    shell.sync_tabs(&tabs.list_tabs());
    assert!(!shell.tab_tree().node(child).expect("child").visible);
    assert!(
        !shell
            .tab_tree()
            .node(grandchild)
            .expect("grandchild")
            .visible
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabItem(root)
    );
}

#[test]
fn keyboard_shortcuts_tree_navigation_and_unhandled_events() {
    let mut tabs = InMemoryTabManager::new("session-keys");
    let root = tabs
        .create_tab("https://rust-lang.org")
        .expect("root tab created");
    let child = tabs
        .create_child_tab(root, "https://docs.rs")
        .expect("child created");

    let mut shell = desktop_shell();
    shell.sync_tabs(&tabs.list_tabs());

    // Unsupported secondary pointer click returns Unhandled while updating focus_visible
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: 10.0,
            y: 20.0,
            button: PointerButton::Secondary,
        }),
        InputOutcome::Unhandled
    );
    assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);

    // Ctrl+L and Cmd+L focus URL bar
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+L".to_owned()
        }),
        InputOutcome::Command(UiCommand::FocusUrlBar)
    );
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
    assert!(shell.url_bar().is_focused);
    assert_eq!(
        shell.focus_state().focus_visible,
        FocusVisibleMode::Keyboard
    );

    // FocusNext moves to TabTree; ArrowDown selects root; ArrowLeft requests collapse
    shell.handle_input_command(InputEvent::FocusNext);
    shell.handle_input_command(InputEvent::ArrowMove {
        direction: ArrowDirection::Down,
    });
    assert_eq!(
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Left,
        }),
        InputOutcome::Command(UiCommand::ToggleTabExpanded {
            tab_id: root,
            expanded: false,
        })
    );

    // ArrowRight on expanded root moves focus into visible child; ActivateFocused selects it
    assert_eq!(
        shell.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Right,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabItem(child)
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: child })
    );

    // Remapped emergency stop shortcut triggers EmergencyStop command
    shell.settings_mut().remap_shortcut(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("E", true, true, false, false),
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Alt+E".to_owned()
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());
    shell.reset_emergency_stop();
    assert!(!shell.emergency_stop_triggered());
}

#[test]
fn cmd_and_meta_aliases_work_across_shell_shortcuts_and_respect_overrides() {
    let mut shell = desktop_shell();

    // Cmd+B and Meta+B focus the tab sidebar (ToggleTabSidebar).
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+B".to_owned()
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Meta+B".to_owned()
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );

    // Cmd+Shift+Escape triggers EmergencyStop.
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+Shift+Escape".to_owned()
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());
    shell.reset_emergency_stop();

    // Disabling ToggleTabSidebar disables both Ctrl+B and Cmd+B / Meta+B.
    shell
        .settings_mut()
        .disable_shortcut(ShortcutAction::ToggleTabSidebar);
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+B".to_owned()
        }),
        InputOutcome::Unhandled
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Meta+B".to_owned()
        }),
        InputOutcome::Unhandled
    );

    // Explicit Meta remap takes precedence over any Ctrl-to-Meta alias.
    let mut override_shell = desktop_shell();
    override_shell.settings_mut().remap_shortcut(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("B", false, false, false, true),
    );
    assert_eq!(
        override_shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+B".to_owned()
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(override_shell.emergency_stop_triggered());
}

#[test]
fn safety_prompt_supports_keyboard_activation_and_escape_without_trap() {
    let mut shell = desktop_shell();
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

    let decision = TaintDecision::RequireHumanApproval {
        reason: "untrusted web content attempted form submission".to_owned(),
    };
    let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
        .expect("RequireHumanApproval should build a prompt");
    assert_eq!(prompt.role, AccessibleRole::AlertDialog);
    assert_eq!(
        prompt.default_safe_action().map(|a| a.kind),
        Some(SafetyPromptActionKind::Deny)
    );

    shell.open_safety_prompt(prompt);
    assert!(shell.active_safety_prompt().is_some());
    assert!(shell.focus_state().overlay_active);
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );

    // Tab cycles to Approve (index 1)
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptAction(1)
        }
    );

    // Escape dismisses safely and restores focus to UrlBar (WCAG 2.2 SC 2.1.2)
    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
    assert!(!shell.focus_state().overlay_active);
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

    // Circuit breaker prompt activation resolves and restores focus
    let breaker_prompt =
        SafetyPromptModel::from_handoff_reason(HandoffReason::CircuitBreakerTripped);
    shell.open_safety_prompt(breaker_prompt);
    assert_eq!(
        shell.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::TakeManualControl
        })
    );
    assert!(shell.active_safety_prompt().is_none());
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
}

#[test]
fn sync_handoff_increments_announcement_sequence_without_stealing_focus() {
    let mut shell = desktop_shell();
    let initial_focus = shell.focus_state().active_target;
    let initial_seq = shell.handoff_switch().announcement.sequence;

    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::AutonomousAgent,
    });
    assert_eq!(shell.focus_state().active_target, initial_focus);
    assert!(shell.handoff_switch().announcement.sequence > initial_seq);
    assert_eq!(
        shell.handoff_switch().announcement.politeness,
        LivePoliteness::Polite
    );

    let seq_before_stop = shell.handoff_switch().announcement.sequence;
    shell.sync_handoff(HandoffState::WaitingForHuman {
        reason: HandoffReason::ManualEmergencyStop,
        previous_mode: ControlMode::AutonomousAgent,
        token_emissions_suspended: true,
    });
    assert_eq!(shell.focus_state().active_target, initial_focus);
    assert!(shell.handoff_switch().announcement.sequence > seq_before_stop);
    assert_eq!(
        shell.handoff_switch().announcement.role,
        AccessibleRole::Alert
    );
    assert_eq!(
        shell.handoff_switch().announcement.politeness,
        LivePoliteness::Assertive
    );
}

#[test]
fn phone_compact_layout_retains_tab_tree_and_url_bar_models() {
    let mut tabs = InMemoryTabManager::new("session-phone");
    tabs.create_tab("https://mobile.example")
        .expect("mobile tab created");

    let mut shell = desktop_shell();
    shell.sync_tabs(&tabs.list_tabs());
    shell.update_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );

    assert!(!shell.layout().show_tab_sidebar);
    assert_eq!(shell.tab_tree().nodes.len(), 1);
    assert_eq!(shell.url_bar().value, "https://mobile.example");
}

#[test]
fn sync_compatibility_notices_is_polite_non_focus_stealing_and_deduplicates_sequence() {
    let mut shell = desktop_shell();
    let initial_focus = shell.focus_state().active_target;
    let initial_seq = shell.announcement_sequence();
    assert!(shell.compatibility_notices().is_empty());

    // Syncing empty notices onto an already empty shell must not bump sequence.
    shell.sync_compatibility_notices(Vec::new());
    assert_eq!(shell.announcement_sequence(), initial_seq);
    assert_eq!(shell.focus_state().active_target, initial_focus);

    let disclosure =
        "This browser does not bundle proprietary DRM modules and does not circumvent DRM.";
    let widevine = CompatibilityNotice::new(
        "com.widevine.alpha",
        "Proprietary Widevine DRM key system is unsupported.",
        disclosure,
    );
    assert_eq!(widevine.announcement.role, AccessibleRole::Status);
    assert_eq!(widevine.announcement.politeness, LivePoliteness::Polite);

    // First non-empty sync increments sequence and preserves keyboard focus.
    shell.sync_compatibility_notices(vec![widevine.clone()]);
    assert_eq!(shell.focus_state().active_target, initial_focus);
    assert!(!shell.focus_state().overlay_active);
    assert!(shell.active_safety_prompt().is_none());
    let seq_after_first = shell.announcement_sequence();
    assert_eq!(seq_after_first, initial_seq + 1);
    assert_eq!(shell.compatibility_notices().len(), 1);
    assert_eq!(
        shell.compatibility_notices()[0].announcement.role,
        AccessibleRole::Status
    );
    assert_eq!(
        shell.compatibility_notices()[0].announcement.politeness,
        LivePoliteness::Polite
    );
    assert_eq!(
        shell.compatibility_notices()[0].announcement.sequence,
        seq_after_first
    );

    // Re-syncing the exact same notice set must not increment announcement_sequence.
    shell.sync_compatibility_notices(vec![widevine]);
    assert_eq!(shell.announcement_sequence(), seq_after_first);
    assert_eq!(
        shell.compatibility_notices()[0].announcement.sequence,
        seq_after_first
    );

    // Clearing stale notices on navigation to a non-DRM page updates state and increments once.
    shell.sync_compatibility_notices(Vec::new());
    assert!(shell.compatibility_notices().is_empty());
    assert_eq!(shell.announcement_sequence(), seq_after_first + 1);
    assert_eq!(shell.focus_state().active_target, initial_focus);

    // Repeated empty sync stays quiet.
    shell.sync_compatibility_notices(Vec::new());
    assert_eq!(shell.announcement_sequence(), seq_after_first + 1);
}

#[test]
fn form_factor_override_persists_across_viewport_resizes() {
    let cfg = BrowserConfig {
        form_factor_override: Some(DeviceFormFactor::Phone),
        ..BrowserConfig::default()
    };
    let mut shell = HeadlessUiShell::from_config(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
        &cfg,
    );
    assert_eq!(shell.form_factor_override(), Some(DeviceFormFactor::Phone));
    assert_eq!(
        shell.layout().mode,
        crate::layout::LayoutMode::PhoneCompactSinglePane
    );
    assert!(!shell.layout().show_tab_sidebar);
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );
    assert!(!shell.url_bar().is_focused);

    shell.update_viewport(
        ViewportSize::new(1920, 1080, 1.0),
        SafeAreaInsets::default(),
    );
    assert_eq!(
        shell.layout().mode,
        crate::layout::LayoutMode::PhoneCompactSinglePane
    );
    assert!(!shell.layout().show_tab_sidebar);
}

#[test]
fn update_viewport_reconciles_active_and_overlay_previous_tab_focus_when_sidebar_hides() {
    let mut tabs = InMemoryTabManager::new("session-reconcile");
    let root = tabs.create_tab("https://rust-lang.org").expect("root tab");

    let mut shell = desktop_shell();
    shell.sync_tabs(&tabs.list_tabs());

    // Focus TabItem(root) on desktop.
    shell.handle_input_command(InputEvent::FocusNext);
    shell.handle_input_command(InputEvent::ArrowMove {
        direction: ArrowDirection::Down,
    });
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabItem(root)
    );

    // Resizing to phone hides sidebar and moves active focus to WebViewport.
    shell.update_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );
    assert!(!shell.url_bar().is_focused);

    // ToggleTabSidebar shortcut is guarded when sidebar is hidden on phone.
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+B".to_owned()
        }),
        InputOutcome::Unhandled
    );

    // Now resize back to desktop, focus TabTree, open a safety prompt, then resize to phone.
    shell.update_viewport(ViewportSize::new(1440, 900, 1.0), SafeAreaInsets::default());
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+B".to_owned()
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );
    let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::UserRequested);
    shell.open_safety_prompt(prompt);
    assert_eq!(
        shell.focus_state().previous_target,
        Some(ChromeFocusTarget::TabTree)
    );

    shell.update_viewport(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
    assert_eq!(
        shell.focus_state().previous_target,
        Some(ChromeFocusTarget::WebViewport)
    );

    // Dismissing the prompt must restore WebViewport, never hidden TabTree.
    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );
}

#[test]
fn z_ordered_touch_and_pointer_routing_handles_safety_prompt_drawer_and_chrome() {
    let mut tabs = InMemoryTabManager::new("session-touch");
    let root = tabs.create_tab("https://rust-lang.org").expect("root tab");
    let child = tabs
        .create_child_tab(root, "https://docs.rs")
        .expect("child tab");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(390, 844, 3.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.update_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());

    // Short swipe below 48px threshold is ignored.
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Right,
            distance_px: 47.5,
        }),
        InputOutcome::Unhandled
    );
    assert!(!shell.is_tab_drawer_open());

    // Swipe right >= 48px opens phone tab drawer.
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Right,
            distance_px: 64.0,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );
    assert!(shell.is_tab_drawer_open());

    // Tapping root's expand toggle chevron emits ToggleTabExpanded.
    let toggle_rect = shell.tab_expand_toggle_rect(0).expect("root expand toggle");
    let (tx, ty) = toggle_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: tx,
            y: ty,
            finger_id: 1,
        }),
        InputOutcome::Command(UiCommand::ToggleTabExpanded {
            tab_id: root,
            expanded: false,
        })
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabItem(root)
    );
    assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);

    // Tapping child's row emits SelectTab.
    let child_row = shell.tab_row_rect(1).expect("child row");
    let (cx, cy) = child_row.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: cx,
            y: cy,
            finger_id: 1,
        }),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: child })
    );

    // Swipe left >= 48px closes the phone tab drawer and restores focus to WebViewport.
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Left,
            distance_px: 80.0,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::WebViewport
        }
    );
    assert!(!shell.is_tab_drawer_open());

    // Tap bottom address bar -> FocusUrlBar.
    let (ux, uy) = shell.layout().address_bar_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: ux,
            y: uy,
            finger_id: 2,
        }),
        InputOutcome::Command(UiCommand::FocusUrlBar)
    );
    assert!(shell.url_bar().is_focused);

    // Tap emergency stop button -> EmergencyStop.
    let (sx, sy) = shell.layout().emergency_stop_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: sx,
            y: sy,
            finger_id: 3,
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());
    shell.reset_emergency_stop();

    // Open safety prompt: active prompt captures taps before background chrome.
    let decision = TaintDecision::RequireHumanApproval {
        reason: "untrusted checkout submit".to_owned(),
    };
    let prompt =
        SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout").expect("prompt");
    let prompt_geom = prompt.compute_layout(&shell.layout());
    shell.open_safety_prompt(prompt);

    // Tapping Deny (action 0) resolves prompt and clears it.
    let (dx, dy) = prompt_geom.action_rects[0].center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: dx,
            y: dy,
            finger_id: 4,
        }),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::Deny,
        })
    );
    assert!(shell.active_safety_prompt().is_none());

    // Re-open safety prompt and verify backdrop tap (even over bottom bar) dismisses safely.
    let prompt2 = SafetyPromptModel::from_handoff_reason(HandoffReason::PaymentConfirmation);
    shell.open_safety_prompt(prompt2);
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: sx,
            y: sy,
            finger_id: 5,
        }),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
    assert!(!shell.emergency_stop_triggered());

    // Re-open safety prompt and verify downward swipe >= 48px dismisses safely.
    let prompt3 = SafetyPromptModel::from_handoff_reason(HandoffReason::CaptchaDetected);
    shell.open_safety_prompt(prompt3);
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Down,
            distance_px: 52.0,
        }),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
}

#[test]
fn from_config_and_update_settings_immediately_recompute_responsive_layout() {
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.font_scale = 2.0;
    cfg.form_factor_override = Some(DeviceFormFactor::Tablet);

    let mut shell = HeadlessUiShell::from_config(
        ViewportSize::new(1440, 900, 2.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
        &cfg,
    );
    assert_eq!(shell.layout().form_factor, DeviceFormFactor::Tablet);
    assert!((shell.layout().scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
    assert_eq!(shell.layout().min_touch_target_px, 88);
    assert_eq!(
        shell.layout().scale_metrics.min_touch_target_physical_px,
        176
    );

    // Apply custom safe-area insets via update_viewport and verify font_scale is preserved.
    let safe_area = SafeAreaInsets {
        top: 24,
        bottom: 20,
        left: 8,
        right: 8,
    };
    shell.update_viewport(ViewportSize::new(1280, 800, 3.0), safe_area);
    assert_eq!(shell.layout().safe_area, safe_area);
    assert!((shell.layout().scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
    assert!((shell.layout().scale_metrics.scale_factor - 3.0).abs() < f32::EPSILON);
    assert_eq!(
        shell.layout().scale_metrics.min_touch_target_physical_px,
        264
    );

    // Changing font_scale via update_settings must immediately relayout without calling update_viewport.
    let mut updated_settings = shell.settings().clone();
    updated_settings.font_scale = 1.0;
    shell.update_settings(updated_settings);
    assert_eq!(shell.layout().viewport, ViewportSize::new(1280, 800, 3.0));
    assert_eq!(shell.layout().safe_area, safe_area);
    assert_eq!(shell.layout().form_factor, DeviceFormFactor::Tablet);
    assert!((shell.layout().scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
    assert_eq!(shell.layout().min_touch_target_px, 44);
    assert_eq!(
        shell.layout().scale_metrics.min_touch_target_physical_px,
        132
    );

    // Non-finite font_scale in update_settings is sanitized to 1.0.
    let mut invalid_settings = shell.settings().clone();
    invalid_settings.font_scale = f32::NAN;
    shell.update_settings(invalid_settings);
    assert!((shell.settings().font_scale - 1.0).abs() < f32::EPSILON);
    assert!((shell.layout().scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
}

#[test]
fn accessibility_bridge_receives_snapshots_across_all_shell_transitions_and_propagates_lang() {
    use crate::accessibility::RecordingAccessibilityBridge;

    let mut cfg = BrowserConfig::default();
    cfg.accessibility.prefers_reduced_motion = true;
    cfg.accessibility.ui_language = "fr-FR".to_owned();

    let mut shell = HeadlessUiShell::from_config(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
        &cfg,
    );
    let initial_snapshot = shell.accessibility_snapshot();
    assert_eq!(initial_snapshot.lang, "fr-FR");
    assert!(initial_snapshot.prefers_reduced_motion);
    assert_eq!(initial_snapshot.tab_tree.lang, "fr-FR");
    assert_eq!(initial_snapshot.url_bar.lang, "fr-FR");
    assert_eq!(initial_snapshot.handoff_switch.lang, "fr-FR");
    assert_eq!(initial_snapshot.handoff_switch.announcement.lang, "fr-FR");
    assert_eq!(initial_snapshot.latest_announcement.lang, "fr-FR");

    let recorder = RecordingAccessibilityBridge::new();
    shell.set_accessibility_bridge(Box::new(recorder.clone()));
    assert!(recorder.is_empty());

    // 1. sync_tabs emits snapshot with lang on tab_tree, nodes, and url_bar.
    let mut tabs = InMemoryTabManager::new("a11y-bridge-session");
    let root = tabs.create_tab("https://rust-lang.org").expect("root tab");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(recorder.len(), 1);
    let snap_tabs = recorder.latest().expect("tabs snapshot");
    assert_eq!(snap_tabs.tab_tree.lang, "fr-FR");
    assert_eq!(
        snap_tabs.tab_tree.node(root).expect("root node").lang,
        "fr-FR"
    );
    assert_eq!(snap_tabs.url_bar.lang, "fr-FR");
    assert_eq!(snap_tabs.url_bar.value, "https://rust-lang.org");

    // 2. Focus transition emits snapshot.
    shell.handle_input_command(InputEvent::FocusNext);
    assert_eq!(recorder.len(), 2);
    let snap_focus = recorder.latest().expect("focus snapshot");
    assert_eq!(snap_focus.focus.active_target, ChromeFocusTarget::TabTree);

    // 3. sync_handoff emits snapshot with updated announcement and lang.
    shell.sync_handoff(HandoffState::WaitingForHuman {
        reason: HandoffReason::ManualEmergencyStop,
        previous_mode: ControlMode::AutonomousAgent,
        token_emissions_suspended: true,
    });
    assert_eq!(recorder.len(), 3);
    let snap_handoff = recorder.latest().expect("handoff snapshot");
    assert!(snap_handoff.handoff_switch.waiting_for_human);
    assert_eq!(snap_handoff.handoff_switch.lang, "fr-FR");
    assert_eq!(
        snap_handoff.latest_announcement.politeness,
        LivePoliteness::Assertive
    );
    assert_eq!(snap_handoff.latest_announcement.lang, "fr-FR");

    // 4. open_safety_prompt emits snapshot with prompt lang and overlay focus.
    let decision = TaintDecision::RequireHumanApproval {
        reason: "untrusted form submit".to_owned(),
    };
    let prompt =
        SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout").expect("prompt");
    shell.open_safety_prompt(prompt);
    assert_eq!(recorder.len(), 4);
    let snap_open = recorder.latest().expect("open prompt snapshot");
    let active_prompt = snap_open.safety_prompt.expect("active safety prompt");
    assert_eq!(active_prompt.lang, "fr-FR");
    assert_eq!(active_prompt.announcement.lang, "fr-FR");
    assert_eq!(
        snap_open.focus.active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );
    assert_eq!(snap_open.latest_announcement.lang, "fr-FR");

    // 5. update_settings propagates new ui_language and prefers_reduced_motion to all models.
    let mut updated = shell.settings().clone();
    updated.ui_language = "de-DE".to_owned();
    updated.prefers_reduced_motion = false;
    shell.update_settings(updated);
    assert_eq!(recorder.len(), 5);
    let snap_settings = recorder.latest().expect("settings snapshot");
    assert_eq!(snap_settings.lang, "de-DE");
    assert!(!snap_settings.prefers_reduced_motion);
    assert_eq!(snap_settings.tab_tree.lang, "de-DE");
    assert_eq!(
        snap_settings.tab_tree.node(root).expect("root node").lang,
        "de-DE"
    );
    assert_eq!(snap_settings.url_bar.lang, "de-DE");
    assert_eq!(snap_settings.handoff_switch.lang, "de-DE");
    assert_eq!(snap_settings.handoff_switch.announcement.lang, "de-DE");
    assert_eq!(snap_settings.latest_announcement.lang, "de-DE");
    assert_eq!(
        snap_settings
            .safety_prompt
            .as_ref()
            .expect("prompt still open")
            .lang,
        "de-DE"
    );

    // 6. dismiss_safety_prompt emits snapshot with cleared prompt and restored focus.
    shell.dismiss_safety_prompt();
    assert_eq!(recorder.len(), 6);
    let snap_dismiss = recorder.latest().expect("dismiss snapshot");
    assert!(snap_dismiss.safety_prompt.is_none());
    assert_eq!(snap_dismiss.focus.active_target, ChromeFocusTarget::TabTree);
}

fn sample_viewport_subtree() -> ViewportAccessibilitySubtree {
    use crate::accessibility::{ViewportAccessibilityNode, ViewportBounds, ViewportNodeRole};
    use std::collections::BTreeMap;

    let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Checkout");
    doc.children = vec![10, 20, 30];

    let mut input = ViewportAccessibilityNode::new(10, ViewportNodeRole::TextBox, "Email");
    input.viewport_bounds = Some(ViewportBounds::new(12.0, 20.0, 220.0, 36.0));

    let mut disabled_btn =
        ViewportAccessibilityNode::new(20, ViewportNodeRole::Button, "Disabled Coupon");
    disabled_btn.disabled = true;
    disabled_btn.viewport_bounds = Some(ViewportBounds::new(12.0, 68.0, 120.0, 36.0));

    let mut submit = ViewportAccessibilityNode::new(30, ViewportNodeRole::Button, "Pay Now");
    submit.viewport_bounds = Some(ViewportBounds::new(12.0, 116.0, 120.0, 40.0));

    let mut nodes = BTreeMap::new();
    nodes.insert(1, doc);
    nodes.insert(10, input);
    nodes.insert(20, disabled_btn);
    nodes.insert(30, submit);

    ViewportAccessibilitySubtree {
        url: "https://shop.example/checkout".to_owned(),
        title: "Checkout".to_owned(),
        root_ids: vec![1],
        nodes,
        focus_order: vec![10, 30],
        focused_node_id: None,
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "en-US".to_owned(),
        ..Default::default()
    }
}

#[test]
fn trap_free_round_trip_focus_traversal_across_chrome_and_viewport_desktop_and_phone() {
    let mut shell = desktop_shell();
    shell.mount_viewport_accessibility(sample_viewport_subtree());

    // Forward Tab traversal from UrlBar -> TabTree -> HandoffSwitch -> EmergencyStop -> Settings -> ViewportNode(10) -> ViewportNode(30) -> UrlBar.
    let expected_forward = [
        ChromeFocusTarget::TabTree,
        ChromeFocusTarget::HandoffSwitch,
        ChromeFocusTarget::EmergencyStopButton,
        ChromeFocusTarget::SettingsPanel,
        ChromeFocusTarget::ViewportNode(10),
        ChromeFocusTarget::ViewportNode(30),
        ChromeFocusTarget::UrlBar,
    ];
    for expected in expected_forward {
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged { target: expected }
        );
    }

    // Backward Shift+Tab traversal from UrlBar -> ViewportNode(30) -> ViewportNode(10) -> Settings -> EmergencyStop -> HandoffSwitch -> TabTree -> UrlBar.
    let expected_backward = [
        ChromeFocusTarget::ViewportNode(30),
        ChromeFocusTarget::ViewportNode(10),
        ChromeFocusTarget::SettingsPanel,
        ChromeFocusTarget::EmergencyStopButton,
        ChromeFocusTarget::HandoffSwitch,
        ChromeFocusTarget::TabTree,
        ChromeFocusTarget::UrlBar,
    ];
    for expected in expected_backward {
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusPrevious),
            InputOutcome::FocusChanged { target: expected }
        );
    }

    // Phone layout starts at WebViewport; Tab enters ViewportNode(10) -> ViewportNode(30) -> UrlBar.
    let mut phone_shell = HeadlessUiShell::new(
        ViewportSize::new(390, 844, 3.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    phone_shell.mount_viewport_accessibility(sample_viewport_subtree());
    assert_eq!(
        phone_shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );
    assert_eq!(
        phone_shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(10)
        }
    );
    assert_eq!(
        phone_shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(30)
        }
    );
    assert_eq!(
        phone_shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::UrlBar
        }
    );
}

#[test]
fn focus_boundary_exit_accessibility_actions_and_viewport_clearing_reconcile_focus() {
    let mut shell = desktop_shell();
    shell.mount_viewport_accessibility(sample_viewport_subtree());

    // AccessibilityAction::Focus accepts both engine-local IDs and VIEWPORT_NODE_ID_BASE-namespaced IDs.
    assert_eq!(
        shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: VIEWPORT_NODE_ID_BASE + 10,
            action: AccessibilityActionKind::Focus,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(10)
        }
    );
    assert_eq!(
        shell
            .viewport_accessibility()
            .and_then(|s| s.focused_node_id),
        Some(10)
    );

    // Disabled node rejects assistive Focus and Click actions.
    assert_eq!(
        shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: 20,
            action: AccessibilityActionKind::Click,
        }),
        InputOutcome::Unhandled
    );

    // ActivateFocused on ViewportNode emits ActivateViewportNode.
    assert_eq!(
        shell.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::ActivateViewportNode { node_id: 10 })
    );

    // Explicit FocusBoundaryExit moves cleanly back to adjacent chrome landmarks.
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Forward,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::UrlBar
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Backward,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SettingsPanel
        }
    );

    // Clearing viewport while focused on a viewport node reconciles focus cleanly to WebViewport.
    shell.set_focus(ChromeFocusTarget::ViewportNode(30));
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::ViewportNode(30)
    );
    shell.clear_viewport_accessibility();
    assert!(shell.viewport_accessibility().is_none());
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );
}

#[test]
fn accessibility_adapter_attach_detach_and_resize_retranslates_viewport_bounds() {
    use crate::accessibility::RecordingAccessibilityBridge;

    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut shell = HeadlessUiShell::from_config(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HeadlessGrounding,
        },
        &cfg,
    );
    assert!(!shell.is_accessibility_attached());

    let recorder = RecordingAccessibilityBridge::new();
    shell.set_accessibility_bridge(Box::new(recorder.clone()));

    // While detached in Headless mode, mounting does not push OS adapter updates.
    shell.mount_viewport_accessibility(sample_viewport_subtree());
    assert!(recorder.is_empty());

    // Attaching the adapter immediately publishes the unified snapshot with translated bounds.
    shell.attach_accessibility_adapter();
    assert!(shell.is_accessibility_attached());
    assert_eq!(recorder.len(), 1);
    let desktop_bounds = shell
        .viewport_accessibility()
        .expect("mounted subtree")
        .nodes[&10]
        .window_bounds
        .expect("translated bounds");
    assert_eq!(
        desktop_bounds.x,
        shell.layout().web_viewport_rect.x as f32 + 12.0
    );
    assert_eq!(
        desktop_bounds.y,
        shell.layout().web_viewport_rect.y as f32 + 20.0
    );

    // Resizing to Phone with safe-area insets re-translates bounds and publishes a new snapshot.
    shell.update_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(recorder.len(), 2);
    let phone_bounds = shell
        .viewport_accessibility()
        .expect("mounted subtree")
        .nodes[&10]
        .window_bounds
        .expect("retranslated bounds");
    assert_eq!(phone_bounds.x, 12.0);
    assert_eq!(phone_bounds.y, 47.0 + 20.0);

    // Detaching stops further adapter publications while preserving the mounted subtree.
    shell.detach_accessibility_adapter();
    assert!(!shell.is_accessibility_attached());
    shell.handle_input_command(InputEvent::FocusNext);
    assert_eq!(recorder.len(), 2);
    assert!(shell.viewport_accessibility().is_some());
}

#[test]
fn shell_routes_translation_override_and_multi_agent_chat_moderation_commands() {
    use browser_core::TrustLevel;

    use crate::accessibility::RecordingAccessibilityBridge;
    use crate::ai_inspector::{BannedParticipantRecord, ChatModerationAction};
    use crate::input::ShellActionCommand;
    use crate::translation_ui::{AgentTranslationOverrideMode, TranslationOverrideCommand};

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let recorder = RecordingAccessibilityBridge::new();
    shell.set_accessibility_bridge(Box::new(recorder.clone()));
    shell.attach_accessibility_adapter();

    // Default translation override is DefaultEnglish.
    assert_eq!(
        shell.translation_override().active_mode,
        AgentTranslationOverrideMode::DefaultEnglish
    );

    // Switch to OriginalLanguage -> queues UserDirect command and publishes snapshot.
    let orig = shell.set_agent_translation_override_original_language();
    assert_eq!(
        orig,
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::OriginalLanguage,
            intended_trust: TrustLevel::UserDirect,
        }
    );

    // Invalid BCP-47 tag fails closed without queuing a command.
    assert!(
        shell
            .set_agent_translation_override_language("bad tag")
            .is_err()
    );

    // Valid BCP-47 tag canonicalizes and queues UserDirect command.
    let custom = shell
        .set_agent_translation_override_language("zh-hans")
        .expect("zh-Hans");
    assert_eq!(
        custom,
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(
                "zh-Hans".to_owned()
            ),
            intended_trust: TrustLevel::UserDirect,
        }
    );

    // Sync banned participants and emit a UserDirect moderation command.
    shell.sync_multi_agent_banned_participants(vec![BannedParticipantRecord {
        participant_id: "spam-agent-1".to_owned(),
        reason: "Rate limit violation".to_owned(),
    }]);
    let ban_cmd = shell
        .ai_inspector_mut()
        .ban_chat_participant("rogue-2", "Manual ban")
        .expect("ban");
    shell.push_chat_moderation_command(ban_cmd);

    let drained = shell.drain_shell_commands();
    assert_eq!(drained.len(), 3);
    assert!(matches!(
        &drained[0],
        ShellActionCommand::TranslationOverride(
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::OriginalLanguage,
                intended_trust: TrustLevel::UserDirect,
            }
        )
    ));
    assert!(matches!(
        &drained[1],
        ShellActionCommand::TranslationOverride(
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(tag),
                intended_trust: TrustLevel::UserDirect,
            }
        ) if tag == "zh-Hans"
    ));
    assert!(matches!(
        &drained[2],
        ShellActionCommand::MultiAgentChatModeration(cmd)
            if cmd.participant_id == "rogue-2"
                && cmd.action == ChatModerationAction::BanParticipant
                && cmd.intended_trust == TrustLevel::UserDirect
    ));

    let latest = recorder.latest().expect("latest snapshot");
    let tr = latest
        .translation_override
        .expect("translation_override summary");
    assert_eq!(
        tr.active_mode,
        AgentTranslationOverrideMode::UserRequestedLanguage("zh-Hans".to_owned())
    );
    let chat = latest.multi_agent_chat.expect("multi_agent_chat summary");
    assert!(
        chat.banned_participant_ids
            .contains(&"spam-agent-1".to_owned())
    );
    assert!(chat.banned_participant_ids.contains(&"rogue-2".to_owned()));
}

#[test]
fn shell_routes_media_editor_and_metadata_inspector_commands_and_publishes_snapshots() {
    use browser_core::TrustLevel;

    use crate::accessibility::RecordingAccessibilityBridge;
    use crate::input::ShellActionCommand;
    use crate::media_editor_ui::{
        LoadedMediaCaptureSummary, MediaCaptureKind, MediaExportFormatOption,
        MediaFocalAnchorPreset, MediaResizeModeOption, MediaZoomPreset,
        PostCaptureMediaEditCommand,
    };
    use crate::metadata_inspector_ui::{
        FileMetadataInspectorCommand, InspectedFileSummary, MetadataPropertyEntry,
    };

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let recorder = RecordingAccessibilityBridge::new();
    shell.set_accessibility_bridge(Box::new(recorder.clone()));
    shell.attach_accessibility_adapter();

    shell.load_media_capture(LoadedMediaCaptureSummary {
        capture_id: "shot-99".to_owned(),
        kind: MediaCaptureKind::Screenshot,
        source_format: "png".to_owned(),
        source_width: 1440,
        source_height: 900,
        source_fps: None,
        frame_count: None,
    });
    shell
        .media_editor_mut()
        .apply_zoom_preset(MediaZoomPreset::new(
            4.0,
            MediaFocalAnchorPreset::BottomLeft,
        ));
    shell.media_editor_mut().set_target_dimensions(800, 600);
    shell
        .media_editor_mut()
        .set_resize_mode(MediaResizeModeOption::Exact);
    shell
        .media_editor_mut()
        .set_export_format(MediaExportFormatOption::Webp);

    let export_cmd = shell
        .apply_and_export_media_edit()
        .expect("export should succeed");
    let reset_cmd = shell.reset_media_edits().expect("reset should succeed");
    let inspect_cmd = shell
        .request_file_metadata_inspection("/tmp/download.png")
        .expect("inspect should succeed");
    shell.sync_inspected_file_metadata(InspectedFileSummary {
        file_name: "download.png".to_owned(),
        detected_format: "png".to_owned(),
        canonical_extension: "png".to_owned(),
        mime_type: "image/png".to_owned(),
        extension_mismatch: false,
        byte_size: 2048,
        sha256_hex: "0".repeat(64),
        trust_level: TrustLevel::UserDirect,
        provenance_label: "local:download.png".to_owned(),
        properties: vec![MetadataPropertyEntry::new("Resolution", "800x600")],
        embedded_metadata: Vec::new(),
    });
    let clear_cmd = shell.clear_file_metadata_inspection();

    let drained = shell.drain_shell_commands();
    assert_eq!(
        drained,
        vec![
            ShellActionCommand::PostCaptureMediaEdit(export_cmd),
            ShellActionCommand::PostCaptureMediaEdit(reset_cmd),
            ShellActionCommand::FileMetadataInspect(inspect_cmd),
            ShellActionCommand::FileMetadataInspect(clear_cmd),
        ]
    );

    assert!(matches!(
        &drained[0],
        ShellActionCommand::PostCaptureMediaEdit(PostCaptureMediaEditCommand::ApplyAndExport {
            intended_trust: TrustLevel::UserDirect,
            ..
        })
    ));
    assert!(matches!(
        &drained[2],
        ShellActionCommand::FileMetadataInspect(FileMetadataInspectorCommand::InspectFile {
            intended_trust: TrustLevel::UserDirect,
            ..
        })
    ));

    let latest = recorder.latest().expect("latest snapshot");
    assert!(latest.media_editor.is_some());
    assert!(latest.metadata_inspector.is_some());
}

#[test]
fn chat_moderation_action_display_and_shell_announcement_use_plain_language() {
    use browser_core::TrustLevel;

    use crate::{ChatModerationAction, ChatModerationCommand};

    let cases = [
        (
            ChatModerationAction::InspectParticipant,
            "inspect participant",
            "InspectParticipant",
        ),
        (
            ChatModerationAction::BanParticipant,
            "ban participant",
            "BanParticipant",
        ),
        (
            ChatModerationAction::UnbanParticipant,
            "unban participant",
            "UnbanParticipant",
        ),
        (
            ChatModerationAction::SilenceParticipant,
            "silence participant",
            "SilenceParticipant",
        ),
    ];

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    for (action, expected_label, debug_name) in cases {
        assert_eq!(action.label(), expected_label);
        assert_eq!(action.to_string(), expected_label);

        let command = ChatModerationCommand {
            participant_id: "agent-42".to_owned(),
            action,
            reason: None,
            intended_trust: TrustLevel::UserDirect,
        };
        shell.push_chat_moderation_command(command);

        let message = &shell.latest_announcement().message;
        assert_eq!(
            message,
            &format!("Multi-agent chat moderation ({expected_label}) for participant agent-42")
        );
        assert!(
            !message.contains(debug_name),
            "chat moderation announcement leaked raw Debug variant: {message}"
        );
    }
}
