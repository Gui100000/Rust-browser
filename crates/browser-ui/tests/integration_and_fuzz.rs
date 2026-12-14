use browser_core::{
    BrowserConfig, ControlMode, HandoffController, HandoffReason, HandoffState,
    InMemoryTabManager, TabManager, TaintDecision, ViewportSize,
};
use browser_ui::{
    AccessibleRole, AgentAutonomyLevel, ArrowDirection, ChromeFocusTarget, FocusVisibleMode,
    GranularSettingsModel, HeadlessUiShell, InputEvent, InputOutcome, LayoutMode, LivePoliteness,
    PointerButton, ResponsiveLayout, SafeAreaInsets, SafetyPromptActionKind, SafetyPromptModel,
    ShortcutAction, ShortcutBinding, SwipeDirection, UiCommand, UiShell,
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

#[test]
fn responsive_shell_integrates_tabs_handoff_settings_and_safety_prompts() {
    let mut tabs = InMemoryTabManager::new("ui-integration");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let child = tabs
        .create_child_tab(root, "https://docs.rs/")
        .expect("child tab");

    let mut handoff = HandoffController::new(ControlMode::AutonomousAgent, true);
    let mut shell = HeadlessUiShell::new(ViewportSize::new(1440, 900, 1.0), handoff.state());
    assert_eq!(shell.layout().mode, LayoutMode::DesktopMultiPane);

    // Sync tabs and handoff via UiShell trait boundary
    {
        let shell_trait: &mut dyn UiShell = &mut shell;
        shell_trait.sync_tabs(&tabs.list_tabs());
        assert_eq!(
            shell_trait.handoff_switch().status_badge,
            "AI Agent Mode"
        );

        // Transition to WaitingForHuman (Zero-Token Sleep)
        handoff.request_human_intervention(HandoffReason::CircuitBreakerTripped);
        shell_trait.sync_handoff(handoff.state());
        assert_eq!(
            shell_trait.handoff_switch().announcement.politeness,
            LivePoliteness::Assertive
        );

        // Responsive transitions: Tablet -> Phone with safe-area insets
        shell_trait.update_viewport(
            ViewportSize::new(900, 1200, 2.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(shell_trait.layout().mode, LayoutMode::TabletSplitView);

        shell_trait.update_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(shell_trait.layout().mode, LayoutMode::PhoneCompactSinglePane);
    }

    assert_eq!(shell.tab_tree().nodes.len(), 2);
    assert_eq!(shell.url_bar().active_tab_id, Some(child));

    // Open a taint safety prompt, cycle focus, and resolve via keyboard
    let decision = TaintDecision::RequireHumanApproval {
        reason: "Untrusted page requested form submit".to_owned(),
    };
    let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#pay")
        .expect("prompt built");
    assert_eq!(prompt.role, AccessibleRole::AlertDialog);
    shell.open_safety_prompt(prompt);
    assert!(shell.focus_state().overlay_active);

    assert_eq!(
        shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptAction(1)
        }
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::Approve
        })
    );
    assert!(shell.active_safety_prompt().is_none());

    // Remap and disable shortcuts, and round-trip settings with BrowserConfig
    shell.settings_mut().autonomy_level = AgentAutonomyLevel::ReadOnly;
    shell.settings_mut().remap_shortcut(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("K", true, true, false, false),
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Alt+K".to_owned(),
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());

    shell.settings_mut().disable_shortcut(ShortcutAction::EmergencyStop);
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Alt+K".to_owned(),
        }),
        InputOutcome::Unhandled
    );

    let mut cfg = BrowserConfig::default();
    shell.settings().apply_to_config(&mut cfg);
    let toml = cfg.to_toml().expect("config with shortcuts should serialize");
    let reloaded_cfg =
        BrowserConfig::from_toml(&toml).expect("config with shortcuts should deserialize");
    let rebuilt = GranularSettingsModel::from_config(&reloaded_cfg);
    assert_eq!(rebuilt.adblock_enabled, shell.settings().adblock_enabled);
    assert_eq!(
        rebuilt.strict_taint_firewall,
        shell.settings().strict_taint_firewall
    );
    assert_eq!(
        rebuilt.zero_token_sleep_enabled,
        shell.settings().zero_token_sleep_enabled
    );
    assert_eq!(rebuilt.shortcuts, shell.settings().shortcuts);
    assert_eq!(rebuilt.shortcuts.resolve_combo("Ctrl+Alt+K"), None);
    assert_eq!(rebuilt.shortcuts.resolve_combo("Cmd+Alt+K"), None);
    assert_eq!(
        rebuilt.shortcuts.resolve_combo("Cmd+B"),
        Some(ShortcutAction::ToggleTabSidebar)
    );
    assert_eq!(
        rebuilt.shortcuts.resolve_combo("Cmd+L"),
        Some(ShortcutAction::FocusUrlBar)
    );
}

#[test]
fn fuzz_ui_layout_inputs_and_settings_never_panic() {
    let mut rng = SplitMix64::new(0x0042_524f_5753_5549);

    let mut tabs = InMemoryTabManager::new("ui-fuzz");
    let t1 = tabs.create_tab("https://example.org/1").expect("tab 1");
    let _t2 = tabs
        .create_child_tab(t1, "https://example.org/2")
        .expect("tab 2");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 720, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());

    let combos = [
        "",
        "Ctrl+L",
        "Cmd+L",
        "Ctrl+B",
        "Escape",
        "Ctrl+Shift+Escape",
        "++++",
        "Alt+Option+Meta+UnknownKey",
        "🦀+L",
    ];
    let arrows = [
        ArrowDirection::Up,
        ArrowDirection::Down,
        ArrowDirection::Left,
        ArrowDirection::Right,
    ];
    let swipes = [
        SwipeDirection::Left,
        SwipeDirection::Right,
        SwipeDirection::Up,
        SwipeDirection::Down,
    ];
    let buttons = [
        PointerButton::Primary,
        PointerButton::Secondary,
        PointerButton::Middle,
    ];

    for _ in 0..600 {
        let width = (rng.next_u64() % 4096) as u32;
        let height = (rng.next_u64() % 4096) as u32;
        let scale = f32::from_bits(rng.next_u64() as u32);
        let safe_area = SafeAreaInsets {
            top: (rng.next_u64() % 200) as u32,
            bottom: (rng.next_u64() % 200) as u32,
            left: (rng.next_u64() % 200) as u32,
            right: (rng.next_u64() % 200) as u32,
        };
        let layout = ResponsiveLayout::from_viewport(ViewportSize::new(width, height, scale), safe_area);
        assert!(!layout.focus_landmarks().is_empty());
        shell.update_viewport(ViewportSize::new(width, height, scale), safe_area);

        let event = match rng.next_usize(10) {
            0 => InputEvent::FocusNext,
            1 => InputEvent::FocusPrevious,
            2 => InputEvent::ArrowMove {
                direction: arrows[rng.next_usize(arrows.len())],
            },
            3 => InputEvent::ActivateFocused,
            4 => InputEvent::DismissOverlay,
            5 => InputEvent::EmergencyStopHotkey,
            6 => InputEvent::KeyboardShortcut {
                combo: combos[rng.next_usize(combos.len())].to_owned(),
            },
            7 => InputEvent::PointerClick {
                x: f32::from_bits(rng.next_u64() as u32),
                y: f32::from_bits(rng.next_u64() as u32),
                button: buttons[rng.next_usize(buttons.len())],
            },
            8 => InputEvent::TouchTap {
                x: 10.0,
                y: 20.0,
                finger_id: (rng.next_u64() % 10) as u32,
            },
            _ => InputEvent::TouchSwipe {
                direction: swipes[rng.next_usize(swipes.len())],
                distance_px: (rng.next_u64() % 500) as f32,
            },
        };
        let _ = shell.handle_input_command(event);
        assert!(matches!(
            shell.focus_state().focus_visible,
            FocusVisibleMode::Keyboard | FocusVisibleMode::Pointer
        ));

        let settings = GranularSettingsModel {
            font_scale: f32::from_bits(rng.next_u64() as u32),
            ..GranularSettingsModel::default()
        };
        let sanitized = settings.sanitized_font_scale();
        assert!(sanitized.is_finite());
        assert!((0.5..=3.0).contains(&sanitized));
    }
}
