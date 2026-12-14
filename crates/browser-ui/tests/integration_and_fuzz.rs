use browser_core::{
    BrowserConfig, ControlMode, DeviceFormFactor, HandoffController, HandoffReason, HandoffState,
    InMemoryTabManager, TabManager, TaintDecision, ViewportSize,
};
use browser_ui::{
    AccessibleRole, AgentAutonomyLevel, ArrowDirection, ChromeFocusTarget, FocusVisibleMode,
    GranularSettingsModel, HeadlessUiShell, InputEvent, InputOutcome, LayoutMode,
    LayoutScaleMetrics, LivePoliteness, PointerButton, RecordingAccessibilityBridge, Rect,
    ResponsiveLayout, SafeAreaInsets, SafetyPromptActionKind, SafetyPromptModel, ShortcutAction,
    ShortcutBinding, SwipeDirection, UiCommand, UiShell,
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
        assert_eq!(shell_trait.handoff_switch().status_badge, "AI Agent Mode");

        // Transition to WaitingForHuman (Zero-Token Sleep)
        handoff.request_human_intervention(HandoffReason::CircuitBreakerTripped);
        shell_trait.sync_handoff(handoff.state());
        assert_eq!(
            shell_trait.handoff_switch().announcement.politeness,
            LivePoliteness::Assertive
        );

        // Responsive transitions: Tablet -> Phone with safe-area insets
        shell_trait.update_viewport(ViewportSize::new(900, 1200, 2.0), SafeAreaInsets::default());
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
        assert_eq!(
            shell_trait.layout().mode,
            LayoutMode::PhoneCompactSinglePane
        );
    }

    assert_eq!(shell.tab_tree().nodes.len(), 2);
    assert_eq!(shell.url_bar().active_tab_id, Some(child));

    // Open a taint safety prompt, cycle focus, and resolve via keyboard
    let decision = TaintDecision::RequireHumanApproval {
        reason: "Untrusted page requested form submit".to_owned(),
    };
    let prompt =
        SafetyPromptModel::from_taint_decision(&decision, "dom:form#pay").expect("prompt built");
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

    shell
        .settings_mut()
        .disable_shortcut(ShortcutAction::EmergencyStop);
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+Alt+K".to_owned(),
        }),
        InputOutcome::Unhandled
    );

    let mut cfg = BrowserConfig::default();
    shell.settings().apply_to_config(&mut cfg);
    let toml = cfg
        .to_toml()
        .expect("config with shortcuts should serialize");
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
        let layout =
            ResponsiveLayout::from_viewport(ViewportSize::new(width, height, scale), safe_area);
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

#[test]
fn integration_desktop_and_tablet_pointer_routing_and_centered_safety_prompt() {
    let mut tabs = InMemoryTabManager::new("desktop-pointer");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let child = tabs
        .create_child_tab(root, "https://docs.rs/")
        .expect("child tab");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());

    // Primary click on docked tab sidebar child row selects child tab.
    let child_row = shell.tab_row_rect(1).expect("child row");
    let (cx, cy) = child_row.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: cx,
            y: cy,
            button: PointerButton::Primary,
        }),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: child })
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabItem(child)
    );
    assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);

    // Primary click on address bar focuses URL bar.
    let (ux, uy) = shell.layout().address_bar_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: ux,
            y: uy,
            button: PointerButton::Primary,
        }),
        InputOutcome::Command(UiCommand::FocusUrlBar)
    );
    assert!(shell.url_bar().is_focused);

    // Primary click on handoff switch and settings button focus those landmarks.
    let (hx, hy) = shell.layout().handoff_switch_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: hx,
            y: hy,
            button: PointerButton::Primary,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::HandoffSwitch,
        }
    );
    let (set_x, set_y) = shell.layout().settings_button_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: set_x,
            y: set_y,
            button: PointerButton::Primary,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SettingsPanel,
        }
    );

    // Open centered modal safety prompt and resolve Approve via primary click.
    let decision = TaintDecision::RequireHumanApproval {
        reason: "Untrusted form action".to_owned(),
    };
    let prompt =
        SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout").expect("prompt");
    let geom = prompt.compute_layout(&shell.layout());
    shell.open_safety_prompt(prompt);

    // Clicking inside dialog header (non-button) is captured as Unhandled (does not fall through).
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: (geom.dialog_rect.x + 8) as f32,
            y: (geom.dialog_rect.y + 8) as f32,
            button: PointerButton::Primary,
        }),
        InputOutcome::Unhandled
    );
    assert!(shell.active_safety_prompt().is_some());

    // Clicking Approve (action 1) resolves and closes prompt.
    let (ax, ay) = geom.action_rects[1].center();
    assert_eq!(
        shell.handle_input_command(InputEvent::PointerClick {
            x: ax,
            y: ay,
            button: PointerButton::Primary,
        }),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::Approve,
        })
    );
    assert!(shell.active_safety_prompt().is_none());
}

#[test]
fn integration_phone_drawer_toggle_and_form_factor_override() {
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
    assert_eq!(shell.layout().mode, LayoutMode::PhoneCompactSinglePane);
    assert!(!shell.layout().show_tab_sidebar);

    // Tap the bottom bar tab drawer toggle to open and then close the drawer.
    let (tx, ty) = shell.layout().tab_drawer_toggle_rect.center();
    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: tx,
            y: ty,
            finger_id: 1,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree,
        }
    );
    assert!(shell.is_tab_drawer_open());

    assert_eq!(
        shell.handle_input_command(InputEvent::TouchTap {
            x: tx,
            y: ty,
            finger_id: 1,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::WebViewport,
        }
    );
    assert!(!shell.is_tab_drawer_open());
}

#[test]
fn fuzz_non_finite_and_extreme_coordinates_across_geometry_and_touch_routing() {
    let mut rng = SplitMix64::new(0x00DE_ADBE_EF12_3456);
    let mut tabs = InMemoryTabManager::new("extreme-fuzz");
    let root = tabs.create_tab("https://example.org/root").expect("root");
    let _child = tabs
        .create_child_tab(root, "https://example.org/child")
        .expect("child");

    let extreme_coords: [f32; 12] = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        -1.0,
        -1e30,
        0.0,
        f32::MIN_POSITIVE,
        f32::MAX,
        f32::MIN,
        (u32::MAX as f32),
        1e20,
    ];

    let extreme_viewports = [
        ViewportSize {
            width: 0,
            height: 0,
            scale_factor: f32::NAN,
        },
        ViewportSize::new(1, 1, 1.0),
        ViewportSize::new(32, 32, 1.0),
        ViewportSize::new(390, 844, 3.0),
        ViewportSize::new(u32::MAX, u32::MAX, 10.0),
    ];

    let overrides = [
        None,
        Some(DeviceFormFactor::Phone),
        Some(DeviceFormFactor::Tablet),
        Some(DeviceFormFactor::Desktop),
    ];

    let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::CircuitBreakerTripped);

    for &vp in &extreme_viewports {
        for &ov in &overrides {
            let layout = ResponsiveLayout::from_viewport_with_override(
                vp,
                SafeAreaInsets {
                    top: u32::MAX,
                    bottom: u32::MAX,
                    left: u32::MAX,
                    right: u32::MAX,
                },
                ov,
            );
            let _ = prompt.compute_layout(&layout);

            for &x in &extreme_coords {
                for &y in &extreme_coords {
                    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
                        assert!(!layout.address_bar_rect.contains(x, y));
                        assert!(!Rect::new(0, 0, u32::MAX, u32::MAX).contains(x, y));
                    } else {
                        let _ = layout.address_bar_rect.contains(x, y);
                    }
                    let _ = prompt.hit_test_action(&layout, x, y);
                }
            }
        }
    }

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(390, 844, 3.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());

    for idx in 0..400 {
        if idx % 20 == 0 {
            shell.open_safety_prompt(prompt.clone());
        }
        let x = if idx % 3 == 0 {
            extreme_coords[rng.next_usize(extreme_coords.len())]
        } else {
            f32::from_bits(rng.next_u64() as u32)
        };
        let y = if idx % 3 == 0 {
            extreme_coords[rng.next_usize(extreme_coords.len())]
        } else {
            f32::from_bits(rng.next_u64() as u32)
        };

        let _ = shell.handle_input_command(InputEvent::TouchTap {
            x,
            y,
            finger_id: (idx % 4) as u32,
        });
        let _ = shell.handle_input_command(InputEvent::PointerClick {
            x,
            y,
            button: PointerButton::Primary,
        });
        let _ = shell.handle_input_command(InputEvent::TouchSwipe {
            direction: match idx % 4 {
                0 => SwipeDirection::Left,
                1 => SwipeDirection::Right,
                2 => SwipeDirection::Up,
                _ => SwipeDirection::Down,
            },
            distance_px: x,
        });
    }
}

#[test]
fn integration_shell_200_percent_zoom_and_hidpi_relayout_flow() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1440, 900, 2.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let initial = shell.layout();
    assert_eq!(initial.mode, LayoutMode::DesktopMultiPane);
    assert_eq!(
        initial.scale_metrics,
        LayoutScaleMetrics {
            scale_factor: 2.0,
            font_scale: 1.0,
            chrome_font_size_px: 14.0,
            chrome_bar_height_px: 40,
            min_touch_target_physical_px: 64,
        }
    );

    // Enable 200% text zoom in settings without calling update_viewport.
    let mut settings = shell.settings().clone();
    settings.font_scale = 2.0;
    shell.update_settings(settings);

    let zoomed = shell.layout();
    assert_eq!(zoomed.mode, LayoutMode::DesktopMultiPane);
    assert_eq!(zoomed.min_touch_target_px, 64);
    assert!((zoomed.scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
    assert!((zoomed.scale_metrics.chrome_font_size_px - 28.0).abs() < f32::EPSILON);
    assert_eq!(
        zoomed.scale_metrics.chrome_bar_height_px,
        zoomed.chrome_bar_rect.height
    );
    assert!(zoomed.scale_metrics.chrome_bar_height_px > initial.scale_metrics.chrome_bar_height_px);
    assert_eq!(zoomed.scale_metrics.min_touch_target_physical_px, 128);
    assert!(zoomed.safe_area_rect.contains_rect(&zoomed.chrome_bar_rect));
    assert!(
        zoomed
            .safe_area_rect
            .contains_rect(&zoomed.web_viewport_rect)
    );
    assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.web_viewport_rect));

    // Move to a 3x HiDPI display: logical zoom persists, physical target scales by 3x.
    shell.update_viewport(ViewportSize::new(1440, 900, 3.0), SafeAreaInsets::default());
    let hidpi_3x = shell.layout();
    assert_eq!(hidpi_3x.min_touch_target_px, 64);
    assert_eq!(hidpi_3x.scale_metrics.min_touch_target_physical_px, 192);
}

#[test]
fn fuzz_responsive_layout_scale_metrics_and_non_overlapping_invariants() {
    let mut rng = SplitMix64::new(0x5CA1_E001_2026_0001);
    let edge_scales = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -10.0,
        0.0,
        0.5,
        1.0,
        1.5,
        2.0,
        3.0,
        10.0,
        50.0,
    ];

    for idx in 0..300 {
        let width = if idx % 10 == 0 {
            (rng.next_u64() % 16) as u32
        } else {
            ((rng.next_u64() % 2560) + 1) as u32
        };
        let height = if idx % 10 == 0 {
            (rng.next_u64() % 16) as u32
        } else {
            ((rng.next_u64() % 1600) + 1) as u32
        };
        let scale_factor = edge_scales[rng.next_usize(edge_scales.len())];
        let font_scale = edge_scales[rng.next_usize(edge_scales.len())];
        let safe_area = SafeAreaInsets {
            top: (rng.next_u64() % 120) as u32,
            bottom: (rng.next_u64() % 120) as u32,
            left: (rng.next_u64() % 80) as u32,
            right: (rng.next_u64() % 80) as u32,
        };

        let layout = ResponsiveLayout::from_viewport_and_font_scale(
            ViewportSize {
                width,
                height,
                scale_factor,
            },
            safe_area,
            None,
            font_scale,
        );

        assert!(layout.scale_metrics.scale_factor.is_finite());
        assert!((1.0..=10.0).contains(&layout.scale_metrics.scale_factor));
        assert!(layout.scale_metrics.font_scale.is_finite());
        assert!((0.5..=3.0).contains(&layout.scale_metrics.font_scale));
        assert!(layout.scale_metrics.chrome_font_size_px.is_finite());
        assert!(layout.min_touch_target_px >= 24);
        assert_eq!(
            layout.scale_metrics.chrome_bar_height_px,
            layout.chrome_bar_rect.height
        );

        assert!(layout.safe_area_rect.contains_rect(&layout.chrome_bar_rect));
        assert!(
            layout
                .safe_area_rect
                .contains_rect(&layout.web_viewport_rect)
        );
        assert!(
            layout
                .safe_area_rect
                .contains_rect(&layout.tab_sidebar_rect)
        );
        assert!(!layout.chrome_bar_rect.intersects(&layout.web_viewport_rect));
        assert!(!layout.chrome_bar_rect.intersects(&layout.tab_sidebar_rect));
        if layout.show_tab_sidebar {
            assert!(
                !layout
                    .tab_sidebar_rect
                    .intersects(&layout.web_viewport_rect)
            );
        }

        let controls = [
            layout.tab_drawer_toggle_rect,
            layout.address_bar_rect,
            layout.handoff_switch_rect,
            layout.emergency_stop_rect,
            layout.settings_button_rect,
        ];
        for (i, ctrl) in controls.iter().enumerate() {
            assert!(layout.chrome_bar_rect.contains_rect(ctrl));
            for other in &controls[i + 1..] {
                assert!(!ctrl.intersects(other));
            }
        }
    }
}

#[test]
fn wcag_preferences_bcp47_and_accessibility_bridge_integrate_end_to_end() {
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.prefers_reduced_motion = true;
    cfg.accessibility.ui_language = "es-419".to_owned();
    let toml = cfg.to_toml().expect("config serializes");
    let parsed_cfg = BrowserConfig::from_toml(&toml).expect("config parses and validates");

    let mut tabs = InMemoryTabManager::new("wcag-integration");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let child = tabs
        .create_child_tab(root, "https://docs.rs/")
        .expect("child tab");

    let mut handoff = HandoffController::new(ControlMode::HumanGui, true);
    let mut shell = HeadlessUiShell::from_config(
        ViewportSize::new(1440, 900, 1.0),
        handoff.state(),
        &parsed_cfg,
    );
    let bridge = RecordingAccessibilityBridge::new();
    shell.set_accessibility_bridge(Box::new(bridge.clone()));

    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(bridge.len(), 1);
    let snap = bridge.latest().expect("tabs snapshot");
    assert_eq!(snap.lang, "es-419");
    assert!(snap.prefers_reduced_motion);
    assert_eq!(snap.tab_tree.lang, "es-419");
    assert_eq!(snap.tab_tree.node(child).expect("child").lang, "es-419");
    assert_eq!(snap.url_bar.lang, "es-419");

    // Keyboard focus transition publishes a new snapshot.
    assert_eq!(
        shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree
        }
    );
    assert_eq!(bridge.len(), 2);
    assert_eq!(
        bridge.latest().expect("focus snapshot").focus.active_target,
        ChromeFocusTarget::TabTree
    );

    // Handoff transition publishes an assertive snapshot in the active language.
    handoff.request_human_intervention(HandoffReason::CircuitBreakerTripped);
    shell.sync_handoff(handoff.state());
    assert_eq!(bridge.len(), 3);
    let snap_handoff = bridge.latest().expect("handoff snapshot");
    assert_eq!(snap_handoff.handoff_switch.lang, "es-419");
    assert_eq!(
        snap_handoff.latest_announcement.politeness,
        LivePoliteness::Assertive
    );

    // Open and dismiss safety prompt through keyboard input.
    let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::CircuitBreakerTripped);
    shell.open_safety_prompt(prompt);
    assert_eq!(bridge.len(), 4);
    assert_eq!(
        bridge
            .latest()
            .expect("open prompt snapshot")
            .safety_prompt
            .expect("prompt")
            .lang,
        "es-419"
    );

    assert_eq!(
        shell.handle_input_command(InputEvent::DismissOverlay),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert_eq!(bridge.len(), 5);
    assert!(
        bridge
            .latest()
            .expect("dismiss snapshot")
            .safety_prompt
            .is_none()
    );

    // Update settings with invalid ui_language falls back safely to en-US, while valid tag updates all models.
    let mut bad_settings = shell.settings().clone();
    bad_settings.ui_language = "bad_tag!".to_owned();
    shell.update_settings(bad_settings);
    assert_eq!(bridge.len(), 6);
    assert_eq!(bridge.latest().expect("fallback snapshot").lang, "en-US");

    let mut jp_settings = shell.settings().clone();
    jp_settings.ui_language = "ja-JP".to_owned();
    jp_settings.prefers_reduced_motion = false;
    shell.update_settings(jp_settings);
    assert_eq!(bridge.len(), 7);
    let snap_jp = bridge.latest().expect("jp snapshot");
    assert_eq!(snap_jp.lang, "ja-JP");
    assert!(!snap_jp.prefers_reduced_motion);
    assert_eq!(snap_jp.tab_tree.lang, "ja-JP");
    assert_eq!(snap_jp.url_bar.lang, "ja-JP");
    assert_eq!(snap_jp.handoff_switch.lang, "ja-JP");
    assert_eq!(snap_jp.latest_announcement.lang, "ja-JP");
}
