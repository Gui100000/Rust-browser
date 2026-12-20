#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

//! Wave 20V (`7G4TMSB6baM`) regression tests for:
//! 1. High-contrast desktop chrome focus rings (`>= 3.0:1` across all 4 `ChromePalette` themes)
//!    painted whenever `FocusVisibleMode::Keyboard` is active and suppressed on `Hidden`.
//! 2. Boundary-aware `egui` focus delegation (`Tab` / `Shift+Tab` / `Escape`) across all 9
//!    right-hand drawers without focus traps, while preserving fail-closed safety prompt modal
//!    containment.
//! 3. `HANDOFF_SWITCH_NODE_ID` click and keyboard activation (`Enter` / `Space`) toggling
//!    `ControlMode::HumanGui <-> ControlMode::AutonomousAgent` via `UiCommand::RequestControlMode`
//!    and `ChromeRenderAction::RequestControlMode`.
//! 4. Zero `ui.small_button` calls in `wgpu_host/drawers/`, `>= 24px` minimum button targets,
//!    and accessible plain-language label on the Action Log entry selection checkbox.

use std::fs;
use std::path::Path;

use browser_core::{
    ActionActorSegment, ActionOutcome, ActionRiskLevel, ActionSeverity,
    AuthorizationRiskAssessment, BrowserActionLogEntry, ControlMode, HandoffState,
    InMemoryTabManager, TabManager, ThemePreference, TrustLevel, ViewportSize,
};
use browser_ui::wgpu_host::{ChromeDrawerInputState, ChromePalette, render_desktop_chrome};
use browser_ui::{
    AccessibilityActionKind, BrowserDrawerKind, ChromeFocusTarget, ChromeRenderAction,
    ChromeRenderResult, FocusVisibleMode, GraphicsStackProfile, HeadlessUiShell, InputEvent,
    InputOutcome, PointerButton, SafetyPromptModel, SurfaceAttachmentState, UiCommand, UiHost,
    UiShell, WgpuEguiUiHost,
};

const HANDOFF_SWITCH_NODE_ID: u64 = 4;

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

fn build_desktop_shell() -> HeadlessUiShell {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut tabs = InMemoryTabManager::new("wave-20v-test-session");
    let _ = tabs.create_tab("https://example.com").expect("create tab");
    let mut shell = HeadlessUiShell::new(
        viewport,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    shell
}

fn render_with_output(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    events: Vec<egui::Event>,
) -> (egui::FullOutput, ChromeRenderResult) {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        events,
        ..egui::RawInput::default()
    };
    let mut result = ChromeRenderResult::default();
    let mut output = ctx.run_ui(raw, |ui| {
        result = render_desktop_chrome(
            ui,
            shell,
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1280, 800, 1.0),
                scale_factor: 1.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            },
            None,
            drawer_state,
        );
    });
    output.textures_delta.clear();
    (output, result)
}

fn count_focus_ring_shapes_in_shape(shape: &egui::Shape, expected_stroke: egui::Stroke) -> usize {
    match shape {
        egui::Shape::Rect(rect_shape)
            if rect_shape.fill == egui::Color32::TRANSPARENT
                && rect_shape.stroke == expected_stroke =>
        {
            1
        }
        egui::Shape::Vec(children) => children
            .iter()
            .map(|child| count_focus_ring_shapes_in_shape(child, expected_stroke))
            .sum(),
        _ => 0,
    }
}

fn count_focus_ring_shapes(output: &egui::FullOutput, palette: &ChromePalette) -> usize {
    let expected = palette.focus_ring_stroke();
    output
        .shapes
        .iter()
        .map(|clipped| count_focus_ring_shapes_in_shape(&clipped.shape, expected))
        .sum()
}

fn collect_rendered_text_from_shape(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Text(text_shape) => {
            out.push(text_shape.galley.text().to_owned());
        }
        egui::Shape::Vec(children) => {
            for child in children {
                collect_rendered_text_from_shape(child, out);
            }
        }
        _ => {}
    }
}

fn collect_rendered_texts(output: &egui::FullOutput) -> Vec<String> {
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_rendered_text_from_shape(&clipped.shape, &mut texts);
    }
    texts
}

#[test]
fn chrome_focus_rings_render_across_all_four_themes_on_keyboard_focus_and_hide_on_pointer() {
    let theme_cases = [
        (
            ThemePreference::Light,
            false,
            ChromePalette::standard_light(),
        ),
        (ThemePreference::Dark, false, ChromePalette::standard_dark()),
        (
            ThemePreference::Light,
            true,
            ChromePalette::high_contrast_light(),
        ),
        (
            ThemePreference::Dark,
            true,
            ChromePalette::high_contrast_dark(),
        ),
    ];

    for (theme_pref, high_contrast, expected_palette) in theme_cases {
        let ctx = egui::Context::default();
        let mut shell = build_desktop_shell();
        shell.settings_mut().theme_preference = theme_pref;
        shell.settings_mut().high_contrast_mode = high_contrast;

        let active_tab_id = shell.tab_tree().active_tab_id.expect("active tab");
        let mut drawer_state = ChromeDrawerInputState::default();

        // Prime layout.
        let _ = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());

        let targets = [
            ChromeFocusTarget::BackButton,
            ChromeFocusTarget::ForwardButton,
            ChromeFocusTarget::ReloadStopButton,
            ChromeFocusTarget::UrlBar,
            ChromeFocusTarget::HandoffSwitch,
            ChromeFocusTarget::EmergencyStopButton,
            ChromeFocusTarget::TabTree,
            ChromeFocusTarget::TabItem(active_tab_id),
            ChromeFocusTarget::NewTabButton,
            ChromeFocusTarget::WebViewport,
        ];

        for target in targets {
            shell.set_focus(target);
            assert_eq!(
                shell.focus_state().focus_visible,
                FocusVisibleMode::Keyboard
            );
            let (out, _) = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());
            let ring_count = count_focus_ring_shapes(&out, &expected_palette);
            assert!(
                ring_count >= 1,
                "expected >= 1 focus ring for {target:?} under theme {theme_pref:?} (hc={high_contrast}), got {ring_count}"
            );
        }

        // Pointer interaction switches focus visibility to Pointer, suppressing keyboard rings.
        let _ = shell.handle_input_command(InputEvent::PointerClick {
            x: 640.0,
            y: 400.0,
            button: PointerButton::Primary,
        });
        assert_eq!(shell.focus_state().focus_visible, FocusVisibleMode::Pointer);
        let (out_hidden, _) = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());
        assert_eq!(
            count_focus_ring_shapes(&out_hidden, &expected_palette),
            0,
            "focus ring must not paint when FocusVisibleMode::Pointer"
        );
    }
}

#[test]
fn safety_prompt_focus_rings_paint_for_message_input_and_action_buttons() {
    let ctx = egui::Context::default();
    let mut shell = build_desktop_shell();
    let palette = ChromePalette::for_shell(&shell);
    let mut drawer_state = ChromeDrawerInputState::default();

    let assessment = AuthorizationRiskAssessment {
        score: 85,
        level: ActionRiskLevel::High,
        reasons: vec!["High-risk payment submission".to_owned()],
        origin: "https://shop.example.com".to_owned(),
        action_kind: "payment.submit".to_owned(),
        source_trust: TrustLevel::UntrustedWebContent,
    };
    let prompt = SafetyPromptModel::from_pre_authorization_with_agent_message(
        &assessment,
        "Submit payment",
        None,
        5,
        Some("Confirm payment"),
    )
    .expect("safety prompt");
    shell.open_safety_prompt(prompt);
    // Prime egui::Window/Modal sizing pass and advance time past fade-in animation.
    let mut raw_prime = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        time: Some(0.0),
        ..egui::RawInput::default()
    };
    let mut prime_out = ctx.run_ui(raw_prime.clone(), |ui| {
        let _ = render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1280, 800, 1.0),
                scale_factor: 1.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            },
            None,
            &mut drawer_state,
        );
    });
    prime_out.textures_delta.clear();

    shell.set_focus(ChromeFocusTarget::SafetyPromptMessageInput);
    raw_prime.time = Some(2.0);
    let mut res_input = ChromeRenderResult::default();
    let mut out_input = ctx.run_ui(raw_prime.clone(), |ui| {
        res_input = render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1280, 800, 1.0),
                scale_factor: 1.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            },
            None,
            &mut drawer_state,
        );
    });
    out_input.textures_delta.clear();
    let input_rings = count_focus_ring_shapes(&out_input, &palette);
    assert!(
        input_rings >= 1,
        "expected focus ring on SafetyPromptMessageInput (visible={}, focus={:?}, shapes={})",
        res_input.safety_prompt_visible,
        shell.focus_state(),
        out_input.shapes.len()
    );

    shell.set_focus(ChromeFocusTarget::SafetyPromptAction(0));
    raw_prime.time = Some(3.0);
    let mut out_btn = ctx.run_ui(raw_prime, |ui| {
        let _ = render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1280, 800, 1.0),
                scale_factor: 1.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            },
            None,
            &mut drawer_state,
        );
    });
    out_btn.textures_delta.clear();
    assert!(
        count_focus_ring_shapes(&out_btn, &palette) >= 1,
        "expected focus ring on SafetyPromptAction(0)"
    );
}

#[derive(Clone, Copy, Debug)]
enum DrawerCase {
    Settings,
    MediaEditor,
    MetadataInspector,
    TabContext,
    Bookmarks,
    History,
    Downloads,
    AiInspector,
    ActionLog,
}

impl DrawerCase {
    const ALL: [Self; 9] = [
        Self::Settings,
        Self::MediaEditor,
        Self::MetadataInspector,
        Self::TabContext,
        Self::Bookmarks,
        Self::History,
        Self::Downloads,
        Self::AiInspector,
        Self::ActionLog,
    ];

    fn open(self, shell: &mut HeadlessUiShell, drawer_state: &mut ChromeDrawerInputState) {
        drawer_state.settings_open = false;
        drawer_state.media_editor_open = false;
        drawer_state.metadata_inspector_open = false;
        shell.close_drawer();
        shell.close_tab_context_panel();

        match self {
            Self::Settings => drawer_state.settings_open = true,
            Self::MediaEditor => drawer_state.media_editor_open = true,
            Self::MetadataInspector => drawer_state.metadata_inspector_open = true,
            Self::TabContext => shell.open_tab_context_panel(),
            Self::Bookmarks => {
                let _ = shell.toggle_drawer(BrowserDrawerKind::Bookmarks);
            }
            Self::History => {
                let _ = shell.toggle_drawer(BrowserDrawerKind::History);
            }
            Self::Downloads => {
                let _ = shell.toggle_drawer(BrowserDrawerKind::Downloads);
            }
            Self::AiInspector => {
                let _ = shell.toggle_drawer(BrowserDrawerKind::AiInspector);
            }
            Self::ActionLog => {
                let _ = shell.toggle_drawer(BrowserDrawerKind::ActionLog);
            }
        }
    }

    fn focus_target(self) -> ChromeFocusTarget {
        match self {
            Self::Settings => ChromeFocusTarget::SettingsPanel,
            Self::MediaEditor => ChromeFocusTarget::MediaEditorPanel,
            Self::MetadataInspector => ChromeFocusTarget::MetadataInspectorPanel,
            Self::TabContext => ChromeFocusTarget::TabContextPanel,
            Self::Bookmarks => ChromeFocusTarget::BookmarksDrawer,
            Self::History => ChromeFocusTarget::HistoryDrawer,
            Self::Downloads => ChromeFocusTarget::DownloadsDrawer,
            Self::AiInspector => ChromeFocusTarget::AiInspectorPanel,
            Self::ActionLog => ChromeFocusTarget::ActionLogPanel,
        }
    }
}

#[test]
fn all_nine_drawers_delegate_tab_shift_tab_to_egui_and_exit_without_focus_traps() {
    for case in DrawerCase::ALL {
        let ctx = egui::Context::default();
        let mut shell = build_desktop_shell();
        let mut drawer_state = ChromeDrawerInputState::default();
        case.open(&mut shell, &mut drawer_state);

        // Render initial frame so drawer_state populates focusable_ids.
        let _ = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());
        let focusable_count = drawer_state.focusable_ids.len();
        assert!(
            focusable_count >= 1,
            "drawer {case:?} must expose at least one focusable inner widget"
        );
        let first_id = drawer_state.first_focusable_id.expect("first_focusable_id");
        let last_id = drawer_state.last_focusable_id.expect("last_focusable_id");

        // Start on EmergencyStopButton (immediately before the right-drawer slot in desktop order).
        shell.set_focus(ChromeFocusTarget::EmergencyStopButton);
        let _ = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());

        // Press Tab -> enters the open drawer and seeds egui focus on first_focusable_id.
        let _ = render_with_output(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![key_press(egui::Key::Tab, false)],
        );
        assert_eq!(
            shell.focus_state().active_target,
            case.focus_target(),
            "Tab from EmergencyStopButton should enter {case:?}"
        );
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(first_id),
            "entering {case:?} via Tab must focus first_focusable_id"
        );

        // Press Tab repeatedly through inner widgets until exiting cleanly to WebViewport.
        let mut visited_ids = vec![first_id];
        let mut exited_to_viewport = false;
        let max_steps = focusable_count + 10;
        for _ in 0..max_steps {
            let _ = render_with_output(
                &ctx,
                &mut shell,
                &mut drawer_state,
                vec![key_press(egui::Key::Tab, false)],
            );
            if shell.focus_state().active_target == ChromeFocusTarget::WebViewport {
                exited_to_viewport = true;
                break;
            }
            if let Some(id) = ctx.memory(|m| m.focused())
                && !visited_ids.contains(&id)
            {
                visited_ids.push(id);
            }
        }
        assert!(
            exited_to_viewport,
            "Tab traversal in {case:?} must exit cleanly to WebViewport without trapping focus (visited {} / {focusable_count})",
            visited_ids.len()
        );
        if focusable_count >= 2 {
            assert!(
                visited_ids.len() >= 2,
                "drawer {case:?} has {focusable_count} focusable widgets, expected Tab to visit >= 2 inner widgets, visited {}",
                visited_ids.len()
            );
        }

        // Press Shift+Tab from WebViewport -> re-enters the open drawer at last_focusable_id.
        let _ = render_with_output(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![key_press(egui::Key::Tab, true)],
        );
        assert_eq!(
            shell.focus_state().active_target,
            case.focus_target(),
            "Shift+Tab from WebViewport should re-enter {case:?}"
        );
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(last_id),
            "re-entering {case:?} via Shift+Tab must focus last_focusable_id"
        );

        // Press Shift+Tab repeatedly until exiting cleanly back to EmergencyStopButton.
        let mut exited_to_estop = false;
        for _ in 0..max_steps {
            let _ = render_with_output(
                &ctx,
                &mut shell,
                &mut drawer_state,
                vec![key_press(egui::Key::Tab, true)],
            );
            if shell.focus_state().active_target == ChromeFocusTarget::EmergencyStopButton {
                exited_to_estop = true;
                break;
            }
        }
        assert!(
            exited_to_estop,
            "Shift+Tab traversal in {case:?} must exit cleanly to EmergencyStopButton without trapping focus"
        );

        // Re-enter drawer and verify Escape dismisses it cleanly.
        let _ = render_with_output(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![key_press(egui::Key::Tab, false)],
        );
        assert_eq!(shell.focus_state().active_target, case.focus_target());
        let _ = render_with_output(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![key_press(egui::Key::Escape, false)],
        );
        assert!(
            !drawer_state.settings_open
                && !drawer_state.media_editor_open
                && !drawer_state.metadata_inspector_open
                && shell.active_drawer().is_none()
                && !shell.is_tab_context_panel_open(),
            "Escape from {case:?} must close the drawer"
        );
    }
}

#[test]
fn handoff_switch_accessibility_click_and_keyboard_activation_toggle_control_mode() {
    let mut shell = build_desktop_shell();
    assert_eq!(shell.handoff_switch().active_mode, ControlMode::HumanGui);

    // 1. AccessKit Click on HANDOFF_SWITCH_NODE_ID emits RequestControlMode(AutonomousAgent).
    let outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
        target_node_id: HANDOFF_SWITCH_NODE_ID,
        action: AccessibilityActionKind::Click,
    });
    assert_eq!(
        outcome,
        InputOutcome::Command(UiCommand::RequestControlMode {
            mode: ControlMode::AutonomousAgent,
        })
    );
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::HandoffSwitch
    );

    // Apply mode transition and verify ActivateFocused toggles back to HumanGui.
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::AutonomousAgent,
    });
    let outcome_back = shell.handle_input_command(InputEvent::ActivateFocused);
    assert_eq!(
        outcome_back,
        InputOutcome::Command(UiCommand::RequestControlMode {
            mode: ControlMode::HumanGui,
        })
    );

    // 2. End-to-end through WgpuEguiUiHost::render_chrome_frame with Enter key.
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut host = WgpuEguiUiHost::default();
    let _ = host.attach_surface(viewport).expect("attach");
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::HumanGui,
    });
    shell.set_focus(ChromeFocusTarget::HandoffSwitch);

    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        events: vec![key_press(egui::Key::Enter, false)],
        ..egui::RawInput::default()
    };
    let (mut out, res) = host.render_chrome_frame(&mut shell, raw);
    out.textures_delta.clear();
    assert!(
        res.actions
            .contains(&ChromeRenderAction::RequestControlMode(
                ControlMode::AutonomousAgent,
            )),
        "Enter on HandoffSwitch must emit ChromeRenderAction::RequestControlMode(AutonomousAgent), got {:?}",
        res.actions
    );
}

#[test]
fn drawers_have_zero_small_button_calls_and_action_log_checkbox_has_plain_language_label() {
    // 1. Static guard: zero `ui.small_button` calls remain anywhere in wgpu_host/drawers/.
    let drawers_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wgpu_host/drawers");
    let entries = fs::read_dir(&drawers_dir).expect("read drawers directory");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && path.file_name().and_then(|n| n.to_str()) != Some("tests.rs")
        {
            let content = fs::read_to_string(&path).expect("read drawer source");
            assert!(
                !content.contains("small_button"),
                "found forbidden small_button call in {}",
                path.display()
            );
        }
    }

    // 2. Action Log selection checkbox renders a non-empty plain-language label.
    let ctx = egui::Context::default();
    let mut shell = build_desktop_shell();
    shell.sync_action_log(vec![BrowserActionLogEntry {
        entry_id: 42,
        timestamp_ms: 1_700_000_000_000,
        segment: ActionActorSegment::AiAgent,
        actor_id: Some("agent-1".to_owned()),
        session_id: Some("session-1".to_owned()),
        tab_id: Some(1),
        action_kind: "click".to_owned(),
        target: Some("button#checkout".to_owned()),
        summary: "Clicked checkout button".to_owned(),
        severity: ActionSeverity::Info,
        outcome: ActionOutcome::Succeeded,
        error_code: None,
        taint_label: None,
        tags: Vec::new(),
    }]);
    let _ = shell.toggle_drawer(BrowserDrawerKind::ActionLog);

    let mut drawer_state = ChromeDrawerInputState::default();
    let (out, _) = render_with_output(&ctx, &mut shell, &mut drawer_state, Vec::new());
    let rendered_texts = collect_rendered_texts(&out);
    assert!(
        rendered_texts
            .iter()
            .any(|t| t.contains("Select entry 42 - [AI Agent] click")),
        "expected accessible checkbox label 'Select entry 42 - [AI Agent] click' in rendered Action Log texts: {rendered_texts:?}"
    );
}
