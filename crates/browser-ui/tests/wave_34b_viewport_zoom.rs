//! Wave 34B regression tests for desktop viewport zoom shortcuts, clamping, `zoom_delta()`
//! capture, and the compact top-bar zoom badge.

#![forbid(unsafe_code)]

use browser_core::{ControlMode, HandoffState, TaintDecision, ViewportSize};
use browser_ui::{
    HeadlessUiShell, InputEvent, InputOutcome, SafetyPromptModel, ShortcutAction, ShortcutBinding,
    ShortcutMap, UiCommand,
};

#[test]
fn zoom_shortcuts_parse_alias_disable_remap_and_respect_wcag_214() {
    for (action, key) in [
        (ShortcutAction::ZoomIn, "zoom_in"),
        (ShortcutAction::ZoomOut, "zoom_out"),
        (ShortcutAction::ResetZoom, "reset_zoom"),
    ] {
        assert_eq!(action.as_config_key(), key);
        assert_eq!(ShortcutAction::from_config_key(key), Some(action));
    }

    let mut map = ShortcutMap::default();
    for combo in [
        "Ctrl+=",
        "Cmd+=",
        "Meta+=",
        "Ctrl++",
        "Cmd++",
        "Meta++",
        "Ctrl+Shift+=",
        "Cmd+Shift+=",
        "Ctrl+Shift++",
        "Cmd+Shift++",
    ] {
        assert_eq!(
            map.resolve_combo(combo),
            Some(ShortcutAction::ZoomIn),
            "combo {combo} must resolve to ZoomIn"
        );
    }

    for combo in ["Ctrl+-", "Cmd+-", "Meta+-"] {
        assert_eq!(
            map.resolve_combo(combo),
            Some(ShortcutAction::ZoomOut),
            "combo {combo} must resolve to ZoomOut"
        );
    }

    for combo in ["Ctrl+0", "Cmd+0", "Meta+0"] {
        assert_eq!(
            map.resolve_combo(combo),
            Some(ShortcutAction::ResetZoom),
            "combo {combo} must resolve to ResetZoom"
        );
    }

    // Unmodified character keys must never trigger zoom (WCAG 2.2 SC 2.1.4).
    for unmodified in ["=", "+", "-", "0"] {
        assert_eq!(
            map.resolve_combo(unmodified),
            None,
            "unmodified key {unmodified} must not resolve"
        );
    }

    // Disabling ZoomIn suppresses primary and all secondary aliases.
    map.disable(ShortcutAction::ZoomIn);
    for combo in ["Ctrl+=", "Cmd+=", "Ctrl++", "Cmd++", "Ctrl+Shift+="] {
        assert_eq!(map.resolve_combo(combo), None);
    }

    // Explicit remapping on another action takes precedence over secondary ZoomIn aliases.
    let mut override_map = ShortcutMap::default();
    override_map.remap(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("+", true, false, false, false),
    );
    assert_eq!(
        override_map.resolve_combo("Ctrl++"),
        Some(ShortcutAction::EmergencyStop)
    );
    assert_eq!(
        override_map.resolve_combo("Ctrl+="),
        Some(ShortcutAction::ZoomIn)
    );
}

#[test]
fn headless_shell_routes_zoom_shortcuts_and_clamps_viewport_zoom() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    assert!((shell.viewport_zoom() - 1.0).abs() < f32::EPSILON);
    shell.set_viewport_zoom(0.1);
    assert!((shell.viewport_zoom() - 0.5).abs() < f32::EPSILON);
    shell.set_viewport_zoom(9.0);
    assert!((shell.viewport_zoom() - 4.0).abs() < f32::EPSILON);
    for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -1.5] {
        shell.set_viewport_zoom(invalid);
        assert!((shell.viewport_zoom() - 4.0).abs() < f32::EPSILON);
    }
    shell.set_viewport_zoom(1.25);
    assert!((shell.viewport_zoom() - 1.25).abs() < f32::EPSILON);

    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+=".to_owned(),
        }),
        InputOutcome::Command(UiCommand::ZoomIn)
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd++".to_owned(),
        }),
        InputOutcome::Command(UiCommand::ZoomIn)
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+-".to_owned(),
        }),
        InputOutcome::Command(UiCommand::ZoomOut)
    );
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Cmd+0".to_owned(),
        }),
        InputOutcome::Command(UiCommand::ResetZoom)
    );

    // Blocking safety prompts suppress zoom shortcuts.
    let decision = TaintDecision::RequireHumanApproval {
        reason: "payment".to_owned(),
    };
    let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#pay")
        .expect("safety prompt must build");
    shell.open_safety_prompt(prompt);
    for combo in ["Ctrl+=", "Ctrl+-", "Ctrl+0"] {
        assert_eq!(
            shell.handle_input_command(InputEvent::KeyboardShortcut {
                combo: combo.to_owned(),
            }),
            InputOutcome::Unhandled
        );
    }
}

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_tests {
    use browser_core::{ControlMode, HandoffState, ViewportSize};
    use browser_ui::{
        ChromeDrawerInputState, ChromeRenderAction, ChromeRenderResult, HeadlessUiShell,
        SurfaceAttachmentState, VIEWPORT_ZOOM_STEP_FACTOR, render_desktop_chrome,
    };

    fn run_chrome_frame(
        ctx: &egui::Context,
        shell: &mut HeadlessUiShell,
        drawer_state: &mut ChromeDrawerInputState,
        events: Vec<egui::Event>,
        time: f64,
    ) -> (egui::FullOutput, ChromeRenderResult) {
        let mut result = ChromeRenderResult::default();
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 900.0),
            )),
            events,
            time: Some(time),
            ..egui::RawInput::default()
        };
        let mut output = ctx.run_ui(raw_input, |ui| {
            result = render_desktop_chrome(
                ui,
                shell,
                SurfaceAttachmentState::Detached,
                None,
                drawer_state,
            );
        });
        output.textures_delta.clear();
        (output, result)
    }

    #[test]
    fn desktop_chrome_routes_keyboard_zoom_shortcuts_and_preserves_font_scale() {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let ctx = egui::Context::default();
        let mut drawer_state = ChromeDrawerInputState::default();

        // Warm-up frame so theme and font_scale = 1.0 are applied.
        let _ = run_chrome_frame(&ctx, &mut shell, &mut drawer_state, Vec::new(), 0.0);

        let ctrl = egui::Modifiers {
            ctrl: true,
            ..egui::Modifiers::NONE
        };
        let cmd = egui::Modifiers {
            mac_cmd: true,
            command: true,
            ..egui::Modifiers::NONE
        };

        let cases = [
            (
                egui::Key::Equals,
                ctrl,
                ChromeRenderAction::ZoomViewport {
                    delta: VIEWPORT_ZOOM_STEP_FACTOR,
                },
            ),
            (
                egui::Key::Plus,
                cmd,
                ChromeRenderAction::ZoomViewport {
                    delta: VIEWPORT_ZOOM_STEP_FACTOR,
                },
            ),
            (
                egui::Key::Minus,
                ctrl,
                ChromeRenderAction::ZoomViewport {
                    delta: 1.0 / VIEWPORT_ZOOM_STEP_FACTOR,
                },
            ),
            (egui::Key::Num0, cmd, ChromeRenderAction::ResetViewportZoom),
        ];

        for (idx, (key, modifiers, expected)) in cases.into_iter().enumerate() {
            let ev = egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            };
            let (_, res) = run_chrome_frame(
                &ctx,
                &mut shell,
                &mut drawer_state,
                vec![ev],
                (idx as f64 + 1.0) * 0.1,
            );
            assert!(
                res.actions.contains(&expected),
                "expected {expected:?} in actions {:?} for key {key:?}",
                res.actions
            );
            assert!(
                (ctx.pixels_per_point() - 1.0).abs() < 1e-3,
                "egui chrome zoom_factor must stay tied to font_scale (1.0), got {}",
                ctx.pixels_per_point()
            );
        }
    }

    #[test]
    fn central_viewport_emits_zoom_viewport_on_pinch_or_ctrl_wheel_only_when_hovered() {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let ctx = egui::Context::default();
        let mut drawer_state = ChromeDrawerInputState::default();

        // Warm-up frame to measure central viewport rect.
        let (_, init_res) = run_chrome_frame(&ctx, &mut shell, &mut drawer_state, Vec::new(), 0.0);
        let vp = init_res
            .viewport_rect_points
            .expect("central viewport rect must exist");
        let inside_vp = egui::pos2(vp[0] + vp[2] * 0.5, vp[1] + vp[3] * 0.5);

        // Hover inside viewport + send egui::Event::Zoom(1.25).
        let (_, zoomed_res) = run_chrome_frame(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![
                egui::Event::PointerMoved(inside_vp),
                egui::Event::Zoom(1.25),
            ],
            0.1,
        );
        assert!(
            zoomed_res
                .actions
                .contains(&ChromeRenderAction::ZoomViewport { delta: 1.25 }),
            "expected ZoomViewport(1.25) when hovering central viewport, got {:?}",
            zoomed_res.actions
        );

        // Move pointer over top bar (outside viewport) + send Zoom(1.25) -> ignored.
        let (_, outside_res) = run_chrome_frame(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![
                egui::Event::PointerMoved(egui::pos2(10.0, 10.0)),
                egui::Event::Zoom(1.25),
            ],
            0.2,
        );
        assert!(
            !outside_res
                .actions
                .iter()
                .any(|a| matches!(a, ChromeRenderAction::ZoomViewport { .. })),
            "zoom gesture outside viewport must not emit ZoomViewport: {:?}",
            outside_res.actions
        );
    }

    #[test]
    fn top_nav_zoom_badge_appears_when_zoomed_and_resets_on_click() {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 900, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let ctx = egui::Context::default();
        let mut drawer_state = ChromeDrawerInputState::default();

        // At 100% zoom, no "100%" badge text is painted.
        let (out_100, _) = run_chrome_frame(&ctx, &mut shell, &mut drawer_state, Vec::new(), 0.0);
        let has_100 = find_text_shape_rect(&out_100, "100%").is_some();
        assert!(!has_100, "zoom badge must be hidden at 100%");

        // At 125% zoom, a "125%" badge is painted in the top bar.
        shell.set_viewport_zoom(1.25);
        let (out_125, _) = run_chrome_frame(&ctx, &mut shell, &mut drawer_state, Vec::new(), 0.1);
        let badge_rect = find_text_shape_rect(&out_125, "125%")
            .expect("expected compact 125% zoom badge in top navigation bar");
        let click_pos = badge_rect.center();

        // Click the badge (hover -> press -> release) -> emits ResetViewportZoom.
        let _ = run_chrome_frame(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![egui::Event::PointerMoved(click_pos)],
            0.15,
        );
        let _ = run_chrome_frame(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![
                egui::Event::PointerMoved(click_pos),
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.2,
        );
        let (_, click_res) = run_chrome_frame(
            &ctx,
            &mut shell,
            &mut drawer_state,
            vec![
                egui::Event::PointerMoved(click_pos),
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.3,
        );
        assert!(
            click_res
                .actions
                .contains(&ChromeRenderAction::ResetViewportZoom),
            "clicking the 125% badge at {badge_rect:?} must emit ResetViewportZoom, got {:?}",
            click_res.actions
        );
    }

    fn find_text_shape_rect(output: &egui::FullOutput, needle: &str) -> Option<egui::Rect> {
        for clipped in &output.shapes {
            if let Some(rect) = find_text_in_shape(&clipped.shape, needle) {
                return Some(rect);
            }
        }
        None
    }

    fn find_text_in_shape(shape: &egui::epaint::Shape, needle: &str) -> Option<egui::Rect> {
        match shape {
            egui::epaint::Shape::Text(text_shape) => {
                if text_shape.galley.job.text == needle {
                    Some(text_shape.visual_bounding_rect())
                } else {
                    None
                }
            }
            egui::epaint::Shape::Vec(children) => {
                children.iter().find_map(|s| find_text_in_shape(s, needle))
            }
            _ => None,
        }
    }
}
