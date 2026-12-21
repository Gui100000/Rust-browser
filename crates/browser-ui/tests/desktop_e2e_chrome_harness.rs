//! Real end-to-end Desktop (Windows + Linux) UI chrome & layout geometry harness for `browser-ui`.
//!
//! - Portable tests run under `--no-default-features`, default features, `--features accesskit`,
//!   and `--features gui-wgpu`, verifying non-overlapping responsive desktop chrome geometry,
//!   >10-tab lifecycle, keyboard focus landmarks, and `Headless <-> Gui` hot-swap cycles.
//! - `#[cfg(feature = "gui-wgpu")]` tests drive real `WgpuEguiUiHost::render_chrome_frame` across
//!   desktop viewports (`1024x768`, `1280x800`, `1920x1080`) with `AccessKitBridge` attached,
//!   auditing all live widget bounding boxes for overlaps and WCAG 2.2 minimum target sizes.

#![forbid(unsafe_code)]

use browser_core::{
    ControlMode, ExecutionMode, HandoffState, InMemoryTabManager, TabManager, ViewportSize,
};
use browser_ui::{
    ChromeFocusTarget, FrameSurfaceUpdate, GraphicsStackProfile, HeadlessStubUiHost,
    HeadlessUiShell, HostBridgeState, InputEvent, InputOutcome, LayoutMode, Rect, ResponsiveLayout,
    SafeAreaInsets, UiCommand, UiHost,
};

fn rect_overlap_area(a: Rect, b: Rect) -> u64 {
    let x1 = a.x.max(b.x);
    let y1 = a.y.max(b.y);
    let x2 = a.x.saturating_add(a.width).min(b.x.saturating_add(b.width));
    let y2 =
        a.y.saturating_add(a.height)
            .min(b.y.saturating_add(b.height));
    if x2 > x1 && y2 > y1 {
        u64::from(x2 - x1) * u64::from(y2 - y1)
    } else {
        0
    }
}

#[test]
fn desktop_responsive_layout_geometry_is_non_overlapping_across_viewports() {
    let viewports = [
        (1024, 768, 1.0_f32, LayoutMode::TabletSplitView),
        (1280, 800, 1.0_f32, LayoutMode::TabletSplitView),
        (1440, 900, 1.5_f32, LayoutMode::DesktopMultiPane),
        (1920, 1080, 1.0_f32, LayoutMode::DesktopMultiPane),
        (2560, 1440, 2.0_f32, LayoutMode::DesktopMultiPane),
    ];

    for (w, h, scale, expected_mode) in viewports {
        let viewport = ViewportSize::new(w, h, scale);
        let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
        assert_eq!(layout.mode, expected_mode);
        assert!(layout.show_tab_sidebar);

        // Top chrome bar, tab sidebar, and central web viewport must never overlap each other.
        assert_eq!(
            rect_overlap_area(layout.chrome_bar_rect, layout.web_viewport_rect),
            0,
            "chrome_bar_rect must not overlap web_viewport_rect at {w}x{h}"
        );
        assert_eq!(
            rect_overlap_area(layout.tab_sidebar_rect, layout.web_viewport_rect),
            0,
            "tab_sidebar_rect must not overlap web_viewport_rect at {w}x{h}"
        );
        assert_eq!(
            rect_overlap_area(layout.chrome_bar_rect, layout.tab_sidebar_rect),
            0,
            "chrome_bar_rect must not overlap tab_sidebar_rect at {w}x{h}"
        );

        // All interactive top-bar controls must meet WCAG 2.2 SC 2.5.8 minimum 24px target size
        // and must not overlap each other.
        let top_controls = [
            ("back", layout.back_button_rect),
            ("forward", layout.forward_button_rect),
            ("reload_stop", layout.reload_stop_button_rect),
            ("new_tab", layout.new_tab_button_rect),
            ("address_bar", layout.address_bar_rect),
            ("handoff_switch", layout.handoff_switch_rect),
            ("emergency_stop", layout.emergency_stop_rect),
            ("settings", layout.settings_button_rect),
        ];

        for (name, rect) in top_controls {
            assert!(
                rect.width >= 24 && rect.height >= 24,
                "control '{name}' at {w}x{h} violates 24px minimum target size: {rect:?}"
            );
        }

        for i in 0..top_controls.len() {
            for j in (i + 1)..top_controls.len() {
                let (name_a, rect_a) = top_controls[i];
                let (name_b, rect_b) = top_controls[j];
                assert_eq!(
                    rect_overlap_area(rect_a, rect_b),
                    0,
                    "top-bar controls '{name_a}' and '{name_b}' overlap at {w}x{h}: {rect_a:?} vs {rect_b:?}"
                );
            }
        }
    }
}

#[test]
fn desktop_shell_multi_tab_over_ten_tabs_keyboard_navigation_and_hot_swap() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut tabs = InMemoryTabManager::new("desktop-e2e-ui");
    let mut tab_ids = Vec::new();
    for idx in 1..=12 {
        let id = tabs
            .create_tab(format!("https://example.org/page-{idx}"))
            .expect("create tab");
        tab_ids.push(id);
    }

    let mut shell = HeadlessUiShell::new(
        viewport,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.tab_tree().nodes.len(), 12);
    assert_eq!(shell.url_bar().value, "https://example.org/page-12");

    // Keyboard focus cycling & Emergency Stop hotkey.
    assert_eq!(
        shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: "Ctrl+L".to_owned(),
        }),
        InputOutcome::Command(UiCommand::FocusUrlBar)
    );
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
    assert_eq!(
        shell.handle_input_command(InputEvent::EmergencyStopHotkey),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());

    // HostBridge + StubUiHost hot-swap + CPU RGBA frame presentation.
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
    bridge
        .request_mode_transition(ExecutionMode::Gui, viewport)
        .expect("enqueue Gui attach");
    for cmd in bridge.drain_commands() {
        if let Some(ev) = host.apply_command(cmd).expect("apply attach") {
            bridge.apply_event(ev);
        }
    }
    assert!(host.attachment_state().is_attached());

    let rgba = vec![0x42_u8; 8 * 8 * 4];
    let frame = FrameSurfaceUpdate::cpu_rgba(viewport, 8, 8, &rgba, Vec::new(), Some(1));
    host.present_frame(&frame)
        .expect("present CPU RGBA frame on desktop host");
    assert_eq!(host.presented_frames(), 1);
    assert_eq!(host.event_loop_generation(), 1);
}

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_e2e {
    use browser_core::{ControlMode, HandoffState, InMemoryTabManager, TabManager, ViewportSize};
    use browser_ui::{
        AccessKitBridge, ChromeRenderAction, DesktopAccessKitAdapter, HeadlessUiShell,
        RecordingAccessKitSink, UiHostCommand, UiShell, ViewportBounds, WgpuEguiUiHost,
        WgpuHostConfig,
    };

    fn bounds_intersection_area(a: ViewportBounds, b: ViewportBounds) -> f32 {
        let x1 = a.x.max(b.x);
        let y1 = a.y.max(b.y);
        let x2 = (a.x + a.width).min(b.x + b.width);
        let y2 = (a.y + a.height).min(b.y + b.height);
        let iw = x2 - x1;
        let ih = y2 - y1;
        if iw > 0.0 && ih > 0.0 { iw * ih } else { 0.0 }
    }

    #[test]
    fn gui_wgpu_chrome_bounds_have_zero_widget_or_viewport_overlaps_across_desktop_viewports() {
        let viewports = [(1024, 768), (1280, 800), (1920, 1080)];

        for (w, h) in viewports {
            let vp = ViewportSize::new(w, h, 1.0);
            let mut tabs = InMemoryTabManager::new("gui-wgpu-e2e");
            for idx in 1..=11 {
                let _ = tabs.create_tab(format!("https://example.org/tab-{idx}"));
            }

            let mut shell = HeadlessUiShell::new(
                vp,
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                },
            );
            shell.sync_tabs(&tabs.list_tabs());

            let mut adapter = DesktopAccessKitAdapter::new();
            let _ = adapter
                .attach_accessibility_adapter(&mut shell, Box::new(RecordingAccessKitSink::new()));

            let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
                initial_viewport: vp,
                ..WgpuHostConfig::default()
            });
            let _ = host
                .apply_command(UiHostCommand::AttachSurface {
                    viewport: vp,
                    stack: browser_ui::GraphicsStackProfile::UnifiedWgpu30Egui,
                })
                .expect("attach surface");

            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w as f32, h as f32),
                )),
                ..Default::default()
            };
            let (mut output, result) = host.render_chrome_frame(&mut shell, raw_input);
            output.textures_delta.clear();
            assert!(!output.shapes.is_empty());

            let vp_bounds = result
                .chrome_bounds
                .get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .copied()
                .expect("WEB_VIEWPORT_NODE_ID bounds must be recorded");
            assert!(vp_bounds.width > 200.0 && vp_bounds.height > 200.0);

            let chrome_widgets = [
                ("tab_tree", AccessKitBridge::TAB_TREE_NODE_ID),
                ("status_bar", AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID),
                ("back_btn", AccessKitBridge::BACK_BUTTON_NODE_ID),
                ("forward_btn", AccessKitBridge::FORWARD_BUTTON_NODE_ID),
                ("reload_btn", AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID),
                ("url_bar", AccessKitBridge::URL_BAR_NODE_ID),
            ];

            let mut recorded = Vec::new();
            for (name, id) in chrome_widgets {
                let bounds = result
                    .chrome_bounds
                    .get(&id)
                    .copied()
                    .unwrap_or_else(|| panic!("missing chrome_bounds for {name} at {w}x{h}"));
                assert!(
                    bounds.width >= 24.0 && bounds.height >= 24.0,
                    "chrome widget '{name}' at {w}x{h} smaller than 24px: {bounds:?}"
                );
                let vp_overlap = bounds_intersection_area(bounds, vp_bounds);
                assert!(
                    vp_overlap < 1.0,
                    "chrome widget '{name}' overlaps web viewport at {w}x{h} by {vp_overlap:.1}px^2"
                );
                recorded.push((name, bounds));
            }

            for i in 0..recorded.len() {
                for j in (i + 1)..recorded.len() {
                    let (na, ba) = recorded[i];
                    let (nb, bb) = recorded[j];
                    let overlap = bounds_intersection_area(ba, bb);
                    assert!(
                        overlap < 1.0,
                        "chrome widgets '{na}' and '{nb}' overlap at {w}x{h} by {overlap:.1}px^2"
                    );
                }
            }
        }
    }

    #[test]
    fn gui_wgpu_interactive_pointer_scroll_and_keyboard_flows() {
        let vp = ViewportSize::new(1280, 800, 1.0);
        let mut shell = HeadlessUiShell::new(
            vp,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: vp,
            ..WgpuHostConfig::default()
        });
        let _ = host
            .apply_command(UiHostCommand::AttachSurface {
                viewport: vp,
                stack: browser_ui::GraphicsStackProfile::UnifiedWgpu30Egui,
            })
            .expect("attach surface");

        let (mut out1, res1) = host.render_chrome_frame(
            &mut shell,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                ..Default::default()
            },
        );
        out1.textures_delta.clear();
        let vp_rect = res1.viewport_rect_points.expect("viewport rect computed");
        let center = egui::pos2(vp_rect[0] + vp_rect[2] * 0.5, vp_rect[1] + vp_rect[3] * 0.5);

        let (mut out2, res2) = host.render_chrome_frame(
            &mut shell,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                events: vec![
                    egui::Event::PointerMoved(center),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: egui::vec2(0.0, -120.0),
                        modifiers: egui::Modifiers::NONE,
                        phase: egui::TouchPhase::Move,
                        source: egui::MouseWheelSource::Trackpad,
                    },
                ],
                ..Default::default()
            },
        );
        out2.textures_delta.clear();
        assert!(
            res2.actions
                .iter()
                .any(|a| matches!(a, ChromeRenderAction::ScrollViewport { .. })),
            "mouse wheel over central viewport must emit ScrollViewport action"
        );
    }

    #[test]
    fn gui_wgpu_human_vs_ai_agent_and_headless_modes_are_visually_distinct_and_non_overlapping() {
        let viewports = [(1024, 768), (1280, 800), (1920, 1080)];

        for (w, h) in viewports {
            let vp = ViewportSize::new(w, h, 1.0);
            let mut shell = HeadlessUiShell::new(
                vp,
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                },
            );
            let mut adapter = DesktopAccessKitAdapter::new();
            let _ = adapter
                .attach_accessibility_adapter(&mut shell, Box::new(RecordingAccessKitSink::new()));

            let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
                initial_viewport: vp,
                ..WgpuHostConfig::default()
            });
            let _ = host
                .apply_command(UiHostCommand::AttachSurface {
                    viewport: vp,
                    stack: browser_ui::GraphicsStackProfile::UnifiedWgpu30Egui,
                })
                .expect("attach surface");

            let make_input = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w as f32, h as f32),
                )),
                ..Default::default()
            };

            // 1. Human mode: clean chrome, no mode banner.
            let (mut human_out, human_res) = host.render_chrome_frame(&mut shell, make_input());
            human_out.textures_delta.clear();
            assert!(
                !human_res.active_mode_banner_visible,
                "Human mode must not show AI/Headless mode banner at {w}x{h}"
            );
            let human_vp = human_res
                .chrome_bounds
                .get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .copied()
                .expect("human viewport bounds");

            // 2. AI Agent mode: visible distinct mode banner + shifted viewport + zero overlaps.
            shell.sync_handoff(HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            });
            let (mut agent_out, agent_res) = host.render_chrome_frame(&mut shell, make_input());
            agent_out.textures_delta.clear();
            assert!(
                agent_res.active_mode_banner_visible,
                "AI Agent mode must display dedicated mode banner at {w}x{h}"
            );
            let agent_vp = agent_res
                .chrome_bounds
                .get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .copied()
                .expect("agent viewport bounds");
            assert!(
                agent_vp.y > human_vp.y,
                "AI Agent mode banner must occupy dedicated top space above viewport at {w}x{h}"
            );
            assert_ne!(
                human_out.shapes.len(),
                agent_out.shapes.len(),
                "AI Agent mode must render visually distinct chrome from Human mode at {w}x{h}"
            );

            // 3. Headless Grounding mode: visible distinct mode banner + zero overlaps.
            shell.sync_handoff(HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            });
            let (mut headless_out, headless_res) =
                host.render_chrome_frame(&mut shell, make_input());
            headless_out.textures_delta.clear();
            assert!(
                headless_res.active_mode_banner_visible,
                "Headless Grounding mode must display dedicated mode banner at {w}x{h}"
            );
            let headless_vp = headless_res
                .chrome_bounds
                .get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .copied()
                .expect("headless viewport bounds");
            assert!(
                headless_vp.y > human_vp.y,
                "Headless Grounding mode banner must occupy dedicated top space above viewport at {w}x{h}"
            );

            // Verify chrome widgets do not overlap the viewport in AI Agent or Headless modes.
            for (mode_name, res, vp_bounds) in [
                ("AutonomousAgent", &agent_res, agent_vp),
                ("HeadlessGrounding", &headless_res, headless_vp),
            ] {
                for (name, id) in [
                    ("tab_tree", AccessKitBridge::TAB_TREE_NODE_ID),
                    ("status_bar", AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID),
                    ("url_bar", AccessKitBridge::URL_BAR_NODE_ID),
                ] {
                    if let Some(bounds) = res.chrome_bounds.get(&id).copied() {
                        let overlap = bounds_intersection_area(bounds, vp_bounds);
                        assert!(
                            overlap < 1.0,
                            "{mode_name} chrome widget '{name}' overlaps viewport at {w}x{h} by {overlap:.1}px^2"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn safety_prompt_modal_suppresses_central_viewport_scroll_bleed() {
        use browser_core::{ActionRiskLevel, AuthorizationRiskAssessment, TrustLevel};
        use browser_ui::SafetyPromptModel;

        let vp = ViewportSize::new(1280, 800, 1.0);
        let mut shell = HeadlessUiShell::new(
            vp,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: vp,
            ..WgpuHostConfig::default()
        });
        let _ = host
            .apply_command(UiHostCommand::AttachSurface {
                viewport: vp,
                stack: browser_ui::GraphicsStackProfile::UnifiedWgpu30Egui,
            })
            .expect("attach surface");

        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 800.0));
        let (mut out1, res1) = host.render_chrome_frame(
            &mut shell,
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
        );
        out1.textures_delta.clear();
        let vp_rect = res1.viewport_rect_points.expect("viewport rect computed");
        let center = egui::pos2(vp_rect[0] + vp_rect[2] * 0.5, vp_rect[1] + vp_rect[3] * 0.5);

        // Open an active safety prompt modal.
        let assessment = AuthorizationRiskAssessment {
            level: ActionRiskLevel::High,
            score: 85,
            source_trust: TrustLevel::UntrustedWebContent,
            origin: "https://example.org".to_owned(),
            action_kind: "form.submit".to_owned(),
            reasons: vec!["Untrusted submit".to_owned()],
        };
        shell.open_safety_prompt(SafetyPromptModel::from_pre_authorization(
            &assessment,
            "Confirm sensitive action",
            Some("dom:form#pay".to_owned()),
            1,
        ));

        let wheel_input = || egui::RawInput {
            screen_rect: Some(screen),
            events: vec![
                egui::Event::PointerMoved(center),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -120.0),
                    modifiers: egui::Modifiers::NONE,
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Trackpad,
                },
            ],
            ..Default::default()
        };

        let (mut modal_out, modal_res) = host.render_chrome_frame(&mut shell, wheel_input());
        modal_out.textures_delta.clear();
        assert!(modal_res.safety_prompt_visible);
        assert!(
            !modal_res
                .actions
                .iter()
                .any(|a| matches!(a, ChromeRenderAction::ScrollViewport { .. })),
            "mouse wheel must not leak ScrollViewport while a safety prompt modal is active"
        );

        // Dismiss the safety prompt, settle egui's area hit-test map, and confirm normal viewport
        // scrolling resumes.
        shell.dismiss_safety_prompt();
        let (mut settle_out, settle_res) = host.render_chrome_frame(
            &mut shell,
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
        );
        settle_out.textures_delta.clear();
        assert!(!settle_res.safety_prompt_visible);
        let (mut after_out, after_res) = host.render_chrome_frame(&mut shell, wheel_input());
        after_out.textures_delta.clear();
        assert!(!after_res.safety_prompt_visible);
        assert!(
            after_res
                .actions
                .iter()
                .any(|a| matches!(a, ChromeRenderAction::ScrollViewport { .. })),
            "mouse wheel must resume emitting ScrollViewport once safety prompt is dismissed"
        );
    }

    #[test]
    fn cpu_rgba_dimension_cap_rejects_oversized_frames_and_preserves_zero_fallback() {
        use browser_ui::{
            FrameSurfaceUpdate, MAX_CPU_RGBA_DIMENSION, UiHost, UiHostError, ViewportTextureStore,
            WgpuHostProxy,
        };

        let vp = ViewportSize::new(800, 600, 1.0);
        let proxy = WgpuHostProxy::recording();
        let mut store = ViewportTextureStore::new();
        let egui_ctx = egui::Context::default();
        let mut host = WgpuEguiUiHost::default();
        let _ = host.attach_surface(vp).expect("attach surface");

        let oversized_exact_cases: &[(u32, u32, usize)] = &[
            (
                MAX_CPU_RGBA_DIMENSION + 1,
                1,
                (MAX_CPU_RGBA_DIMENSION as usize + 1) * 4,
            ),
            (
                1,
                MAX_CPU_RGBA_DIMENSION + 1,
                (MAX_CPU_RGBA_DIMENSION as usize + 1) * 4,
            ),
            (u32::MAX, 0, 0),
            (0, u32::MAX, 0),
        ];

        for &(width, height, byte_len) in oversized_exact_cases {
            let expected_err = UiHostError::FrameDimensionsExceedLimit {
                width,
                height,
                max_dimension: MAX_CPU_RGBA_DIMENSION,
            };
            let bytes = vec![0u8; byte_len];

            assert_eq!(
                proxy.present_cpu_rgba_frame(vp, width, height, bytes.clone(), Some(1)),
                Err(expected_err.clone()),
                "WgpuHostProxy must reject oversized CPU RGBA frame {width}x{height}"
            );

            let update =
                FrameSurfaceUpdate::cpu_rgba(vp, width, height, &bytes, Vec::new(), Some(1));
            assert_eq!(
                store.apply_frame_update(&egui_ctx, &update),
                Err(expected_err.clone()),
                "ViewportTextureStore must reject oversized CPU RGBA frame {width}x{height}"
            );
            assert_eq!(
                host.present_frame(&update),
                Err(expected_err),
                "WgpuEguiUiHost::present_frame must reject oversized CPU RGBA frame {width}x{height}"
            );
        }

        // Non-zero u32::MAX overflow frames with empty slices are also safely rejected without panic.
        for (width, height) in [(u32::MAX, 1), (u32::MAX, u32::MAX)] {
            assert!(matches!(
                proxy.present_cpu_rgba_frame(vp, width, height, Vec::new(), Some(1)),
                Err(UiHostError::InvalidFramePayloadLength { .. })
            ));
            let update = FrameSurfaceUpdate::cpu_rgba(vp, width, height, &[], Vec::new(), Some(1));
            assert!(matches!(
                store.apply_frame_update(&egui_ctx, &update),
                Err(UiHostError::InvalidFramePayloadLength { .. })
            ));
            assert!(matches!(
                host.present_frame(&update),
                Err(UiHostError::InvalidFramePayloadLength { .. })
            ));
        }

        assert_eq!(store.cpu_upload_count(), 0);
        assert_eq!(host.viewport_textures().cpu_upload_count(), 0);

        // 0x0 CPU RGBA frames continue to work via the 1x1 fallback.
        proxy
            .present_cpu_rgba_frame(vp, 0, 0, Vec::new(), Some(2))
            .expect("0x0 proxy frame should remain valid");
        let zero_update = FrameSurfaceUpdate::cpu_rgba(vp, 0, 0, &[], Vec::new(), Some(2));
        store
            .apply_frame_update(&egui_ctx, &zero_update)
            .expect("0x0 store update should use 1x1 fallback");
        host.present_frame(&zero_update)
            .expect("0x0 host present_frame should use 1x1 fallback");
        assert_eq!(store.cpu_upload_count(), 1);
        assert_eq!(host.viewport_textures().cpu_upload_count(), 1);
    }
}
