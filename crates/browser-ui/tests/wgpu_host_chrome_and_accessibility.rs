#![forbid(unsafe_code)]

//! Black-box integration and adversarial test suite for `browser-ui`'s host/bridge layer
//! and opt-in ADR 0004 `gui-wgpu` desktop chrome, drawers, pre-authorization modal,
//! CPU RGBA viewport fallback, and `AccessKitBridge` forwarding.
//!
//! - Portable tests run under `--no-default-features`, default features, and `--features gui-wgpu`.
//! - `#[cfg(feature = "gui-wgpu")]` tests drive `WgpuEguiUiHost` headlessly via `egui::Context`
//!   without requiring a physical display server or GPU adapter.

use browser_core::{DeviceFormFactor, ExecutionMode, ViewportSize};
use browser_ui::{
    DEFAULT_MAX_PENDING_COMMANDS, DirtyRect, FramePayloadRef, FrameSurfaceUpdate,
    GraphicsStackProfile, HeadlessStubUiHost, HostBridgeState, ResponsiveLayout, SafeAreaInsets,
    SurfaceAttachmentState, TextureHandleId, UiHost, UiHostCommand, UiHostError, UiHostEvent,
    ViewportOrientation,
};

// ============================================================================
// 1. Always-Compiled Portable Tests (--no-default-features & --features gui-wgpu)
// ============================================================================

#[test]
fn host_bridge_and_stub_cover_cross_device_form_factors_and_orientations() {
    let cases = [
        (
            "desktop-landscape",
            ViewportSize::new(1440, 900, 1.0),
            SafeAreaInsets::default(),
            DeviceFormFactor::Desktop,
            ViewportOrientation::Landscape,
            GraphicsStackProfile::UnifiedWgpu30Egui,
            true,
            true,
        ),
        (
            "desktop-portrait",
            ViewportSize::new(900, 1440, 1.5),
            SafeAreaInsets::default(),
            DeviceFormFactor::Tablet,
            ViewportOrientation::Portrait,
            GraphicsStackProfile::UnifiedWgpu30Egui,
            true,
            true,
        ),
        (
            "tablet-landscape",
            ViewportSize::new(1180, 820, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
            DeviceFormFactor::Desktop,
            ViewportOrientation::Landscape,
            GraphicsStackProfile::MobileNativeHost,
            false,
            true,
        ),
        (
            "tablet-portrait",
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
            DeviceFormFactor::Tablet,
            ViewportOrientation::Portrait,
            GraphicsStackProfile::MobileNativeHost,
            false,
            true,
        ),
        (
            "phone-landscape",
            ViewportSize::new(844, 390, 3.0),
            SafeAreaInsets {
                top: 0,
                bottom: 21,
                left: 47,
                right: 47,
            },
            DeviceFormFactor::Tablet,
            ViewportOrientation::Landscape,
            GraphicsStackProfile::MobileNativeHost,
            false,
            true,
        ),
        (
            "phone-portrait",
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
            DeviceFormFactor::Phone,
            ViewportOrientation::Portrait,
            GraphicsStackProfile::HeadlessCpu,
            false,
            false,
        ),
    ];

    for (
        label,
        viewport,
        safe_area,
        expected_form_factor,
        expected_orientation,
        profile,
        expected_uses_wgpu,
        expected_main_thread_loop,
    ) in cases
    {
        assert_eq!(
            profile.uses_wgpu(),
            expected_uses_wgpu,
            "uses_wgpu mismatch for {label}"
        );
        assert_eq!(
            profile.requires_main_thread_event_loop(),
            expected_main_thread_loop,
            "requires_main_thread_event_loop mismatch for {label}"
        );

        let layout = ResponsiveLayout::from_viewport(viewport, safe_area);
        assert_eq!(
            layout.form_factor, expected_form_factor,
            "form_factor mismatch for {label}"
        );
        assert_eq!(
            layout.orientation, expected_orientation,
            "orientation mismatch for {label}"
        );

        let mut bridge = HostBridgeState::new(profile);
        let mut host = HeadlessStubUiHost::with_profile(profile);

        assert_eq!(bridge.preferred_stack(), profile);
        assert_eq!(bridge.attachment_state(), SurfaceAttachmentState::Detached);
        assert!(bridge.attachment_state().is_detached());
        assert_eq!(bridge.attachment_state().viewport(), None);
        assert_eq!(bridge.attachment_state().stack(), None);
        assert_eq!(host.graphics_profile(), profile);
        assert_eq!(host.event_loop_generation(), 1);

        // Two full Headless -> Gui -> Headless hot-swap cycles.
        for cycle in 1_u64..=2 {
            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Gui, viewport)
                    .expect("Gui transition should enqueue"),
                "cycle {cycle} Gui enqueue failed for {label}"
            );
            // Redundant transition while already queued/attached is a no-op once applied.
            for cmd in bridge.drain_commands() {
                if let Some(ev) = host
                    .apply_command(cmd)
                    .expect("attach command must succeed")
                {
                    bridge.apply_event(ev);
                }
            }
            assert!(
                !bridge
                    .request_mode_transition(ExecutionMode::Gui, viewport)
                    .expect("idempotent Gui request should succeed")
            );

            assert!(host.attachment_state().is_attached());
            assert_eq!(host.attachment_state().viewport(), Some(viewport));
            assert_eq!(host.attachment_state().stack(), Some(profile));
            assert_eq!(bridge.attachment_state(), host.attachment_state());
            assert_eq!(bridge.headless_to_gui_transitions(), cycle);
            assert_eq!(host.attach_count(), cycle);
            assert_eq!(host.event_loop_generation(), 1);

            // Present a zero-copy GPU texture frame and a valid CPU RGBA frame.
            let gpu_frame = FrameSurfaceUpdate::gpu_texture(
                viewport,
                TextureHandleId::new(cycle),
                vec![DirtyRect::from_rect(layout.web_viewport_rect)],
                Some(cycle * 2 - 1),
            );
            assert!(!gpu_frame.is_full_redraw());
            assert!(gpu_frame.payload.is_gpu_zero_copy());
            assert!(gpu_frame.payload.has_valid_byte_len());
            host.present_frame(&gpu_frame)
                .expect("GPU frame presentation should succeed");

            let rgba = vec![0xAB_u8; 4 * 4 * 4];
            let cpu_frame =
                FrameSurfaceUpdate::cpu_rgba(viewport, 4, 4, &rgba, Vec::new(), Some(cycle * 2));
            assert!(cpu_frame.is_full_redraw());
            assert!(!cpu_frame.payload.is_gpu_zero_copy());
            assert_eq!(cpu_frame.payload.expected_rgba_byte_len(), Some(64));
            assert!(cpu_frame.payload.has_valid_byte_len());
            host.present_frame(&cpu_frame)
                .expect("CPU RGBA frame presentation should succeed");

            assert_eq!(host.presented_frames(), cycle * 2);
            assert_eq!(host.last_frame_sequence(), Some(cycle * 2));

            // Detach back to Headless without recreating the event loop.
            assert!(
                bridge
                    .request_mode_transition(ExecutionMode::Headless, viewport)
                    .expect("Headless transition should enqueue")
            );
            for cmd in bridge.drain_commands() {
                if let Some(ev) = host
                    .apply_command(cmd)
                    .expect("detach command must succeed")
                {
                    bridge.apply_event(ev);
                }
            }
            assert!(host.attachment_state().is_detached());
            assert_eq!(bridge.attachment_state(), SurfaceAttachmentState::Detached);
            assert_eq!(bridge.gui_to_headless_transitions(), cycle);
            assert_eq!(bridge.total_mode_transitions(), cycle * 2);
            assert_eq!(host.detach_count(), cycle);
            assert_eq!(host.event_loop_generation(), 1);
        }
    }
}

#[test]
fn host_bridge_enforces_command_queue_bounds_scale_sanitization_and_shutdown_fail_closed() {
    // Zero capacity clamps to 1.
    let mut tiny = HostBridgeState::with_command_capacity(GraphicsStackProfile::HeadlessCpu, 0);
    assert_eq!(tiny.max_pending_commands(), 1);
    tiny.enqueue_command(UiHostCommand::RequestRedraw)
        .expect("first command should fit");
    assert_eq!(
        tiny.enqueue_command(UiHostCommand::RequestRedraw),
        Err(UiHostError::CommandQueueFull { capacity: 1 })
    );
    assert_eq!(tiny.drain_commands().len(), 1);

    // Default capacity check.
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    assert_eq!(bridge.max_pending_commands(), DEFAULT_MAX_PENDING_COMMANDS);

    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);

    // Operations while detached reject cleanly.
    assert_eq!(
        host.apply_command(UiHostCommand::RequestRedraw),
        Err(UiHostError::SurfaceDetached)
    );
    assert_eq!(
        host.apply_command(UiHostCommand::UpdateViewport {
            viewport: ViewportSize::new(800, 600, 1.0),
        }),
        Err(UiHostError::SurfaceDetached)
    );

    // Adversarial non-finite and out-of-range scale factors are sanitized into [1.0, 10.0].
    for (raw_scale, expected_scale) in [
        (f32::NAN, 1.0_f32),
        (f32::INFINITY, 1.0_f32),
        (f32::NEG_INFINITY, 1.0_f32),
        (-2.5_f32, 1.0_f32),
        (0.25_f32, 1.0_f32),
        (25.0_f32, 10.0_f32),
    ] {
        let ev = host
            .attach_surface(ViewportSize {
                width: 1280,
                height: 720,
                scale_factor: raw_scale,
            })
            .expect("attach with adversarial scale factor should sanitize");
        bridge.apply_event(ev);
        match bridge.attachment_state() {
            SurfaceAttachmentState::Attached { scale_factor, .. } => {
                assert!(
                    (scale_factor - expected_scale).abs() <= f32::EPSILON,
                    "expected scale {expected_scale}, got {scale_factor} for raw {raw_scale}"
                );
            }
            SurfaceAttachmentState::Detached => panic!("surface should be attached"),
        }
    }

    // UpdateViewport emits ScaleFactorChanged when scale changes, RedrawRequested otherwise.
    let scale_ev = host
        .apply_command(UiHostCommand::UpdateViewport {
            viewport: ViewportSize::new(390, 844, 3.0),
        })
        .expect("viewport update should succeed");
    assert_eq!(
        scale_ev,
        Some(UiHostEvent::ScaleFactorChanged { scale_factor: 3.0 })
    );
    bridge.apply_event(scale_ev.expect("event present"));

    let redraw_ev = host
        .apply_command(UiHostCommand::UpdateViewport {
            viewport: ViewportSize::new(844, 390, 3.0),
        })
        .expect("orientation flip without scale change should succeed");
    assert_eq!(redraw_ev, Some(UiHostEvent::RedrawRequested));
    bridge.apply_event(redraw_ev.expect("event present"));
    assert_eq!(bridge.redraw_requests_received(), 1);

    // WindowCloseRequested latches until next attach.
    bridge.apply_event(UiHostEvent::WindowCloseRequested);
    assert!(bridge.window_close_requested());

    // Shutdown transitions both bridge and host into permanent fail-closed state.
    bridge
        .enqueue_command(UiHostCommand::Shutdown)
        .expect("shutdown command should enqueue");
    assert!(bridge.is_shut_down());
    assert_eq!(
        bridge.enqueue_command(UiHostCommand::RequestRedraw),
        Err(UiHostError::HostShutDown)
    );

    for cmd in bridge.drain_commands() {
        if let Some(ev) = host.apply_command(cmd).expect("shutdown must succeed") {
            bridge.apply_event(ev);
        }
    }
    assert!(host.is_shut_down());
    assert!(host.attachment_state().is_detached());
    assert_eq!(
        host.attach_surface(ViewportSize::new(1280, 800, 1.0)),
        Err(UiHostError::HostShutDown)
    );
    assert_eq!(host.detach_surface(), Err(UiHostError::HostShutDown));
    let dummy_frame = FrameSurfaceUpdate::gpu_texture(
        ViewportSize::new(1280, 800, 1.0),
        TextureHandleId::new(1),
        Vec::new(),
        Some(1),
    );
    assert_eq!(
        host.present_frame(&dummy_frame),
        Err(UiHostError::HostShutDown)
    );
    assert!(!host.drain_events().is_empty());
}

#[test]
fn frame_surface_update_validates_adversarial_cpu_rgba_and_clamps_dirty_rects() {
    let viewport = ViewportSize::new(390, 844, 3.0);
    let mut host = HeadlessStubUiHost::new();
    let _ = host
        .attach_surface(viewport)
        .expect("attach should succeed");

    // 0x0, 0xN, and Nx0 with empty slices have valid 0-byte length and never panic.
    for (w, h) in [(0_u32, 0_u32), (0, 100), (100, 0)] {
        let frame = FrameSurfaceUpdate::cpu_rgba(viewport, w, h, &[], Vec::new(), Some(1));
        assert_eq!(frame.payload.expected_rgba_byte_len(), Some(0));
        assert!(frame.payload.has_valid_byte_len());
        host.present_frame(&frame)
            .expect("zero-area empty slice should be accepted cleanly");
    }

    // Mismatched lengths and arithmetic-overflow dimensions fail cleanly.
    let invalid_cases: &[(u32, u32, &[u8], usize)] = &[
        (0, 0, &[1, 2, 3, 4], 0),
        (1, 1, &[], 4),
        (1, 1, &[0; 3], 4),
        (1, 1, &[0; 5], 4),
        (4, 4, &[0; 63], 64),
        (4, 4, &[0; 65], 64),
        (u32::MAX, u32::MAX, &[], usize::MAX),
        (u32::MAX, u32::MAX, &[0; 16], usize::MAX),
    ];

    let frames_before = host.presented_frames();
    for &(w, h, bytes, expected_len) in invalid_cases {
        let frame = FrameSurfaceUpdate::cpu_rgba(viewport, w, h, bytes, Vec::new(), Some(99));
        assert!(!frame.payload.has_valid_byte_len());
        assert_eq!(
            host.present_frame(&frame),
            Err(UiHostError::InvalidFramePayloadLength {
                expected: expected_len,
                actual: bytes.len(),
            })
        );
    }
    assert_eq!(
        host.presented_frames(),
        frames_before,
        "rejected frames must not increment presented_frames"
    );

    // DirtyRect clamping handles out-of-bounds and overflow origins safely.
    let clamped = DirtyRect::new(350, 800, 500, 500).clamped_to_viewport(viewport);
    assert_eq!(clamped, DirtyRect::new(350, 800, 40, 44));
    let outside = DirtyRect::new(9999, 9999, 100, 100).clamped_to_viewport(viewport);
    assert!(outside.is_empty());

    // Debug output is bounded and never dumps raw pixel bytes.
    let secret_pixels = vec![0xDE_u8; 64 * 64 * 4];
    let many_dirty = (0..20).map(|i| DirtyRect::new(i, i, 10, 10)).collect();
    let frame = FrameSurfaceUpdate::cpu_rgba(viewport, 64, 64, &secret_pixels, many_dirty, Some(7));
    let debug_str = format!("{frame:?}");
    assert!(debug_str.contains("byte_len: 16384"));
    assert!(debug_str.contains("dirty_rects_count: 20"));
    assert!(
        debug_str.len() < 2048,
        "Debug representation must stay bounded, got {} bytes",
        debug_str.len()
    );
    assert_eq!(
        FramePayloadRef::GpuTexture(TextureHandleId::new(7)).byte_len(),
        0
    );
}

// ============================================================================
// 2. Opt-in ADR 0004 `gui-wgpu` Headless Chrome, Drawer, Modal, CPU Fallback,
//    and AccessKitBridge Integration & Adversarial Tests
// ============================================================================

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_tests {
    use std::collections::{BTreeMap, HashSet};
    use std::sync::{Arc, Mutex};

    use browser_core::{
        ActionActorSegment, ActionOutcome, ActionRiskLevel, ActionSeverity,
        AuthorizationRiskAssessment, BrowserActionLogEntry, ControlMode, HandoffState,
        InMemoryTabManager, TabId, TabManager, TrustLevel, ViewportSize,
    };
    use browser_ui::{
        AccessKitBridge, AccessKitForwardingSink, AgentActivityEntry, AgentActivityKind,
        AgentCheckpointSummary, BookmarkEntry, BrowserControlCommand, BrowserDrawerKind,
        ChromeFocusTarget, ChromeRenderAction, ChromeRenderResult, CompatibilityNotice,
        DownloadItem, DownloadStatus, FrameSurfaceUpdate, HeadlessUiShell, HistoryEntry,
        InputEvent, InputOutcome, PreAuthDecisionCommand, SafeAreaInsets, SafetyPromptActionKind,
        SafetyPromptModel, ShellActionCommand, TabNavigationState, TextureHandleId, UiHost,
        UiHostError, UiShell, VIEWPORT_NODE_ID_BASE, ViewportAccessibilityNode,
        ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole, ViewportSurfaceBinding,
        WgpuEguiUiHost, WgpuHostConfig,
    };

    #[derive(Clone, Default)]
    struct SharedAccessKitSink {
        updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        window_events: Arc<Mutex<Vec<String>>>,
    }

    impl SharedAccessKitSink {
        fn snapshot(&self) -> Vec<accesskit::TreeUpdate> {
            self.updates.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn len(&self) -> usize {
            self.updates.lock().map(|g| g.len()).unwrap_or(0)
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        fn window_events(&self) -> Vec<String> {
            self.window_events
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        }
    }

    impl AccessKitForwardingSink for SharedAccessKitSink {
        fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
            if let Ok(mut guard) = self.updates.lock() {
                guard.push(update);
            }
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        fn process_window_event(
            &mut self,
            _window: Option<&winit::window::Window>,
            event: &winit::event::WindowEvent,
        ) {
            let label = match event {
                winit::event::WindowEvent::Focused(focused) => format!("focused:{focused}"),
                winit::event::WindowEvent::Resized(size) => {
                    format!("resized:{}x{}", size.width, size.height)
                }
                winit::event::WindowEvent::Moved(pos) => format!("moved:{},{}", pos.x, pos.y),
                _ => "other".to_owned(),
            };
            if let Ok(mut guard) = self.window_events.lock() {
                guard.push(label);
            }
        }
    }

    fn raw_input_for(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        }
    }

    fn build_rich_shell(
        viewport: ViewportSize,
        mode: ControlMode,
    ) -> (HeadlessUiShell, Vec<TabId>) {
        let mut tabs = InMemoryTabManager::new("wgpu-integration-session");
        let t1 = tabs
            .create_tab("https://www.rust-lang.org")
            .expect("tab 1 should be created");
        let t2 = tabs
            .create_child_tab(t1, "https://doc.rust-lang.org/book/")
            .expect("tab 2 should be created");
        let t3 = tabs
            .create_tab("https://crates.io")
            .expect("tab 3 should be created");

        let mut shell = HeadlessUiShell::new(viewport, HandoffState::Active { mode });
        shell.sync_tabs(&tabs.list_tabs());
        shell.set_navigation_state(TabNavigationState {
            can_go_back: true,
            can_go_forward: true,
            is_loading: false,
        });
        shell.bookmarks_mut().upsert_bookmark(BookmarkEntry {
            id: 1,
            title: "Rust Lang".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Docs".to_owned()),
            created_at_ms: 1_000,
        });
        shell.history_mut().record_visit(HistoryEntry {
            id: 1,
            title: "Crates.io".to_owned(),
            url: "https://crates.io".to_owned(),
            visited_at_ms: 2_000,
            visit_count: 4,
        });
        shell.downloads_mut().upsert_download(DownloadItem {
            id: 1,
            filename: "rust-book.pdf".to_owned(),
            source_url: "https://doc.rust-lang.org/book/".to_owned(),
            status: DownloadStatus::InProgress {
                received_bytes: 512,
                total_bytes: Some(1024),
            },
        });
        shell
            .ai_inspector_mut()
            .record_activity(AgentActivityEntry {
                entry_id: 1,
                timestamp_ms: 3_000,
                agent_id: "planner-1".to_owned(),
                bridge_channel: Some("mcp".to_owned()),
                kind: AgentActivityKind::ToolCall,
                summary: "Extracted semantic DOM snapshot".to_owned(),
                step_index: 1,
                redacted: false,
            });
        shell
            .ai_inspector_mut()
            .record_checkpoint(AgentCheckpointSummary {
                checkpoint_id: 10,
                step_index: 1,
                label: "Before form submit".to_owned(),
                created_at_ms: 3_100,
                url: "https://www.rust-lang.org".to_owned(),
            });
        shell.sync_action_log(vec![
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                "User opened Rust homepage",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            ),
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "click",
                "Agent inspected docs link",
                ActionSeverity::Warning,
                ActionOutcome::Succeeded,
            ),
            BrowserActionLogEntry::new(
                ActionActorSegment::NonAgenticLlm,
                "summarize",
                "Summarized release notes",
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            ),
        ]);
        (shell, vec![t1, t2, t3])
    }

    /// Finds the logical `egui` point center of a rendered widget whose AccessKit label
    /// matches `target_label` and satisfies `predicate` on its logical center position.
    fn find_widget_center_where(
        output: &egui::FullOutput,
        target_label: &str,
        predicate: impl Fn(egui::Pos2) -> bool,
    ) -> Option<egui::Pos2> {
        let update = output.platform_output.accesskit_update.as_ref()?;
        let zoom = output.pixels_per_point.max(1.0);

        let exact = update.nodes.iter().find_map(|(_, node)| {
            let label = node.label()?;
            let bounds = node.bounds()?;
            let center = egui::pos2(
                ((bounds.x0 + bounds.x1) * 0.5) as f32 / zoom,
                ((bounds.y0 + bounds.y1) * 0.5) as f32 / zoom,
            );
            if label == target_label && predicate(center) {
                Some(center)
            } else {
                None
            }
        });
        if exact.is_some() {
            return exact;
        }

        update.nodes.iter().find_map(|(_, node)| {
            let label = node.label()?;
            let bounds = node.bounds()?;
            let center = egui::pos2(
                ((bounds.x0 + bounds.x1) * 0.5) as f32 / zoom,
                ((bounds.y0 + bounds.y1) * 0.5) as f32 / zoom,
            );
            if label.contains(target_label) && predicate(center) {
                Some(center)
            } else {
                None
            }
        })
    }

    /// Renders a settle + layout pass to locate a widget by its AccessKit label (filtered by
    /// `predicate`), then performs a pointer move + press + release click in headless `egui`.
    fn click_widget_where(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        width: f32,
        height: f32,
        label: &str,
        predicate: impl Fn(egui::Pos2) -> bool,
    ) -> ChromeRenderResult {
        host.egui_ctx().enable_accesskit();

        // Settle pass so any recent zoom_factor or layout changes take effect before measuring.
        let (mut settle_out, _) = host.render_chrome_frame(shell, raw_input_for(width, height));
        settle_out.textures_delta.clear();

        // Pass 1: Layout pass so AccessKit exposes exact widget bounds.
        let (mut layout_out, _) = host.render_chrome_frame(shell, raw_input_for(width, height));
        let pos = find_widget_center_where(&layout_out, label, predicate).unwrap_or_else(|| {
            let labels: Vec<String> = layout_out
                .platform_output
                .accesskit_update
                .as_ref()
                .map(|u| {
                    u.nodes
                        .iter()
                        .filter_map(|(_, n)| n.label().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            panic!("widget with label {label:?} not found in rendered egui tree; available labels: {labels:?}");
        });
        layout_out.textures_delta.clear();

        // Pass 2: Pointer move + press.
        let mut press_input = raw_input_for(width, height);
        press_input.events.push(egui::Event::PointerMoved(pos));
        press_input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        let (mut press_out, press_res) = host.render_chrome_frame(shell, press_input);
        press_out.textures_delta.clear();

        // Pass 3: Pointer release triggers `.clicked()`.
        let mut release_input = raw_input_for(width, height);
        release_input.events.push(egui::Event::PointerMoved(pos));
        release_input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        let (mut release_out, mut release_res) = host.render_chrome_frame(shell, release_input);
        release_out.textures_delta.clear();

        // Combine any actions emitted during press or release.
        let mut combined_actions = press_res.actions;
        combined_actions.extend(release_res.actions);
        release_res.actions = combined_actions;
        release_res
    }

    fn click_widget_by_label(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        width: f32,
        height: f32,
        label: &str,
    ) -> ChromeRenderResult {
        click_widget_where(host, shell, width, height, label, |_| true)
    }

    fn pre_auth_assessment() -> AuthorizationRiskAssessment {
        AuthorizationRiskAssessment {
            level: ActionRiskLevel::High,
            score: 84,
            source_trust: TrustLevel::UntrustedWebContent,
            origin: "https://checkout.example".to_owned(),
            action_kind: "form.submit".to_owned(),
            reasons: vec![
                "Untrusted DOM form submission".to_owned(),
                "Sensitive payment origin".to_owned(),
            ],
        }
    }

    #[test]
    fn wgpu_host_top_bar_omnibox_tabs_navigation_and_chrome_actions() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: viewport,
            ..WgpuHostConfig::default()
        });
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");

        let (mut shell, tab_ids) = build_rich_shell(viewport, ControlMode::AutonomousAgent);
        shell.sync_compatibility_notices(vec![CompatibilityNotice::new(
            "com.widevine.alpha",
            "Proprietary DRM playback is unavailable in Pure-Rust mode.",
            "Rust-browser does not circumvent DRM.",
        )]);

        // Initial render verifies top bar, compatibility notice, and measured viewport rect.
        host.egui_ctx().enable_accesskit();
        let (mut out, res) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out.textures_delta.clear();
        assert!(!out.shapes.is_empty());
        assert_eq!(res.compatibility_notice_count, 1);
        assert!(!res.right_drawer_visible);
        assert!(!res.safety_prompt_visible);
        let vp = res
            .viewport_rect_points
            .expect("viewport rect must be reported");
        assert!(vp[2] > 400.0 && vp[3] > 400.0);

        // 1. Back / Forward / Reload / Stop buttons emit corresponding BrowserControlCommands.
        let _ = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "<");
        assert!(
            shell
                .drain_shell_commands()
                .contains(&ShellActionCommand::BrowserControl(
                    BrowserControlCommand::NavigateBack
                ))
        );

        let _ = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, ">");
        assert!(
            shell
                .drain_shell_commands()
                .contains(&ShellActionCommand::BrowserControl(
                    BrowserControlCommand::NavigateForward
                ))
        );

        let _ = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "Reload");
        assert!(
            shell
                .drain_shell_commands()
                .contains(&ShellActionCommand::BrowserControl(
                    BrowserControlCommand::ReloadPage
                ))
        );

        // Switch to loading state so the Reload button becomes Stop and emits StopLoading.
        shell.set_navigation_state(TabNavigationState {
            can_go_back: true,
            can_go_forward: true,
            is_loading: true,
        });
        let _ = click_widget_where(&mut host, &mut shell, 1440.0, 900.0, "Stop", |pos| {
            pos.y < 48.0 && pos.x < 400.0
        });
        assert!(
            shell
                .drain_shell_commands()
                .contains(&ShellActionCommand::BrowserControl(
                    BrowserControlCommand::StopLoading
                ))
        );

        // 2. Omnibox draft + submit via shell and rendered reflection.
        let committed_secure = shell.url_bar().is_secure;
        shell.set_url_bar_draft("https://docs.rs/egui");
        assert_eq!(shell.url_bar().is_secure, committed_secure);
        assert_eq!(
            shell.submit_url_bar(),
            Some(BrowserControlCommand::NavigateToUrl {
                url: "https://docs.rs/egui".to_owned(),
            })
        );
        let _ = shell.drain_shell_commands();

        // 3. Tab strip "+ New Tab" emits NewTab command; clicking a tab emits SelectTab.
        let _ = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "+ New Tab");
        assert!(
            shell
                .drain_shell_commands()
                .contains(&ShellActionCommand::BrowserControl(
                    BrowserControlCommand::NewTab
                ))
        );

        // Click the first tab item in the vertical Tab Tree sidebar.
        let select_res = click_widget_by_label(
            &mut host,
            &mut shell,
            1440.0,
            900.0,
            "https://www.rust-lang.org",
        );
        assert!(
            select_res
                .actions
                .contains(&ChromeRenderAction::SelectTab(tab_ids[0])),
            "expected SelectTab({:?}), got {:?}",
            tab_ids[0],
            select_res.actions
        );

        // 4. Handoff switch emits RequestControlMode(HumanGui) when in AutonomousAgent mode,
        //    and RequestControlMode(AutonomousAgent) when in HumanGui mode.
        let human_res = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "Human");
        assert!(
            human_res
                .actions
                .contains(&ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui
                )),
            "expected RequestControlMode(HumanGui), got {:?}",
            human_res.actions
        );
        shell.sync_handoff(HandoffState::Active {
            mode: ControlMode::HumanGui,
        });

        let ai_res = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "AI Agent Mode");
        assert!(
            ai_res
                .actions
                .contains(&ChromeRenderAction::RequestControlMode(
                    ControlMode::AutonomousAgent
                )),
            "expected RequestControlMode(AutonomousAgent), got {:?}",
            ai_res.actions
        );
        shell.sync_handoff(HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        });

        // 5. Crimson Emergency Stop button emits ChromeRenderAction::EmergencyStop and latches shell.
        let stop_res =
            click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "Emergency Stop");
        assert!(
            stop_res
                .actions
                .contains(&ChromeRenderAction::EmergencyStop),
            "expected EmergencyStop action, got {:?}",
            stop_res.actions
        );
        assert!(shell.emergency_stop_triggered());
    }

    #[test]
    fn wgpu_host_drawers_open_switch_and_close_across_devices_orientations_and_200_percent_zoom() {
        let viewports = [
            ("desktop-landscape", ViewportSize::new(1440, 900, 1.0)),
            ("desktop-portrait", ViewportSize::new(900, 1440, 1.0)),
            ("tablet-landscape", ViewportSize::new(1180, 820, 2.0)),
            ("tablet-portrait", ViewportSize::new(820, 1180, 2.0)),
            ("phone-landscape", ViewportSize::new(844, 390, 3.0)),
            ("phone-portrait", ViewportSize::new(390, 844, 3.0)),
        ];

        let drawers = [
            BrowserDrawerKind::Bookmarks,
            BrowserDrawerKind::History,
            BrowserDrawerKind::Downloads,
            BrowserDrawerKind::AiInspector,
            BrowserDrawerKind::ActionLog,
        ];

        let mut host = WgpuEguiUiHost::default();
        let (mut shell, _) =
            build_rich_shell(ViewportSize::new(1440, 900, 1.0), ControlMode::HumanGui);

        // Bind a CPU RGBA frame so the central viewport paints an image across all viewports
        // including narrow Phone Portrait at 200% zoom.
        let _ = host
            .attach_surface(ViewportSize::new(1440, 900, 1.0))
            .expect("attach should succeed");
        let rgba = vec![0x77_u8; 4 * 4 * 4];
        let frame = FrameSurfaceUpdate::cpu_rgba(
            ViewportSize::new(1440, 900, 1.0),
            4,
            4,
            &rgba,
            Vec::new(),
            Some(1),
        );
        host.present_frame(&frame)
            .expect("CPU RGBA frame should upload");

        for (label, viewport) in viewports {
            shell.update_viewport(viewport, SafeAreaInsets::default());

            for &(zoom, high_contrast) in &[(1.0_f32, false), (2.0_f32, true)] {
                let mut settings = shell.settings().clone();
                settings.font_scale = zoom;
                settings.high_contrast_mode = high_contrast;
                shell.update_settings(settings);

                // Closed baseline.
                host.drawer_state_mut().settings_open = false;
                shell.close_drawer();
                let (mut base_out, base_res) = host.render_chrome_frame(
                    &mut shell,
                    raw_input_for(viewport.width as f32, viewport.height as f32),
                );
                base_out.textures_delta.clear();
                assert!(
                    !base_out.shapes.is_empty(),
                    "baseline frame should emit shapes for {label} @ {zoom}x"
                );
                assert!(
                    !base_res.right_drawer_visible,
                    "drawer should be closed for {label} @ {zoom}x"
                );

                // Open and switch across all 5 utility/inspector drawers.
                for drawer in drawers {
                    shell.open_drawer(drawer);
                    assert_eq!(shell.active_drawer(), Some(drawer));
                    let (mut out, res) = host.render_chrome_frame(
                        &mut shell,
                        raw_input_for(viewport.width as f32, viewport.height as f32),
                    );
                    out.textures_delta.clear();
                    assert!(
                        !out.shapes.is_empty(),
                        "drawer {drawer:?} should emit shapes for {label} @ {zoom}x"
                    );
                    assert!(
                        res.right_drawer_visible,
                        "drawer {drawer:?} must be visible for {label} @ {zoom}x"
                    );
                }

                // Switch to Settings drawer, render, then close cleanly.
                host.drawer_state_mut().settings_open = true;
                let (mut settings_out, settings_res) = host.render_chrome_frame(
                    &mut shell,
                    raw_input_for(viewport.width as f32, viewport.height as f32),
                );
                settings_out.textures_delta.clear();
                assert!(!settings_out.shapes.is_empty());
                assert!(settings_res.right_drawer_visible);

                host.drawer_state_mut().settings_open = false;
                shell.close_drawer();
                let (mut closed_out, closed_res) = host.render_chrome_frame(
                    &mut shell,
                    raw_input_for(viewport.width as f32, viewport.height as f32),
                );
                closed_out.textures_delta.clear();
                assert!(!closed_res.right_drawer_visible);
            }
        }

        // Interactive top-bar toggle switching on Desktop 100% zoom: BM -> Hist -> DL -> AI -> Log -> close.
        let desktop = ViewportSize::new(1440, 900, 1.0);
        shell.update_viewport(desktop, SafeAreaInsets::default());
        let mut settings = shell.settings().clone();
        settings.font_scale = 1.0;
        settings.high_contrast_mode = false;
        shell.update_settings(settings);

        for (btn_label, expected_drawer) in [
            ("BM", BrowserDrawerKind::Bookmarks),
            ("Hist", BrowserDrawerKind::History),
            ("DL", BrowserDrawerKind::Downloads),
            ("AI", BrowserDrawerKind::AiInspector),
            ("Log", BrowserDrawerKind::ActionLog),
        ] {
            let res = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, btn_label);
            assert!(res.right_drawer_visible);
            assert_eq!(shell.active_drawer(), Some(expected_drawer));
        }
        // Clicking the currently active drawer toggle ("Log") closes it.
        let close_res = click_widget_by_label(&mut host, &mut shell, 1440.0, 900.0, "Log");
        assert_eq!(shell.active_drawer(), None);
        assert!(!close_res.right_drawer_visible);
    }

    #[test]
    fn wgpu_host_pre_auth_modal_renders_risk_trust_details_and_all_five_decisions() {
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");
        let (mut shell, _) = build_rich_shell(viewport, ControlMode::AutonomousAgent);
        let assessment = pre_auth_assessment();

        let all_five = [
            (
                "Deny",
                SafetyPromptActionKind::Deny,
                PreAuthDecisionCommand::Deny,
            ),
            (
                "Allow Once",
                SafetyPromptActionKind::Approve,
                PreAuthDecisionCommand::AllowOnce,
            ),
            (
                "Allow 5 Times",
                SafetyPromptActionKind::Approve,
                PreAuthDecisionCommand::AllowTimes(5),
            ),
            (
                "Allow for Session",
                SafetyPromptActionKind::Approve,
                PreAuthDecisionCommand::AllowForSession,
            ),
            (
                "Allow Permanently",
                SafetyPromptActionKind::Approve,
                PreAuthDecisionCommand::AllowPermanently,
            ),
        ];

        for (button_label, expected_kind, expected_decision) in all_five {
            let prompt = SafetyPromptModel::from_pre_authorization(
                &assessment,
                "Submit payment form on checkout.example",
                Some("dom:form#pay".to_owned()),
                5,
            );
            shell.open_safety_prompt(prompt);
            let _ = shell.drain_shell_commands();

            // Verify modal renders visibly before clicking.
            host.egui_ctx().enable_accesskit();
            let (mut pre_out, pre_res) =
                host.render_chrome_frame(&mut shell, raw_input_for(1280.0, 800.0));
            pre_out.textures_delta.clear();
            assert!(pre_res.safety_prompt_visible);

            // Click the specific granular decision button in headless egui.
            let click_res =
                click_widget_by_label(&mut host, &mut shell, 1280.0, 800.0, button_label);
            assert!(
                click_res
                    .actions
                    .contains(&ChromeRenderAction::ResolveSafetyPrompt {
                        action: expected_kind,
                        pre_auth: Some(expected_decision),
                    }),
                "clicking {button_label:?} should emit ResolveSafetyPrompt({expected_kind:?}, Some({expected_decision:?})), got {:?}",
                click_res.actions
            );
            assert!(
                shell.active_safety_prompt().is_none(),
                "modal must close after clicking {button_label:?}"
            );
            let commands = shell.drain_shell_commands();
            assert!(
                commands.contains(&ShellActionCommand::PreAuthDecision(expected_decision)),
                "expected PreAuthDecision({expected_decision:?}), got {commands:?}"
            );
        }

        // Verify Escape dismissal and Phone Portrait + 200% zoom modal rendering.
        let phone = ViewportSize::new(390, 844, 3.0);
        shell.update_viewport(phone, SafeAreaInsets::default());
        let mut settings = shell.settings().clone();
        settings.font_scale = 2.0;
        shell.update_settings(settings);

        shell.open_safety_prompt(SafetyPromptModel::from_pre_authorization(
            &assessment,
            "Submit payment form on checkout.example",
            Some("dom:form#pay".to_owned()),
            3,
        ));
        let (mut phone_out, phone_res) =
            host.render_chrome_frame(&mut shell, raw_input_for(390.0, 844.0));
        phone_out.textures_delta.clear();
        assert!(!phone_out.shapes.is_empty());
        assert!(phone_res.safety_prompt_visible);

        let mut esc_input = raw_input_for(390.0, 844.0);
        esc_input.events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: Some(egui::Key::Escape),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let (mut esc_out, esc_res) = host.render_chrome_frame(&mut shell, esc_input);
        esc_out.textures_delta.clear();
        assert!(
            esc_res
                .actions
                .contains(&ChromeRenderAction::DismissSafetyPrompt)
        );
        assert!(shell.active_safety_prompt().is_none());
    }

    #[test]
    fn wgpu_host_cpu_rgba_viewport_fallback_handles_adversarial_and_degenerate_frames() {
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let (mut shell, _) = build_rich_shell(viewport, ControlMode::HumanGui);
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");

        // 1. Zero-dimension frames with empty buffers degrade safely to 1x1 fallback and render.
        for (seq, (w, h)) in [(1_u64, (0_u32, 0_u32)), (2, (0, 64)), (3, (64, 0))] {
            let frame = FrameSurfaceUpdate::cpu_rgba(viewport, w, h, &[], Vec::new(), Some(seq));
            host.present_frame(&frame)
                .expect("zero-dimension empty CPU RGBA frame should degrade gracefully");
            assert!(matches!(
                host.viewport_textures().active_binding(),
                Some(ViewportSurfaceBinding::CpuFallback { width, height, .. })
                    if width == w && height == h
            ));
            let (mut out, res) = host.render_chrome_frame(&mut shell, raw_input_for(1280.0, 800.0));
            out.textures_delta.clear();
            assert!(!out.shapes.is_empty());
            assert!(res.viewport_rect_points.is_some());
        }

        let binding_before_errors = host.viewport_textures().active_binding();
        let presented_before_errors = host.presented_frames();

        // 2. Mismatched buffer lengths and oversized/overflow dimensions fail cleanly without panic.
        let adversarial_frames: &[(u32, u32, &[u8], usize)] = &[
            (0, 0, &[0xFF; 4], 0),
            (1, 1, &[], 4),
            (1, 1, &[0xAA; 3], 4),
            (1, 1, &[0xAA; 5], 4),
            (16, 16, &[0xBB; 16 * 16 * 4 - 1], 16 * 16 * 4),
            (16, 16, &[0xBB; 16 * 16 * 4 + 1], 16 * 16 * 4),
            (65_536, 65_536, &[], 65_536_usize * 65_536 * 4),
            (
                1_000_000,
                1_000_000,
                &[0; 16],
                1_000_000_usize * 1_000_000 * 4,
            ),
            (u32::MAX, u32::MAX, &[], usize::MAX),
            (u32::MAX, 4, &[0; 16], (u32::MAX as usize) * 4 * 4),
        ];

        for &(w, h, bytes, expected) in adversarial_frames {
            let bad = FrameSurfaceUpdate::cpu_rgba(viewport, w, h, bytes, Vec::new(), Some(999));
            assert_eq!(
                host.present_frame(&bad),
                Err(UiHostError::InvalidFramePayloadLength {
                    expected,
                    actual: bytes.len(),
                })
            );
        }

        assert_eq!(host.presented_frames(), presented_before_errors);
        assert_eq!(
            host.viewport_textures().active_binding(),
            binding_before_errors
        );

        // 3. Subsequent valid CPU RGBA frame and GPU zero-copy frame both succeed cleanly.
        let valid_rgba = vec![0x33_u8; 8 * 8 * 4];
        let valid_cpu =
            FrameSurfaceUpdate::cpu_rgba(viewport, 8, 8, &valid_rgba, Vec::new(), Some(10));
        host.present_frame(&valid_cpu)
            .expect("valid CPU RGBA frame should upload");
        assert_eq!(host.last_frame_sequence(), Some(10));
        let (mut out, _) = host.render_chrome_frame(&mut shell, raw_input_for(1280.0, 800.0));
        out.textures_delta.clear();
        assert!(!out.shapes.is_empty());

        let handle = TextureHandleId::new(42);
        host.viewport_textures_mut()
            .register_texture_id(handle, egui::TextureId::User(4200));
        let gpu_frame = FrameSurfaceUpdate::gpu_texture(viewport, handle, Vec::new(), Some(11));
        host.present_frame(&gpu_frame)
            .expect("GPU zero-copy frame should bind");
        assert!(
            host.viewport_textures()
                .active_binding()
                .is_some_and(ViewportSurfaceBinding::is_gpu_zero_copy)
        );
        assert!(
            host.viewport_textures_mut()
                .unregister_wgpu_texture(None, handle)
        );
        assert_eq!(host.viewport_textures().active_binding(), None);
    }

    #[test]
    fn wgpu_host_accesskit_bridge_unified_tree_and_focus_boundary_transitions_without_collisions() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");
        let (mut shell, _) = build_rich_shell(viewport, ControlMode::HumanGui);

        // Build a viewport subtree containing adversarial engine-local node IDs that intentionally
        // overlap chrome/modal/tab numeric constants (0, 1, 2, 7, 1_000, 1_000_000).
        let mut nodes = BTreeMap::new();

        let mut doc_root =
            ViewportAccessibilityNode::new(0, ViewportNodeRole::Main, "Main content");
        doc_root.children = vec![1, 2, 7, 1_000, 1_000_000];
        doc_root.viewport_bounds = Some(ViewportBounds::new(0.0, 0.0, 1000.0, 700.0));
        nodes.insert(0, doc_root);

        let mut heading =
            ViewportAccessibilityNode::new(1, ViewportNodeRole::Heading, "Rust Documentation");
        heading.level = Some(1);
        heading.viewport_bounds = Some(ViewportBounds::new(20.0, 20.0, 400.0, 40.0));
        nodes.insert(1, heading);

        let mut first_btn =
            ViewportAccessibilityNode::new(2, ViewportNodeRole::Button, "Get Started");
        first_btn.viewport_bounds = Some(ViewportBounds::new(20.0, 80.0, 140.0, 44.0));
        nodes.insert(2, first_btn);

        let mut search_input =
            ViewportAccessibilityNode::new(7, ViewportNodeRole::TextBox, "Search docs");
        search_input.value = Some("wgpu".to_owned());
        search_input.viewport_bounds = Some(ViewportBounds::new(20.0, 140.0, 260.0, 40.0));
        nodes.insert(7, search_input);

        let mut disabled_btn =
            ViewportAccessibilityNode::new(1_000, ViewportNodeRole::Button, "Disabled action");
        disabled_btn.disabled = true;
        nodes.insert(1_000, disabled_btn);

        let mut last_link =
            ViewportAccessibilityNode::new(1_000_000, ViewportNodeRole::Link, "API Reference");
        last_link.viewport_bounds = Some(ViewportBounds::new(20.0, 200.0, 180.0, 32.0));
        nodes.insert(1_000_000, last_link);

        let subtree = ViewportAccessibilitySubtree {
            url: "https://www.rust-lang.org".to_owned(),
            title: "Rust Lang".to_owned(),
            root_ids: vec![0],
            nodes,
            focus_order: vec![2, 7, 1_000, 1_000_000],
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "en-US".to_owned(),
            ..Default::default()
        };
        shell.mount_viewport_accessibility(subtree);

        // Attach DesktopAccessKitAdapter with a shared recording sink.
        let sink = SharedAccessKitSink::default();
        let initial_count = host
            .accesskit_adapter_mut()
            .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
        assert_eq!(initial_count, 1);
        assert!(host.accesskit_adapter().is_attached());

        let assert_tree_invariants = |update: &accesskit::TreeUpdate, context: &str| {
            let mut seen_ids = HashSet::new();
            for (id, _) in &update.nodes {
                assert!(
                    seen_ids.insert(*id),
                    "duplicate AccessKit NodeId {id:?} detected in {context}"
                );
            }
            assert!(
                seen_ids.contains(&AccessKitBridge::ROOT_NODE_ID),
                "root node missing in {context}"
            );
            assert!(
                seen_ids.contains(&AccessKitBridge::WEB_VIEWPORT_NODE_ID),
                "web viewport node missing in {context}"
            );
            assert!(
                seen_ids.contains(&update.focus),
                "focus target {:?} not present in nodes for {context}",
                update.focus
            );
            // Verify every adversarial viewport local ID is strictly partitioned above VIEWPORT_NODE_ID_BASE.
            for local_id in [0_u64, 1, 2, 7, 1_000, 1_000_000] {
                let expected_id = AccessKitBridge::viewport_node_id(local_id);
                assert!(AccessKitBridge::is_viewport_node_id(expected_id));
                assert!(expected_id.0 >= VIEWPORT_NODE_ID_BASE);
                assert_eq!(
                    AccessKitBridge::extract_viewport_node_id(expected_id),
                    Some(local_id)
                );
                assert!(
                    seen_ids.contains(&expected_id),
                    "viewport node {local_id} ({expected_id:?}) missing in {context}"
                );
            }
        };

        assert_tree_invariants(&sink.snapshot()[0], "initial attach");

        // Forward focus-boundary traversal: enter viewport from chrome, walk all enabled
        // viewport nodes (skipping disabled node 1_000), and exit cleanly back to chrome!
        shell.set_focus(ChromeFocusTarget::WebViewport);
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(2),
            }
        );
        let (mut out1, _) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out1.textures_delta.clear();
        let latest = sink.snapshot().pop().expect("update should be forwarded");
        assert_tree_invariants(&latest, "focused viewport node 2");
        assert_eq!(latest.focus, AccessKitBridge::viewport_node_id(2));

        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(7),
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(1_000_000),
            }
        );

        // Next FocusNext exits the viewport back into chrome without trapping.
        let exit_forward = shell.handle_input_command(InputEvent::FocusNext);
        assert!(
            matches!(
                exit_forward,
                InputOutcome::FocusChanged { target }
                    if !matches!(target, ChromeFocusTarget::ViewportNode(_))
            ),
            "forward exit from last viewport node must return to chrome, got {exit_forward:?}"
        );
        let (mut out2, _) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out2.textures_delta.clear();
        let latest_after_exit = sink.snapshot().pop().expect("exit update forwarded");
        assert_tree_invariants(&latest_after_exit, "after forward viewport exit");
        assert!(!AccessKitBridge::is_viewport_node_id(
            latest_after_exit.focus
        ));

        // Backward focus-boundary traversal: Shift+Tab from chrome re-enters at last viewport node,
        // walks backwards to first viewport node, then exits cleanly back to chrome.
        let reenter_back = shell.handle_input_command(InputEvent::FocusPrevious);
        assert_eq!(
            reenter_back,
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(1_000_000),
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusPrevious),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(7),
            }
        );
        assert_eq!(
            shell.handle_input_command(InputEvent::FocusPrevious),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::ViewportNode(2),
            }
        );
        let exit_backward = shell.handle_input_command(InputEvent::FocusPrevious);
        assert!(
            matches!(
                exit_backward,
                InputOutcome::FocusChanged { target }
                    if !matches!(target, ChromeFocusTarget::ViewportNode(_))
            ),
            "backward exit from first viewport node must return to chrome, got {exit_backward:?}"
        );

        // Opening drawer + safety prompt simultaneously still has zero NodeId collisions.
        shell.open_drawer(BrowserDrawerKind::AiInspector);
        shell.open_safety_prompt(SafetyPromptModel::from_pre_authorization(
            &pre_auth_assessment(),
            "Confirm sensitive action",
            None,
            5,
        ));
        let (mut out3, _) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out3.textures_delta.clear();
        let modal_update = sink.snapshot().pop().expect("modal update forwarded");
        assert_tree_invariants(&modal_update, "drawer + safety prompt + viewport");

        // push_initial_tree forwards an immediate snapshot while attached.
        let snapshot = shell.accessibility_snapshot();
        assert!(host.accesskit_adapter_mut().push_initial_tree(&snapshot));

        // Detach stops forwarding cleanly; mutations while detached produce zero forwarded updates.
        let count_before_detach = sink.len();
        host.accesskit_adapter_mut()
            .detach_accessibility_adapter(&mut shell);
        assert!(!host.accesskit_adapter().is_attached());
        assert!(!host.accesskit_adapter_mut().push_initial_tree(&snapshot));

        shell.dismiss_safety_prompt();
        shell.close_drawer();
        let (mut out4, _) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out4.textures_delta.clear();
        assert_eq!(sink.len(), count_before_detach);
    }

    #[test]
    fn wgpu_host_accesskit_deactivation_pauses_tree_forwards_window_events_and_reactivates() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let (mut shell, _) = build_rich_shell(viewport, ControlMode::HumanGui);
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");

        let sink = SharedAccessKitSink::default();
        let initial_forwarded = host
            .accesskit_adapter_mut()
            .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
        assert_eq!(initial_forwarded, 1);
        assert!(host.accesskit_adapter().is_attached());
        assert!(host.accesskit_adapter().is_tree_active());

        // Render chrome frame to populate real chrome bounds on the AccessKitBridge.
        let (mut out1, _) = host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
        out1.textures_delta.clear();
        let before_pause_update = sink.snapshot().pop().expect("bounds update forwarded");
        assert!(
            before_pause_update
                .nodes
                .iter()
                .any(|(id, _)| *id == AccessKitBridge::ROOT_NODE_ID)
        );
        let url_bounds_before_pause = before_pause_update
            .nodes
            .iter()
            .find(|(id, _)| *id == AccessKitBridge::URL_BAR_NODE_ID)
            .and_then(|(_, node)| node.bounds())
            .expect("URL bar bounds should be populated before deactivation");

        // Deactivate tree publishing (idempotently) while keeping the sink attached.
        host.accesskit_adapter_mut()
            .deactivate_accessibility_tree(&mut shell);
        host.accesskit_adapter_mut()
            .deactivate_accessibility_tree(&mut shell);
        assert!(host.accesskit_adapter().is_attached());
        assert!(!host.accesskit_adapter().is_tree_active());
        assert!(!shell.is_accessibility_attached());

        // Mutations and chrome renders while paused must emit zero tree updates.
        let count_while_paused = sink.len();
        shell.open_drawer(BrowserDrawerKind::AiInspector);
        let (mut out2, _) = host.render_chrome_frame(&mut shell, raw_input_for(1280.0, 720.0));
        out2.textures_delta.clear();
        assert_eq!(sink.len(), count_while_paused);

        // Window events still reach the live sink while tree publishing is paused.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let focus_ev = winit::event::WindowEvent::Focused(false);
            let resize_ev =
                winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(1280, 720));
            let move_ev =
                winit::event::WindowEvent::Moved(winit::dpi::PhysicalPosition::new(10, 20));
            host.accesskit_adapter_mut()
                .process_window_event(None, &focus_ev);
            host.accesskit_adapter_mut()
                .process_window_event(None, &resize_ev);
            host.accesskit_adapter_mut()
                .process_window_event(None, &move_ev);
            assert_eq!(
                sink.window_events(),
                vec![
                    "focused:false".to_owned(),
                    "resized:1280x720".to_owned(),
                    "moved:10,20".to_owned(),
                ]
            );
        }

        // Reactivate -> pushes exactly one fresh initial tree with preserved chrome bounds.
        assert!(
            host.accesskit_adapter_mut()
                .reactivate_and_push_initial_tree(&mut shell)
        );
        assert!(host.accesskit_adapter().is_attached());
        assert!(host.accesskit_adapter().is_tree_active());
        assert!(shell.is_accessibility_attached());
        assert_eq!(sink.len(), count_while_paused + 1);

        let reactivated_update = sink.snapshot().pop().expect("reactivated tree forwarded");
        assert!(
            reactivated_update
                .nodes
                .iter()
                .any(|(id, _)| *id == AccessKitBridge::ROOT_NODE_ID)
        );
        assert_eq!(
            reactivated_update.tree.as_ref().map(|t| t.root),
            Some(AccessKitBridge::ROOT_NODE_ID)
        );
        let url_bounds_after_reactivate = reactivated_update
            .nodes
            .iter()
            .find(|(id, _)| *id == AccessKitBridge::URL_BAR_NODE_ID)
            .and_then(|(_, node)| node.bounds());
        assert_eq!(url_bounds_after_reactivate, Some(url_bounds_before_pause));

        // Subsequent shell mutations resume normal live forwarding.
        shell.close_drawer();
        assert_eq!(host.accesskit_adapter_mut().flush_pending(), 1);
        assert_eq!(sink.len(), count_while_paused + 2);

        // Full surface detach tears down the sink, stops window-event forwarding, and blocks reactivation.
        let count_before_detach = sink.len();
        host.accesskit_adapter_mut()
            .detach_accessibility_adapter(&mut shell);
        assert!(!host.accesskit_adapter().is_attached());
        assert!(!host.accesskit_adapter().is_tree_active());
        assert!(!shell.is_accessibility_attached());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let focus_ev = winit::event::WindowEvent::Focused(true);
            host.accesskit_adapter_mut()
                .process_window_event(None, &focus_ev);
            assert_eq!(sink.window_events().len(), 3);
        }
        assert!(
            !host
                .accesskit_adapter_mut()
                .reactivate_and_push_initial_tree(&mut shell)
        );
        assert!(!shell.is_accessibility_attached());
        assert_eq!(sink.len(), count_before_detach);
    }

    #[test]
    fn wgpu_host_utility_drawers_virtualize_large_lists_across_80_to_200_font_scale() {
        use browser_core::{
            ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity,
            BrowserActionLogEntry,
        };
        use browser_ui::{
            AgentActivityEntry, AgentActivityKind, BookmarkEntry, DownloadItem, DownloadStatus,
            HistoryEntry,
        };

        fn collect_shape_texts(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<String>) {
            fn walk(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
                match shape {
                    egui::epaint::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                    egui::epaint::Shape::Vec(children) => {
                        for child in children {
                            walk(child, out);
                        }
                    }
                    _ => {}
                }
            }
            for clipped in shapes {
                walk(&clipped.shape, out);
            }
        }

        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut host = WgpuEguiUiHost::default();
        let _ = host
            .attach_surface(viewport)
            .expect("attach should succeed");
        let (mut shell, _) = build_rich_shell(viewport, ControlMode::HumanGui);

        shell.bookmarks_mut().entries.clear();
        shell.history_mut().entries.clear();
        shell.downloads_mut().items.clear();
        shell.ai_inspector_mut().activity_stream.clear();
        shell.ai_inspector_mut().max_entries = 1_000;

        let mut action_entries = Vec::with_capacity(1_000);
        for i in 0..1_000_usize {
            let id = (i + 1) as u64;
            shell.bookmarks_mut().entries.push(BookmarkEntry {
                id,
                title: format!("SynthBookmark-{i:04}"),
                url: format!("https://example.org/b/{i:04}"),
                folder: Some("Work".to_owned()),
                created_at_ms: id,
            });
            shell.history_mut().entries.push(HistoryEntry {
                id,
                title: format!("SynthHistory-{i:04}"),
                url: format!("https://example.org/h/{i:04}"),
                visited_at_ms: id,
                visit_count: 2,
            });
            shell.downloads_mut().items.push(DownloadItem {
                id,
                filename: format!("SynthDownload-{i:04}.tar"),
                source_url: format!("https://example.org/d/{i:04}.tar"),
                status: DownloadStatus::Completed,
            });
            shell
                .ai_inspector_mut()
                .activity_stream
                .push(AgentActivityEntry {
                    entry_id: id,
                    timestamp_ms: id,
                    step_index: i,
                    agent_id: "planner-agent".to_owned(),
                    bridge_channel: None,
                    kind: AgentActivityKind::ToolCall,
                    summary: format!("SynthActivity-{i:04}"),
                    redacted: false,
                });
            let mut log_entry = BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                format!("SynthActionLog-{i:04}"),
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            );
            log_entry.entry_id = id;
            action_entries.push(log_entry);
        }
        shell.action_log_viewer_mut().sync_entries(action_entries);
        for id in 1..=250_u64 {
            shell.action_log_viewer_mut().toggle_select_entry(id);
        }
        let mut large_export = "X".repeat(128 * 1024);
        large_export.push_str("UNRENDERED_EXPORT_TAIL");
        let full_export_len = large_export.len();
        shell
            .action_log_viewer_mut()
            .record_export(ActionLogFileFormat::Json, large_export);

        for font_scale in [0.8_f32, 1.0_f32, 2.0_f32] {
            let mut settings = shell.settings().clone();
            settings.font_scale = font_scale;
            shell.update_settings(settings);

            for (drawer, visible_marker, offscreen_marker, prefix) in [
                (
                    BrowserDrawerKind::Bookmarks,
                    "SynthBookmark-0000",
                    "SynthBookmark-0999",
                    "SynthBookmark-",
                ),
                (
                    BrowserDrawerKind::History,
                    "SynthHistory-0000",
                    "SynthHistory-0999",
                    "SynthHistory-",
                ),
                (
                    BrowserDrawerKind::Downloads,
                    "SynthDownload-0000.tar",
                    "SynthDownload-0999.tar",
                    "SynthDownload-",
                ),
                (
                    BrowserDrawerKind::AiInspector,
                    "SynthActivity-0999",
                    "SynthActivity-0000",
                    "SynthActivity-",
                ),
                (
                    BrowserDrawerKind::ActionLog,
                    "SynthActionLog-0000",
                    "SynthActionLog-0999",
                    "SynthActionLog-",
                ),
            ] {
                shell.open_drawer(drawer);
                let (mut out, res) =
                    host.render_chrome_frame(&mut shell, raw_input_for(1440.0, 900.0));
                out.textures_delta.clear();
                assert!(res.right_drawer_visible);

                let mut texts = Vec::new();
                collect_shape_texts(&out.shapes, &mut texts);

                assert!(
                    texts.iter().any(|t| t.contains(visible_marker)),
                    "{drawer:?} @ {font_scale}x must render visible row {visible_marker}"
                );
                assert!(
                    !texts.iter().any(|t| t.contains(offscreen_marker)),
                    "{drawer:?} @ {font_scale}x must virtualize off-screen row {offscreen_marker}"
                );
                let rendered_rows = texts.iter().filter(|t| t.contains(prefix)).count();
                assert!(
                    rendered_rows < 60,
                    "{drawer:?} @ {font_scale}x rendered too many rows ({rendered_rows})"
                );

                if drawer == BrowserDrawerKind::ActionLog {
                    assert!(
                        !texts.iter().any(|t| t.contains("UNRENDERED_EXPORT_TAIL")),
                        "ActionLog @ {font_scale}x must bound export preview"
                    );
                    assert!(
                        texts
                            .iter()
                            .any(|t| t.contains(&format!("{full_export_len} bytes"))),
                        "ActionLog @ {font_scale}x must display full export byte size"
                    );
                }
            }
        }

        assert_eq!(
            shell
                .action_log_viewer()
                .last_export_payload
                .as_deref()
                .map(str::len),
            Some(full_export_len)
        );
    }
}
