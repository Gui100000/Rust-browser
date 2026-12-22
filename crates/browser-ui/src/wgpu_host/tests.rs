//! Headless unit and integration tests for [`WgpuEguiUiHost`], `egui 0.38` desktop chrome,
//! zero-copy GPU & CPU RGBA viewport composition, and [`DesktopAccessKitAdapter`] forwarding.

use std::sync::{Arc, Mutex};

use browser_core::{
    ActionActorSegment, ActionOutcome, ActionRiskLevel, ActionSeverity,
    AuthorizationRiskAssessment, BrowserActionLogEntry, ControlMode, ExecutionMode, HandoffState,
    InMemoryTabManager, TabManager, TrustLevel, ViewportSize,
};

use crate::accessibility::AccessKitBridge;
use crate::ai_inspector::{AgentActivityEntry, AgentActivityKind, AgentCheckpointSummary};
use crate::browsing::{
    BookmarkEntry, BrowserDrawerKind, DownloadItem, DownloadStatus, HistoryEntry,
    TabNavigationState,
};
use crate::host::{
    DirtyRect, FrameSurfaceUpdate, GraphicsStackProfile, HostBridgeState, SurfaceAttachmentState,
    TextureHandleId, UiHost, UiHostCommand, UiHostError, UiHostEvent,
};
use crate::safety_prompt::SafetyPromptModel;
use crate::shell::{CompatibilityNotice, HeadlessUiShell, UiShell};

use super::{
    AccessKitForwardingSink, ChromeRenderAction, DesktopAccessKitAdapter, ViewportSurfaceBinding,
    WgpuEguiUiHost, WgpuHostConfig,
};

/// Shared recording sink allowing tests to inspect forwarded `accesskit::TreeUpdate` payloads
/// after transferring ownership of the boxed sink into [`DesktopAccessKitAdapter`].
#[derive(Clone, Default)]
struct SharedRecordingSink {
    updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    window_events: Arc<Mutex<Vec<super::RecordedWindowEvent>>>,
}

impl SharedRecordingSink {
    fn len(&self) -> usize {
        self.updates.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn snapshot(&self) -> Vec<accesskit::TreeUpdate> {
        self.updates.lock().map(|g| g.clone()).unwrap_or_default()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn window_events(&self) -> Vec<super::RecordedWindowEvent> {
        self.window_events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl AccessKitForwardingSink for SharedRecordingSink {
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
        let recorded = match event {
            winit::event::WindowEvent::Focused(focused) => {
                super::RecordedWindowEvent::Focused(*focused)
            }
            winit::event::WindowEvent::Resized(size) => super::RecordedWindowEvent::Resized {
                width: size.width,
                height: size.height,
            },
            winit::event::WindowEvent::Moved(pos) => {
                super::RecordedWindowEvent::Moved { x: pos.x, y: pos.y }
            }
            _ => super::RecordedWindowEvent::Other,
        };
        if let Ok(mut guard) = self.window_events.lock() {
            guard.push(recorded);
        }
    }
}

fn desktop_raw_input(width: f32, height: f32) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(width, height),
        )),
        ..egui::RawInput::default()
    }
}

fn sample_desktop_shell() -> HeadlessUiShell {
    let mut tabs = InMemoryTabManager::new("wgpu-test-session");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab should be created");
    let _child = tabs
        .create_child_tab(root, "https://doc.rust-lang.org/book/")
        .expect("child tab should be created");
    let _sibling = tabs
        .create_tab("https://crates.io")
        .expect("sibling tab should be created");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    shell.set_navigation_state(TabNavigationState {
        can_go_back: true,
        can_go_forward: false,
        is_loading: false,
    });
    shell
}

#[test]
fn wgpu_host_lifecycle_supports_repeated_hot_swap_with_single_event_loop_generation() {
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig::default());
    let viewport = ViewportSize::new(1280, 800, 2.0);

    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
    assert_eq!(
        host.graphics_profile(),
        GraphicsStackProfile::UnifiedWgpu30Egui
    );
    assert_eq!(host.event_loop_generation(), 1);

    // Cycle 1: Headless -> Gui -> Headless
    assert!(
        bridge
            .request_mode_transition(ExecutionMode::Gui, viewport)
            .expect("Gui transition should enqueue")
    );
    for cmd in bridge.drain_commands() {
        if let Some(ev) = host.apply_command(cmd).expect("command should succeed") {
            bridge.apply_event(ev);
        }
    }
    assert!(host.attachment_state().is_attached());
    assert_eq!(host.attach_count(), 1);
    assert_eq!(host.event_loop_generation(), 1);

    assert!(
        bridge
            .request_mode_transition(ExecutionMode::Headless, viewport)
            .expect("Headless transition should enqueue")
    );
    for cmd in bridge.drain_commands() {
        if let Some(ev) = host.apply_command(cmd).expect("command should succeed") {
            bridge.apply_event(ev);
        }
    }
    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
    assert_eq!(host.detach_count(), 1);
    assert_eq!(host.event_loop_generation(), 1);

    // Cycle 2: Re-attach Gui -> verify generation remains 1
    let attach_ev = host
        .attach_surface(ViewportSize::new(1440, 900, 1.5))
        .expect("re-attach should succeed");
    assert!(matches!(
        attach_ev,
        UiHostEvent::SurfaceAttached {
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            ..
        }
    ));
    assert_eq!(host.attach_count(), 2);
    assert_eq!(host.event_loop_generation(), 1);

    // Shutdown detaches and blocks subsequent operations
    let shutdown_ev = host
        .apply_command(UiHostCommand::Shutdown)
        .expect("shutdown should succeed");
    assert_eq!(shutdown_ev, Some(UiHostEvent::SurfaceDetached));
    assert!(host.is_shut_down());
    assert_eq!(
        host.attach_surface(viewport),
        Err(UiHostError::HostShutDown)
    );
}

#[test]
fn present_frame_validates_payloads_and_supports_gpu_zero_copy_and_cpu_rgba_fallback() {
    let mut host = WgpuEguiUiHost::default();
    let viewport = ViewportSize::new(800, 600, 1.0);

    // Detached surface rejects presentation
    let gpu_frame = FrameSurfaceUpdate::gpu_texture(
        viewport,
        TextureHandleId::new(99),
        vec![DirtyRect::new(0, 0, 800, 600)],
        Some(1),
    );
    assert_eq!(
        host.present_frame(&gpu_frame),
        Err(UiHostError::SurfaceDetached)
    );

    let _ = host
        .attach_surface(viewport)
        .expect("attach should succeed");

    // Zero-copy GPU texture path
    let registered_id = egui::TextureId::User(777);
    host.viewport_textures_mut()
        .register_texture_id(TextureHandleId::new(99), registered_id);
    host.present_frame(&gpu_frame)
        .expect("GPU zero-copy frame should succeed");
    assert_eq!(host.presented_frames(), 1);
    assert_eq!(host.last_frame_sequence(), Some(1));
    assert_eq!(host.viewport_textures().gpu_bind_count(), 1);
    assert_eq!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::GpuZeroCopy {
            handle_id: TextureHandleId::new(99),
            egui_texture_id: registered_id,
            width: 800,
            height: 600,
        })
    );

    // Invalid CPU RGBA buffer length is rejected cleanly
    let bad_bytes = vec![255_u8; 10];
    let bad_cpu = FrameSurfaceUpdate::cpu_rgba(viewport, 4, 4, &bad_bytes, Vec::new(), Some(2));
    assert_eq!(
        host.present_frame(&bad_cpu),
        Err(UiHostError::InvalidFramePayloadLength {
            expected: 64,
            actual: 10,
        })
    );

    // Valid CPU RGBA upload fallback path
    let rgba = vec![0x42_u8; 4 * 4 * 4];
    let cpu_frame = FrameSurfaceUpdate::cpu_rgba(viewport, 4, 4, &rgba, Vec::new(), Some(3));
    host.present_frame(&cpu_frame)
        .expect("valid CPU RGBA frame should upload");
    assert_eq!(host.presented_frames(), 2);
    assert_eq!(host.last_frame_sequence(), Some(3));
    assert_eq!(host.viewport_textures().cpu_upload_count(), 1);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::CpuFallback {
            width: 4,
            height: 4,
            ..
        })
    ));

    // Detaching clears active viewport binding
    let _ = host.detach_surface().expect("detach should succeed");
    assert_eq!(host.viewport_textures().active_binding(), None);
}

#[test]
fn headless_egui_chrome_renders_all_panes_drawers_notices_and_safety_prompt() {
    let mut host = WgpuEguiUiHost::default();
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let _ = host
        .attach_surface(viewport)
        .expect("attach should succeed");

    let mut shell = sample_desktop_shell();
    shell.sync_compatibility_notices(vec![CompatibilityNotice::new(
        "com.widevine.alpha",
        "Proprietary DRM playback is unavailable in Pure-Rust mode.",
        "Rust-browser does not circumvent DRM.",
    )]);

    // Present a CPU RGBA frame so the central viewport paints a real texture
    let rgba = vec![0xFF_u8; 2 * 2 * 4];
    let frame = FrameSurfaceUpdate::cpu_rgba(viewport, 2, 2, &rgba, Vec::new(), Some(1));
    host.present_frame(&frame).expect("frame should present");

    // 1. Base multi-pane chrome + CompatibilityNotice + Settings drawer
    host.drawer_state_mut().settings_open = true;
    let (mut output, result) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    assert!(!output.shapes.is_empty(), "egui should emit chrome shapes");
    output.textures_delta.clear();
    assert_eq!(result.compatibility_notice_count, 1);
    assert!(result.right_drawer_visible);
    assert!(!result.safety_prompt_visible);
    let vp_rect = result
        .viewport_rect_points
        .expect("central viewport rect should be measured");
    assert!(vp_rect[2] > 200.0 && vp_rect[3] > 200.0);

    // 2. Exercise all 5 utility/inspector drawers headlessly
    host.drawer_state_mut().settings_open = false;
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
        visit_count: 3,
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
            summary: "Read semantic tree".to_owned(),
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
    shell.sync_action_log(vec![BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "navigate",
        "Opened Rust docs",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    )]);

    for drawer in [
        BrowserDrawerKind::Bookmarks,
        BrowserDrawerKind::History,
        BrowserDrawerKind::Downloads,
        BrowserDrawerKind::AiInspector,
        BrowserDrawerKind::ActionLog,
    ] {
        shell.open_drawer(drawer);
        let (mut drawer_out, drawer_res) =
            host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
        assert!(!drawer_out.shapes.is_empty());
        drawer_out.textures_delta.clear();
        assert!(drawer_res.right_drawer_visible);
    }

    // 3. Blocking granular pre-authorization SafetyPromptModel modal + Escape dismissal
    let assessment = AuthorizationRiskAssessment {
        level: ActionRiskLevel::High,
        score: 82,
        source_trust: TrustLevel::UntrustedWebContent,
        origin: "https://checkout.example".to_owned(),
        action_kind: "form.submit".to_owned(),
        reasons: vec!["Untrusted DOM form submission".to_owned()],
    };
    let prompt = SafetyPromptModel::from_pre_authorization(
        &assessment,
        "Submit payment form on checkout.example",
        Some("dom:form#pay".to_owned()),
        5,
    );
    shell.open_safety_prompt(prompt);

    let (mut modal_out, modal_res) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    assert!(!modal_out.shapes.is_empty());
    modal_out.textures_delta.clear();
    assert!(modal_res.safety_prompt_visible);

    // Send Escape key event to verify safe modal dismissal
    let mut esc_input = desktop_raw_input(1280.0, 800.0);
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
fn desktop_accesskit_adapter_forwards_updates_when_attached_and_stops_when_detached() {
    let mut shell = sample_desktop_shell();
    let mut adapter = DesktopAccessKitAdapter::new();
    let sink = SharedRecordingSink::default();

    // Before attach, nothing is forwarded.
    assert!(!adapter.is_attached());
    assert_eq!(adapter.flush_pending(), 0);
    assert_eq!(sink.len(), 0);

    // Attach -> publishes initial unified chrome TreeUpdate immediately.
    let initial_forwarded =
        adapter.attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
    assert!(adapter.is_attached());
    assert!(shell.is_accessibility_attached());
    assert_eq!(initial_forwarded, 1);
    assert_eq!(sink.len(), 1);

    let first_tree = &sink.snapshot()[0];
    assert!(
        first_tree
            .nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::ROOT_NODE_ID)
    );
    assert!(
        first_tree
            .nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::URL_BAR_NODE_ID)
    );
    assert!(
        first_tree
            .nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::HANDOFF_SWITCH_NODE_ID)
    );

    // Live mutation while attached -> forwards live TreeUpdate.
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::HumanGui,
    });
    assert_eq!(adapter.flush_pending(), 1);
    assert_eq!(sink.len(), 2);
    assert_eq!(adapter.forwarded_count(), 2);

    // Detach -> stops forwarding cleanly on further shell mutations.
    adapter.detach_accessibility_adapter(&mut shell);
    assert!(!adapter.is_attached());
    assert!(!shell.is_accessibility_attached());
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::AutonomousAgent,
    });
    assert_eq!(adapter.flush_pending(), 0);
    assert_eq!(sink.len(), 2);
    assert_eq!(adapter.forwarded_count(), 2);

    // Re-attach -> resumes forwarding cleanly with fresh tree.
    let reattach_forwarded =
        adapter.attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
    assert_eq!(reattach_forwarded, 1);
    assert_eq!(sink.len(), 3);
    assert_eq!(adapter.forwarded_count(), 3);
}

#[test]
fn desktop_accesskit_adapter_pauses_tree_on_deactivation_and_reactivates_cleanly() {
    use std::collections::BTreeMap;

    use crate::accessibility::ViewportBounds;

    let mut shell = sample_desktop_shell();
    let mut adapter = DesktopAccessKitAdapter::new();
    let sink = SharedRecordingSink::default();

    // Before attach, reactivation returns false and leaves shell detached.
    assert!(!adapter.is_attached());
    assert!(!adapter.is_tree_active());
    assert!(!adapter.reactivate_and_push_initial_tree(&mut shell));
    assert!(!adapter.is_tree_active());
    assert_eq!(sink.len(), 0);

    // Attach sink -> both attached and tree_active are true; 1 initial tree forwarded.
    assert_eq!(
        adapter.attach_accessibility_adapter(&mut shell, Box::new(sink.clone())),
        1
    );
    assert!(adapter.is_attached());
    assert!(adapter.is_tree_active());
    assert!(shell.is_accessibility_attached());
    assert_eq!(sink.len(), 1);

    // Record chrome bounds while active -> pushes 1 update containing URL bar bounds.
    let mut initial_bounds = BTreeMap::new();
    initial_bounds.insert(
        AccessKitBridge::URL_BAR_NODE_ID,
        ViewportBounds {
            x: 120.0,
            y: 8.0,
            width: 640.0,
            height: 32.0,
        },
    );
    assert_eq!(
        adapter.update_chrome_bounds_if_attached(&initial_bounds, &shell),
        1
    );
    assert_eq!(sink.len(), 2);

    // Deactivate (and repeat for idempotency) -> pauses tree publishing while keeping sink alive.
    adapter.deactivate_accessibility_tree(&mut shell);
    adapter.deactivate_accessibility_tree(&mut shell);
    assert!(adapter.is_attached());
    assert!(!adapter.is_tree_active());
    assert!(!shell.is_accessibility_attached());

    // While paused, shell mutations and chrome bounds updates forward zero tree updates.
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::HumanGui,
    });
    assert_eq!(adapter.flush_pending(), 0);

    let mut paused_bounds = BTreeMap::new();
    paused_bounds.insert(
        AccessKitBridge::URL_BAR_NODE_ID,
        ViewportBounds {
            x: 200.0,
            y: 12.0,
            width: 500.0,
            height: 30.0,
        },
    );
    assert_eq!(
        adapter.update_chrome_bounds_if_attached(&paused_bounds, &shell),
        0
    );
    assert_eq!(sink.len(), 2);
    assert_eq!(adapter.forwarded_count(), 2);

    // Window events STILL forward to the live sink while paused so OS adapter tracks geometry/focus.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let focus_ev = winit::event::WindowEvent::Focused(false);
        let resize_ev =
            winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(1600, 900));
        let move_ev = winit::event::WindowEvent::Moved(winit::dpi::PhysicalPosition::new(12, 34));
        adapter.process_window_event(None, &focus_ev);
        adapter.process_window_event(None, &resize_ev);
        adapter.process_window_event(None, &move_ev);
        assert_eq!(
            sink.window_events(),
            vec![
                super::RecordedWindowEvent::Focused(false),
                super::RecordedWindowEvent::Resized {
                    width: 1600,
                    height: 900,
                },
                super::RecordedWindowEvent::Moved { x: 12, y: 34 },
            ]
        );
    }

    // Reactivate -> resumes tree publishing and pushes EXACTLY ONE initial tree (no duplicates),
    // preserving chrome bounds recorded before deactivation.
    assert!(adapter.reactivate_and_push_initial_tree(&mut shell));
    assert!(adapter.is_attached());
    assert!(adapter.is_tree_active());
    assert!(shell.is_accessibility_attached());
    assert_eq!(sink.len(), 3);
    assert_eq!(adapter.forwarded_count(), 3);

    let reactivated_tree = sink.snapshot().pop().expect("reactivated tree forwarded");
    let url_bar_node = reactivated_tree
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::URL_BAR_NODE_ID)
        .map(|(_, node)| node)
        .expect("URL bar node present after reactivation");
    assert_eq!(
        url_bar_node.bounds(),
        Some(accesskit::Rect {
            x0: 120.0,
            y0: 8.0,
            x1: 760.0,
            y1: 40.0,
        })
    );

    // Repeated reactivation request is idempotent and forwards exactly one fresh tree.
    assert!(adapter.reactivate_and_push_initial_tree(&mut shell));
    assert_eq!(sink.len(), 4);
    assert_eq!(adapter.forwarded_count(), 4);

    // Subsequent shell mutations flush normally once reactivated.
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::AutonomousAgent,
    });
    assert_eq!(adapter.flush_pending(), 1);
    assert_eq!(sink.len(), 5);
    assert_eq!(adapter.forwarded_count(), 5);

    // Full surface detach drops the sink, stops window-event forwarding, and blocks reactivation.
    adapter.detach_accessibility_adapter(&mut shell);
    assert!(!adapter.is_attached());
    assert!(!adapter.is_tree_active());
    assert!(!shell.is_accessibility_attached());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let focus_ev = winit::event::WindowEvent::Focused(true);
        adapter.process_window_event(None, &focus_ev);
        assert_eq!(sink.window_events().len(), 3);
    }
    assert!(!adapter.reactivate_and_push_initial_tree(&mut shell));
    assert!(!adapter.is_tree_active());
    assert!(!shell.is_accessibility_attached());
    assert_eq!(sink.len(), 5);
}

#[test]
fn desktop_chrome_renders_translation_override_and_multi_agent_chat_controls() {
    use crate::ai_inspector::BannedParticipantRecord;
    use crate::wgpu_host::{ChromeDrawerInputState, render_desktop_chrome};

    let mut shell = sample_desktop_shell();
    shell
        .set_agent_translation_override_language("fr")
        .expect("fr");
    shell.sync_multi_agent_banned_participants(vec![BannedParticipantRecord {
        participant_id: "spammer-7".to_owned(),
        reason: "Exceeded 1 msg/sec rate limit".to_owned(),
    }]);
    let _ = shell
        .ai_inspector_mut()
        .silence_chat_participant("verbose-llm", "Muted by operator");
    shell.open_drawer(BrowserDrawerKind::AiInspector);

    let ctx = egui::Context::default();
    let mut drawer_state = ChromeDrawerInputState::default();
    let mut render_result = None;
    let mut output = ctx.run_ui(desktop_raw_input(1280.0, 800.0), |ui| {
        render_result = Some(render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_state,
        ));
    });
    output.textures_delta.clear();
    let result = render_result.expect("chrome should render with AI Inspector drawer");
    assert!(result.right_drawer_visible);
    assert!(result.viewport_rect_points.is_some());

    // Also render Settings drawer with Agent Translation Override controls.
    drawer_state.settings_open = true;
    let mut settings_result = None;
    let mut output = ctx.run_ui(desktop_raw_input(1280.0, 800.0), |ui| {
        settings_result = Some(render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_state,
        ));
    });
    output.textures_delta.clear();
    assert!(
        settings_result
            .expect("chrome should render with Settings drawer")
            .right_drawer_visible
    );

    // Verify AccessKit adapter forwards the new collision-free nodes cleanly.
    let sink = SharedRecordingSink::default();
    let mut adapter = DesktopAccessKitAdapter::new();
    let _ = adapter.attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
    let tree = sink.snapshot().pop().expect("forwarded TreeUpdate");
    assert!(
        tree.nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID)
    );
    assert!(
        tree.nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID)
    );
    assert!(
        tree.nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID)
    );
}

#[test]
fn desktop_chrome_renders_media_editor_and_metadata_inspector_drawers_and_accesskit_nodes() {
    use crate::media_editor_ui::{LoadedMediaCaptureSummary, MediaCaptureKind};
    use crate::metadata_inspector_ui::{
        InspectedFileSummary, MetadataPropertyEntry, SanitizedEmbeddedMetadataEntry,
    };
    use crate::wgpu_host::{ChromeDrawerInputState, render_desktop_chrome};

    let mut shell = sample_desktop_shell();
    shell.load_media_capture(LoadedMediaCaptureSummary {
        capture_id: "vid-7".to_owned(),
        kind: MediaCaptureKind::Video,
        source_format: "avi_png".to_owned(),
        source_width: 1280,
        source_height: 720,
        source_fps: Some(24),
        frame_count: Some(48),
    });
    shell.sync_inspected_file_metadata(InspectedFileSummary {
        file_name: "payload.png".to_owned(),
        detected_format: "zip".to_owned(),
        canonical_extension: "zip".to_owned(),
        mime_type: "application/zip".to_owned(),
        extension_mismatch: true,
        byte_size: 16_384,
        sha256_hex: "c".repeat(64),
        trust_level: TrustLevel::UntrustedWebContent,
        provenance_label: "download:https://example.org/payload.png".to_owned(),
        properties: vec![MetadataPropertyEntry::new("Entries", "4")],
        embedded_metadata: vec![SanitizedEmbeddedMetadataEntry::new(
            "Comment",
            "[REDACTED]",
            "zip:comment",
            true,
        )],
    });

    let ctx = egui::Context::default();
    let mut drawer_state = ChromeDrawerInputState {
        media_editor_open: true,
        ..ChromeDrawerInputState::default()
    };
    let mut media_result = None;
    let mut output = ctx.run_ui(desktop_raw_input(1280.0, 800.0), |ui| {
        media_result = Some(render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_state,
        ));
    });
    output.textures_delta.clear();
    assert!(
        media_result
            .expect("chrome should render with Media Editor drawer")
            .right_drawer_visible
    );

    drawer_state.media_editor_open = false;
    drawer_state.metadata_inspector_open = true;
    let mut meta_result = None;
    let mut output = ctx.run_ui(desktop_raw_input(1280.0, 800.0), |ui| {
        meta_result = Some(render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_state,
        ));
    });
    output.textures_delta.clear();
    assert!(
        meta_result
            .expect("chrome should render with File Metadata Inspector drawer")
            .right_drawer_visible
    );

    let sink = SharedRecordingSink::default();
    let mut adapter = DesktopAccessKitAdapter::new();
    let _ = adapter.attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
    let tree = sink.snapshot().pop().expect("forwarded TreeUpdate");
    for expected_id in [
        AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID,
        AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
    ] {
        assert!(
            tree.nodes.iter().any(|(id, _)| *id == expected_id),
            "expected AccessKit node {expected_id:?} to be forwarded"
        );
    }
}

#[test]
fn should_dispatch_frame_actions_triggers_for_chrome_actions_or_pending_shell_commands() {
    use super::{ChromeRenderResult, should_dispatch_frame_actions};

    let mut shell = sample_desktop_shell();
    let empty_result = ChromeRenderResult::default();
    assert!(!should_dispatch_frame_actions(&empty_result, &shell));

    // Only ChromeRenderAction present -> must dispatch
    let action_only_result = ChromeRenderResult {
        actions: vec![ChromeRenderAction::ClearHistory],
        ..ChromeRenderResult::default()
    };
    assert!(should_dispatch_frame_actions(&action_only_result, &shell));

    // Only pending ShellActionCommand present (e.g., from right-hand drawer) -> must dispatch
    let _ = shell
        .set_agent_translation_override_language("es")
        .expect("valid BCP-47 language");
    assert!(!shell.pending_shell_commands().is_empty());
    assert!(should_dispatch_frame_actions(&empty_result, &shell));

    // Draining commands clears the trigger when actions are empty
    let _ = shell.drain_shell_commands();
    assert!(!should_dispatch_frame_actions(&empty_result, &shell));
}

#[test]
fn desktop_chrome_surfaces_polite_status_announcement_without_panicking() {
    use crate::wgpu_host::{ChromeDrawerInputState, render_desktop_chrome};

    let mut shell = sample_desktop_shell();
    shell.announce_polite_status("Desktop action 'desktop.navigate' failed: blocked URL");
    assert_eq!(
        shell.latest_announcement().message,
        "Desktop action 'desktop.navigate' failed: blocked URL"
    );

    let ctx = egui::Context::default();
    let mut drawer_state = ChromeDrawerInputState::default();
    let mut output = ctx.run_ui(desktop_raw_input(1280.0, 800.0), |ui| {
        let _ = render_desktop_chrome(
            ui,
            &mut shell,
            SurfaceAttachmentState::Detached,
            None,
            &mut drawer_state,
        );
    });
    output.textures_delta.clear();
    assert!(!output.shapes.is_empty());
}

fn find_text_center_in_shapes(
    shapes: &[egui::epaint::ClippedShape],
    label: &str,
) -> Option<egui::Pos2> {
    fn walk_shape(shape: &egui::epaint::Shape, label: &str) -> Option<egui::Pos2> {
        match shape {
            egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                Some(text.pos + text.galley.rect.center().to_vec2())
            }
            egui::epaint::Shape::Vec(children) => {
                children.iter().find_map(|child| walk_shape(child, label))
            }
            _ => None,
        }
    }
    shapes
        .iter()
        .find_map(|clipped| walk_shape(&clipped.shape, label))
}

fn click_top_bar_button(
    host: &mut WgpuEguiUiHost,
    shell: &mut HeadlessUiShell,
    label: &str,
) -> super::ChromeRenderResult {
    let (mut measure_out, _) = host.render_chrome_frame(shell, desktop_raw_input(1600.0, 900.0));
    let center = find_text_center_in_shapes(&measure_out.shapes, label)
        .unwrap_or_else(|| panic!("expected top-bar button '{label}' to be rendered"));
    measure_out.textures_delta.clear();

    let mut press_input = desktop_raw_input(1600.0, 900.0);
    press_input.events.push(egui::Event::PointerMoved(center));
    press_input.events.push(egui::Event::PointerButton {
        pos: center,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut press_out, _) = host.render_chrome_frame(shell, press_input);
    press_out.textures_delta.clear();

    let mut release_input = desktop_raw_input(1600.0, 900.0);
    release_input.events.push(egui::Event::PointerMoved(center));
    release_input.events.push(egui::Event::PointerButton {
        pos: center,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut release_out, result) = host.render_chrome_frame(shell, release_input);
    release_out.textures_delta.clear();
    result
}

#[test]
fn wgpu_host_proxy_is_send_sync_clone_and_forwards_commands_fifo() {
    fn assert_thread_safe<T: Clone + Send + Sync>() {}
    assert_thread_safe::<super::WgpuHostProxy>();

    let proxy = super::WgpuHostProxy::recording();
    let worker_proxy = proxy.clone();
    let handle = std::thread::spawn(move || {
        worker_proxy
            .send_command(UiHostCommand::AttachSurface {
                viewport: ViewportSize::new(1280, 800, 1.0),
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            })
            .expect("attach send should succeed");
        worker_proxy
            .send_command(UiHostCommand::DetachSurface)
            .expect("detach send should succeed");
    });
    handle.join().expect("worker thread should finish");

    let commands = proxy.drain_recorded_commands();
    assert_eq!(commands.len(), 2);
    assert!(matches!(commands[0], UiHostCommand::AttachSurface { .. }));
    assert_eq!(commands[1], UiHostCommand::DetachSurface);

    let mut host = WgpuEguiUiHost::default();
    for cmd in commands {
        let _ = host.apply_command(cmd).expect("command should apply");
    }
    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
    assert_eq!(host.event_loop_generation(), 1);
}

#[test]
fn desktop_chrome_headless_button_emits_headless_grounding_mode() {
    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();
    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::HumanGui,
    });

    let result = click_top_bar_button(&mut host, &mut shell, "Headless");
    assert!(
        result
            .actions
            .contains(&ChromeRenderAction::RequestControlMode(
                ControlMode::HeadlessGrounding,
            )),
        "expected Headless button click to emit RequestControlMode(HeadlessGrounding), got {:?}",
        result.actions
    );
}

#[test]
fn desktop_chrome_utility_and_ctx_buttons_replace_media_and_metadata_drawers_same_frame() {
    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();

    for (label, expected_drawer) in [
        ("Log", Some(BrowserDrawerKind::ActionLog)),
        ("AI", Some(BrowserDrawerKind::AiInspector)),
        ("DL", Some(BrowserDrawerKind::Downloads)),
        ("Hist", Some(BrowserDrawerKind::History)),
        ("BM", Some(BrowserDrawerKind::Bookmarks)),
        ("Ctx", None),
    ] {
        // 1. Replace an open Media Editor drawer on the same frame
        shell.close_drawer();
        shell.close_tab_context_panel();
        host.drawer_state_mut().settings_open = false;
        host.drawer_state_mut().media_editor_open = true;
        host.drawer_state_mut().metadata_inspector_open = false;

        let res = click_top_bar_button(&mut host, &mut shell, label);
        assert!(res.right_drawer_visible);
        assert!(!host.drawer_state_mut().media_editor_open);
        assert!(!host.drawer_state_mut().metadata_inspector_open);
        assert!(!host.drawer_state_mut().settings_open);
        if let Some(drawer) = expected_drawer {
            assert_eq!(shell.active_drawer(), Some(drawer));
            assert!(!shell.is_tab_context_panel_open());
        } else {
            assert!(shell.is_tab_context_panel_open());
        }

        // 2. Replace an open Metadata Inspector drawer on the same frame
        shell.close_drawer();
        shell.close_tab_context_panel();
        host.drawer_state_mut().settings_open = false;
        host.drawer_state_mut().media_editor_open = false;
        host.drawer_state_mut().metadata_inspector_open = true;

        let res = click_top_bar_button(&mut host, &mut shell, label);
        assert!(res.right_drawer_visible);
        assert!(!host.drawer_state_mut().media_editor_open);
        assert!(!host.drawer_state_mut().metadata_inspector_open);
        assert!(!host.drawer_state_mut().settings_open);
        if let Some(drawer) = expected_drawer {
            assert_eq!(shell.active_drawer(), Some(drawer));
            assert!(!shell.is_tab_context_panel_open());
        } else {
            assert!(shell.is_tab_context_panel_open());
        }
    }
}

#[test]
fn wgpu_host_handle_window_resized_updates_viewport_and_invokes_callback() {
    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(ViewportSize::new(1280, 800, 1.0))
        .expect("attach should succeed");

    let mut observed = None;
    let computed = host.handle_window_resized(2560, 1600, 2.0, |viewport| {
        observed = Some(viewport);
    });

    assert_eq!(computed, ViewportSize::new(1280, 800, 2.0));
    assert_eq!(observed, Some(ViewportSize::new(1280, 800, 2.0)));
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 800, 2.0),
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn desktop_accesskit_forwards_window_events_and_dispatches_actions() {
    use crate::accessibility::{
        AccessKitBridge, ChromeFocusTarget, ViewportAccessibilityNode,
        ViewportAccessibilitySubtree, ViewportNodeRole,
    };
    use crate::browsing::BrowserControlCommand;
    use crate::input::{AccessibilityActionKind, InputOutcome, ShellActionCommand, UiCommand};
    use crate::safety_prompt::SafetyPromptModel;
    use browser_core::{InMemoryTabManager, TabManager, TaintDecision};

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut tabs = InMemoryTabManager::new("ak-actions");
    let tab_a = tabs.create_tab("https://example.org/a").expect("tab a");
    let tab_b = tabs.create_tab("https://example.org/b").expect("tab b");
    shell.sync_tabs(&tabs.list_tabs());

    let mut nodes = std::collections::BTreeMap::new();
    nodes.insert(
        7,
        ViewportAccessibilityNode::new(7, ViewportNodeRole::Button, "Submit"),
    );
    shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
        url: "https://example.org/a".to_owned(),
        title: "Test".to_owned(),
        root_ids: vec![7],
        nodes,
        focus_order: vec![7],
        focused_node_id: None,
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "en-US".to_owned(),
        ..Default::default()
    });

    use crate::wgpu_host::accessibility::RecordingAccessKitSink;

    // Attach recording sink and verify WindowEvent forwarding.
    let _ = host
        .accesskit_adapter_mut()
        .attach_accessibility_adapter(&mut shell, Box::new(RecordingAccessKitSink::new()));

    let focus_ev = winit::event::WindowEvent::Focused(true);
    let resize_ev = winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(1440, 900));
    let move_ev = winit::event::WindowEvent::Moved(winit::dpi::PhysicalPosition::new(40, 60));
    host.accesskit_adapter_mut()
        .process_window_event(None, &focus_ev);
    host.accesskit_adapter_mut()
        .process_window_event(None, &resize_ev);
    host.accesskit_adapter_mut()
        .process_window_event(None, &move_ev);

    // Chrome URL bar SetValue
    let set_url_req = accesskit::ActionRequest {
        action: accesskit::Action::SetValue,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::URL_BAR_NODE_ID,
        data: Some(accesskit::ActionData::Value("https://rust-lang.org".into())),
    };
    let outcome = host.handle_accesskit_action_request(&mut shell, &set_url_req);
    assert_eq!(
        outcome,
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::UrlBar
        }
    );
    assert_eq!(shell.url_bar().value, "https://rust-lang.org");

    // Chrome New Tab Click
    let new_tab_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        data: None,
    };
    let _ = host.handle_accesskit_action_request(&mut shell, &new_tab_req);
    assert!(
        shell
            .drain_shell_commands()
            .contains(&ShellActionCommand::BrowserControl(
                BrowserControlCommand::NewTab
            ))
    );

    // Tab item Click -> SelectTab queued as ShellActionCommand::Core
    let tab_click_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::tab_node_id(tab_b),
        data: None,
    };
    let tab_outcome = host.handle_accesskit_action_request(&mut shell, &tab_click_req);
    assert_eq!(
        tab_outcome,
        InputOutcome::Command(UiCommand::SelectTab { tab_id: tab_b })
    );
    assert!(
        shell
            .drain_shell_commands()
            .contains(&ShellActionCommand::Core(UiCommand::SelectTab {
                tab_id: tab_b
            }))
    );

    // Viewport node Click -> ActivateViewportNode queued
    let vp_click_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::viewport_node_id(7),
        data: None,
    };
    let vp_outcome = host.handle_accesskit_action_request(&mut shell, &vp_click_req);
    assert_eq!(
        vp_outcome,
        InputOutcome::Command(UiCommand::ActivateViewportNode { node_id: 7 })
    );
    assert!(
        shell
            .drain_shell_commands()
            .contains(&ShellActionCommand::Core(UiCommand::ActivateViewportNode {
                node_id: 7
            }))
    );

    // Viewport node SetValue -> PerformViewportAccessibilityAction queued
    let vp_val_req = accesskit::ActionRequest {
        action: accesskit::Action::SetValue,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::viewport_node_id(7),
        data: Some(accesskit::ActionData::Value("typed".into())),
    };
    let vp_val_outcome = host.handle_accesskit_action_request(&mut shell, &vp_val_req);
    assert_eq!(
        vp_val_outcome,
        InputOutcome::Command(UiCommand::PerformViewportAccessibilityAction {
            node_id: 7,
            action: AccessibilityActionKind::SetValue {
                value: "typed".to_owned()
            }
        })
    );
    let _ = shell.drain_shell_commands();

    // Modal safety prompt fail-closed containment: background tab/chrome actions rejected,
    // while safety prompt message SetValue and action Click succeed.
    let prompt = SafetyPromptModel::from_taint_decision(
        &TaintDecision::RequireHumanApproval {
            reason: "untrusted form".to_owned(),
        },
        "dom:form#checkout",
    )
    .expect("prompt");
    shell.open_safety_prompt(prompt);

    let bg_tab_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::tab_node_id(tab_a),
        data: None,
    };
    assert_eq!(
        host.handle_accesskit_action_request(&mut shell, &bg_tab_req),
        InputOutcome::Unhandled
    );
    assert_eq!(
        host.handle_accesskit_action_request(&mut shell, &vp_click_req),
        InputOutcome::Unhandled
    );

    let prompt_msg_req = accesskit::ActionRequest {
        action: accesskit::Action::SetValue,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
        data: Some(accesskit::ActionData::Value("Use sandbox card".into())),
    };
    let msg_outcome = host.handle_accesskit_action_request(&mut shell, &prompt_msg_req);
    assert!(matches!(
        msg_outcome,
        InputOutcome::SafetyPromptMessageUpdated { valid: true, .. }
    ));

    let prompt_action_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::safety_prompt_action_node_id(0),
        data: None,
    };
    let resolve_outcome = host.handle_accesskit_action_request(&mut shell, &prompt_action_req);
    assert!(matches!(
        resolve_outcome,
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt { .. })
    ));
    assert!(shell.active_safety_prompt().is_none());
}

#[test]
fn desktop_chrome_captures_live_bounds_only_when_accessibility_attached() {
    use crate::accessibility::AccessKitBridge;
    use crate::wgpu_host::accessibility::RecordingAccessKitSink;

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    // Detached: chrome_bounds stays empty (zero per-frame allocations).
    shell.detach_accessibility_adapter();
    let raw_detached = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        ..egui::RawInput::default()
    };
    let (mut out_detached, detached_res) = host.render_chrome_frame(&mut shell, raw_detached);
    out_detached.textures_delta.clear();
    assert!(detached_res.chrome_bounds.is_empty());

    // Attached: live bounds captured and forwarded to AccessKitBridge.
    let _ = host
        .accesskit_adapter_mut()
        .attach_accessibility_adapter(&mut shell, Box::new(RecordingAccessKitSink::new()));
    let mut raw_attached = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        ..egui::RawInput::default()
    };
    raw_attached.viewports.insert(
        egui::ViewportId::ROOT,
        egui::ViewportInfo {
            native_pixels_per_point: Some(2.0),
            ..egui::ViewportInfo::default()
        },
    );
    let (mut out_attached, attached_res) = host.render_chrome_frame(&mut shell, raw_attached);
    out_attached.textures_delta.clear();
    assert!(
        attached_res
            .chrome_bounds
            .contains_key(&AccessKitBridge::ROOT_NODE_ID)
    );
    assert!(
        attached_res
            .chrome_bounds
            .contains_key(&AccessKitBridge::URL_BAR_NODE_ID)
    );
    assert!(
        attached_res
            .chrome_bounds
            .contains_key(&AccessKitBridge::EMERGENCY_STOP_NODE_ID)
    );
    assert!(
        attached_res
            .chrome_bounds
            .contains_key(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
    );
    let url_bounds = attached_res.chrome_bounds[&AccessKitBridge::URL_BAR_NODE_ID];
    assert!(url_bounds.width > 0.0 && url_bounds.height > 0.0);
    assert!(host.accesskit_adapter().forwarded_count() >= 2);
}

#[test]
fn desktop_keyboard_router_handles_shortcuts_remapping_disabling_and_mac_cmd() {
    use crate::accessibility::ChromeFocusTarget;
    use crate::browsing::{BrowserControlCommand, BrowserDrawerKind};
    use crate::input::{ShellActionCommand, ShortcutAction, ShortcutBinding};
    use crate::wgpu_host::chrome::ChromeRenderResult;

    fn key_frame(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        key: egui::Key,
        modifiers: egui::Modifiers,
    ) -> ChromeRenderResult {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }],
            ..egui::RawInput::default()
        };
        let (mut out, res) = host.render_chrome_frame(shell, raw);
        out.textures_delta.clear();
        res
    }

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let ctrl = egui::Modifiers {
        ctrl: true,
        command: true,
        ..egui::Modifiers::NONE
    };
    let ctrl_shift = egui::Modifiers {
        ctrl: true,
        shift: true,
        command: true,
        ..egui::Modifiers::NONE
    };
    let alt = egui::Modifiers {
        alt: true,
        ..egui::Modifiers::NONE
    };
    let mac_cmd = egui::Modifiers {
        mac_cmd: true,
        command: true,
        ..egui::Modifiers::NONE
    };

    // Ctrl+L focuses URL bar
    shell.set_focus(ChromeFocusTarget::WebViewport);
    let _ = key_frame(&mut host, &mut shell, egui::Key::L, ctrl);
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

    // Cmd+B (macOS alias) focuses the tab sidebar tree
    let _ = key_frame(&mut host, &mut shell, egui::Key::B, mac_cmd);
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::TabTree
    );

    // Ctrl+T queues NewTab, Ctrl+W queues CloseTab, Ctrl+R queues Reload, Ctrl+Shift+S queues StopLoading
    shell.set_navigation_state(crate::browsing::TabNavigationState {
        can_go_back: true,
        can_go_forward: true,
        is_loading: false,
    });
    let _ = key_frame(&mut host, &mut shell, egui::Key::T, ctrl);
    let _ = key_frame(&mut host, &mut shell, egui::Key::W, ctrl);
    let _ = key_frame(&mut host, &mut shell, egui::Key::R, ctrl);
    let _ = key_frame(&mut host, &mut shell, egui::Key::S, ctrl_shift);
    let _ = key_frame(&mut host, &mut shell, egui::Key::ArrowLeft, alt);
    let _ = key_frame(&mut host, &mut shell, egui::Key::ArrowRight, alt);
    let cmds = shell.drain_shell_commands();
    assert!(cmds.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::NewTab
    )));
    assert!(cmds.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::ReloadPage
    )));
    assert!(cmds.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::StopLoading
    )));
    assert!(cmds.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::NavigateBack
    )));
    assert!(cmds.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::NavigateForward
    )));

    // Drawer toggles clear host-owned settings_open so the toggled drawer renders visibly.
    host.drawer_state_mut().settings_open = true;
    let _ = key_frame(&mut host, &mut shell, egui::Key::O, ctrl_shift);
    assert!(!host.drawer_state_mut().settings_open);
    assert_eq!(shell.active_drawer(), Some(BrowserDrawerKind::Bookmarks));

    let _ = key_frame(&mut host, &mut shell, egui::Key::H, ctrl);
    assert_eq!(shell.active_drawer(), Some(BrowserDrawerKind::History));

    let _ = key_frame(&mut host, &mut shell, egui::Key::J, ctrl);
    assert_eq!(shell.active_drawer(), Some(BrowserDrawerKind::Downloads));

    let _ = key_frame(&mut host, &mut shell, egui::Key::I, ctrl_shift);
    assert_eq!(shell.active_drawer(), Some(BrowserDrawerKind::AiInspector));

    let _ = key_frame(&mut host, &mut shell, egui::Key::L, ctrl_shift);
    assert_eq!(shell.active_drawer(), Some(BrowserDrawerKind::ActionLog));

    let _ = key_frame(&mut host, &mut shell, egui::Key::C, ctrl_shift);
    assert!(shell.is_tab_context_panel_open());

    // Ctrl+Shift+Escape triggers EmergencyStop action
    let stop_res = key_frame(&mut host, &mut shell, egui::Key::Escape, ctrl_shift);
    assert!(
        stop_res
            .actions
            .contains(&ChromeRenderAction::EmergencyStop)
    );
    assert!(shell.emergency_stop_triggered());

    // Remapping and disabling (WCAG 2.2 SC 2.1.4)
    let mut updated = shell.settings().clone();
    updated.remap_shortcut(
        ShortcutAction::NewTab,
        ShortcutBinding::new("N", true, false, false, false),
    );
    updated.disable_shortcut(ShortcutAction::ToggleHistoryDrawer);
    shell.update_settings(updated);
    let _ = shell.drain_shell_commands();

    let _ = key_frame(&mut host, &mut shell, egui::Key::T, ctrl);
    assert!(shell.drain_shell_commands().is_empty());
    let _ = key_frame(&mut host, &mut shell, egui::Key::N, ctrl);
    assert!(
        shell
            .drain_shell_commands()
            .contains(&ShellActionCommand::BrowserControl(
                BrowserControlCommand::NewTab
            ))
    );
    shell.close_drawer();
    let _ = key_frame(&mut host, &mut shell, egui::Key::H, ctrl);
    assert_eq!(shell.active_drawer(), None);
}

#[test]
fn desktop_keyboard_router_url_typing_tab_cycle_and_escape_restores_focus() {
    use crate::accessibility::{
        ChromeFocusTarget, ViewportAccessibilityNode, ViewportAccessibilitySubtree,
        ViewportNodeRole,
    };
    use crate::browsing::BrowserControlCommand;
    use crate::input::ShellActionCommand;
    use crate::safety_prompt::SafetyPromptModel;
    use browser_core::TaintDecision;

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    // Mount a focusable viewport node so Tab cycles through landmarks + viewport without trapping.
    let mut nodes = std::collections::BTreeMap::new();
    nodes.insert(
        42,
        ViewportAccessibilityNode::new(42, ViewportNodeRole::Button, "Continue"),
    );
    shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
        url: "https://example.org".to_owned(),
        title: "Example".to_owned(),
        root_ids: vec![42],
        nodes,
        focus_order: vec![42],
        focused_node_id: None,
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "en-US".to_owned(),
        ..Default::default()
    });

    let ctrl = egui::Modifiers {
        ctrl: true,
        command: true,
        ..egui::Modifiers::NONE
    };
    let screen = Some(egui::Rect::from_min_size(
        egui::Pos2::ZERO,
        egui::vec2(1280.0, 800.0),
    ));

    fn run_frame(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        raw: egui::RawInput,
    ) -> crate::wgpu_host::chrome::ChromeRenderResult {
        let (mut out, res) = host.render_chrome_frame(shell, raw);
        out.textures_delta.clear();
        res
    }

    // 1. Ctrl+L focuses URL bar; typing unmodified text updates draft; Enter submits NavigateToUrl.
    let _ = run_frame(
        &mut host,
        &mut shell,
        egui::RawInput {
            screen_rect: screen,
            events: vec![egui::Event::Key {
                key: egui::Key::L,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: ctrl,
            }],
            ..egui::RawInput::default()
        },
    );
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

    let _ = run_frame(
        &mut host,
        &mut shell,
        egui::RawInput {
            screen_rect: screen,
            events: vec![
                egui::Event::Text("https://rust-lang.org".to_owned()),
                egui::Event::Key {
                    key: egui::Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..egui::RawInput::default()
        },
    );
    assert!(shell.drain_shell_commands().iter().any(|cmd| {
        matches!(
            cmd,
            ShellActionCommand::BrowserControl(BrowserControlCommand::NavigateToUrl { url })
                if url.contains("rust-lang.org")
        )
    }));

    // 2. Tab cycles through chrome landmarks and into ViewportNode(42) and back out (no focus trap).
    let mut visited = Vec::new();
    for _ in 0..16 {
        let _ = run_frame(
            &mut host,
            &mut shell,
            egui::RawInput {
                screen_rect: screen,
                events: vec![egui::Event::Key {
                    key: egui::Key::Tab,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..egui::RawInput::default()
            },
        );
        visited.push(shell.focus_state().active_target);
    }
    assert!(visited.contains(&ChromeFocusTarget::ViewportNode(42)));
    assert!(visited.contains(&ChromeFocusTarget::UrlBar));

    // 3. Escape dismisses host-owned Settings/Media/Metadata panels and restores previous focus.
    shell.set_focus(ChromeFocusTarget::UrlBar);
    host.drawer_state_mut().previous_focus = Some(ChromeFocusTarget::UrlBar);
    host.drawer_state_mut().settings_open = true;
    shell.set_focus(ChromeFocusTarget::SettingsPanel);
    let _ = run_frame(
        &mut host,
        &mut shell,
        egui::RawInput {
            screen_rect: screen,
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..egui::RawInput::default()
        },
    );
    assert!(!host.drawer_state_mut().settings_open);
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);

    // 4. Escape dismisses safety prompt modal and emits DismissSafetyPrompt.
    let prompt = SafetyPromptModel::from_taint_decision(
        &TaintDecision::RequireHumanApproval {
            reason: "untrusted form".to_owned(),
        },
        "dom:form#pay",
    )
    .expect("prompt");
    shell.open_safety_prompt(prompt);
    let esc_res = run_frame(
        &mut host,
        &mut shell,
        egui::RawInput {
            screen_rect: screen,
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..egui::RawInput::default()
        },
    );
    assert!(
        esc_res
            .actions
            .contains(&ChromeRenderAction::DismissSafetyPrompt)
    );
    assert!(shell.active_safety_prompt().is_none());
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
}

#[test]
fn egui_default_fonts_load_non_empty_proportional_and_monospace_families() {
    let fonts = egui::FontDefinitions::default();
    assert!(
        !fonts.font_data.is_empty(),
        "egui default FontDefinitions must embed font data to prevent tofu boxes on Windows/Linux/macOS"
    );

    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        let names = fonts
            .families
            .get(&family)
            .unwrap_or_else(|| panic!("missing font family {family:?}"));
        assert!(
            !names.is_empty(),
            "font family {family:?} must contain at least one loaded font"
        );
        for name in names {
            let data = fonts
                .font_data
                .get(name)
                .unwrap_or_else(|| panic!("font '{name}' in {family:?} missing from font_data"));
            let bytes: &[u8] = data.font.as_ref().as_ref();
            assert!(
                !bytes.is_empty(),
                "font '{name}' in {family:?} must have non-empty font bytes"
            );
        }
    }
}

fn collect_text_shapes<'a>(
    shapes: &'a [egui::epaint::ClippedShape],
    out: &mut Vec<&'a egui::epaint::TextShape>,
) {
    fn walk<'a>(shape: &'a egui::epaint::Shape, out: &mut Vec<&'a egui::epaint::TextShape>) {
        match shape {
            egui::epaint::Shape::Text(text) => out.push(text),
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

fn effective_text_color(text: &egui::epaint::TextShape) -> egui::Color32 {
    if let Some(section) = text.galley.job.sections.first()
        && section.format.color != egui::Color32::PLACEHOLDER
    {
        return section.format.color;
    }
    text.override_text_color.unwrap_or(text.fallback_color)
}

fn has_filled_circle_in_shapes(shapes: &[egui::epaint::ClippedShape], min_y: f32) -> bool {
    fn walk(shape: &egui::epaint::Shape, min_y: f32) -> bool {
        match shape {
            egui::epaint::Shape::Circle(circle) => {
                circle.center.y >= min_y && circle.radius > 0.0 && circle.fill.a() > 0
            }
            egui::epaint::Shape::Vec(children) => children.iter().any(|c| walk(c, min_y)),
            _ => false,
        }
    }
    shapes.iter().any(|c| walk(&c.shape, min_y))
}

#[test]
fn desktop_chrome_selected_buttons_and_active_tab_have_high_contrast_text() {
    for high_contrast in [false, true] {
        for (mode, expected_selected_label) in [
            (ControlMode::HumanGui, "Human"),
            (ControlMode::AutonomousAgent, "AI Agent Mode"),
            (ControlMode::HeadlessGrounding, "Headless"),
        ] {
            let mut host = WgpuEguiUiHost::default();
            let mut shell = sample_desktop_shell();
            let mut settings = shell.settings().clone();
            settings.high_contrast_mode = high_contrast;
            shell.update_settings(settings);
            shell.sync_handoff(HandoffState::Active { mode });
            host.drawer_state_mut().settings_open = true;

            let (mut output, _) =
                host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
            output.textures_delta.clear();
            let visuals = host.egui_ctx().global_style().visuals.clone();
            assert_eq!(
                visuals.selection.stroke.color,
                egui::Color32::WHITE,
                "selection.stroke must be white (high_contrast={high_contrast})"
            );
            assert_ne!(
                visuals.selection.bg_fill,
                egui::Color32::WHITE,
                "selection.bg_fill must contrast with white text"
            );

            let mut texts = Vec::new();
            collect_text_shapes(&output.shapes, &mut texts);

            // Selected handoff switch button must render white text (never selection.bg_fill).
            let handoff_shape = texts
                .iter()
                .find(|t| t.galley.text() == expected_selected_label)
                .unwrap_or_else(|| {
                    panic!("missing handoff button '{expected_selected_label}' in rendered shapes")
                });
            let handoff_color = effective_text_color(handoff_shape);
            assert_eq!(handoff_color, egui::Color32::WHITE);
            assert_ne!(handoff_color, visuals.selection.bg_fill);

            // Selected Settings button must render white text.
            let settings_btn_shape = texts
                .iter()
                .find(|t| t.galley.text() == "Settings" && t.pos.y < 48.0)
                .expect("expected top-bar Settings button");
            assert_eq!(
                effective_text_color(settings_btn_shape),
                egui::Color32::WHITE
            );

            // Active tab in the left Tab Tree sidebar must render white text.
            let active_tab_title = shell
                .tab_tree()
                .visible_nodes()
                .into_iter()
                .find(|n| n.active)
                .map(|n| n.title.clone())
                .expect("sample shell should have an active tab");
            let active_tab_shape = texts
                .iter()
                .find(|t| {
                    t.pos.x < 240.0
                        && t.pos.y > 40.0
                        && (t.galley.text() == active_tab_title
                            || active_tab_title.starts_with(t.galley.text().trim_end_matches('…')))
                })
                .expect("expected active tab label in Tab Tree sidebar");
            let tab_color = effective_text_color(active_tab_shape);
            assert_eq!(tab_color, egui::Color32::WHITE);
            assert_ne!(tab_color, visuals.selection.bg_fill);

            output.textures_delta.clear();
        }
    }
}

#[test]
fn desktop_chrome_has_no_tofu_prone_unicode_symbols_and_draws_status_dot() {
    const FORBIDDEN_TOFU_GLYPHS: [char; 6] = ['←', '→', '↻', '⚙', '●', '⚠'];

    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(ViewportSize::new(1280, 800, 1.0))
        .expect("attach should succeed");
    let mut shell = sample_desktop_shell();

    // Check normal state (Reload) + status bar vector circle dot.
    let (mut output, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    output.textures_delta.clear();
    let mut texts = Vec::new();
    collect_text_shapes(&output.shapes, &mut texts);
    for text in &texts {
        let s = text.galley.text();
        for ch in FORBIDDEN_TOFU_GLYPHS {
            assert!(
                !s.contains(ch),
                "desktop chrome text {s:?} must not contain tofu-prone symbol {ch:?}"
            );
        }
    }
    for expected in ["<", ">", "Reload", "Settings"] {
        assert!(
            texts.iter().any(|t| t.galley.text() == expected),
            "expected readable ASCII chrome button '{expected}'"
        );
    }
    assert!(
        has_filled_circle_in_shapes(&output.shapes, 750.0),
        "status bar should draw a native filled circle indicator via Painter::circle_filled"
    );
    output.textures_delta.clear();

    // Check loading state (Stop).
    shell.set_navigation_state(TabNavigationState {
        can_go_back: true,
        can_go_forward: true,
        is_loading: true,
    });
    let (mut loading_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    loading_out.textures_delta.clear();
    let mut loading_texts = Vec::new();
    collect_text_shapes(&loading_out.shapes, &mut loading_texts);
    assert!(
        loading_texts.iter().any(|t| t.galley.text() == "Stop"),
        "expected readable ASCII 'Stop' button while loading"
    );
    for text in &loading_texts {
        let s = text.galley.text();
        for ch in FORBIDDEN_TOFU_GLYPHS {
            assert!(
                !s.contains(ch),
                "loading chrome text {s:?} must not contain tofu-prone symbol {ch:?}"
            );
        }
    }
    loading_out.textures_delta.clear();
}

#[test]
fn desktop_chrome_tab_tree_truncates_long_urls_without_colliding_with_close_button() {
    use crate::wgpu_host::accessibility::RecordingAccessKitSink;

    let mut tabs = InMemoryTabManager::new("truncation-session");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let long_child = tabs
        .create_child_tab(
            root,
            "https://doc.rust-lang.org/book/ch01-01-installation.html?very_long_query=1234567890",
        )
        .expect("child tab");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());

    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .accesskit_adapter_mut()
        .attach_accessibility_adapter(&mut shell, Box::new(RecordingAccessKitSink::new()));

    let (mut output, result) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 900.0));
    output.textures_delta.clear();

    let tab_bounds = result
        .chrome_bounds
        .get(&AccessKitBridge::tab_node_id(long_child))
        .expect("expected live bounds for long child tab");

    let mut texts = Vec::new();
    collect_text_shapes(&output.shapes, &mut texts);

    // Find the "×" close button on the same row as the long child tab.
    let tab_mid_y = tab_bounds.y + tab_bounds.height * 0.5;
    let close_x_shape = texts
        .iter()
        .find(|t| {
            t.galley.text() == "×"
                && t.pos.x < 245.0
                && (t.pos.y + t.galley.rect.height() * 0.5 - tab_mid_y).abs() < 16.0
        })
        .expect("expected '×' close button on the same row as the long child tab");

    let tab_right_x = tab_bounds.x + tab_bounds.width;
    assert!(
        tab_right_x <= close_x_shape.pos.x,
        "tab selectable right edge ({tab_right_x}) must not collide with '×' close button ({})",
        close_x_shape.pos.x
    );

    // Also verify the top-bar URL box does not collide with the right-aligned handoff switch at 1280px.
    let url_bounds = result.chrome_bounds[&AccessKitBridge::URL_BAR_NODE_ID];
    let handoff_bounds = result.chrome_bounds[&AccessKitBridge::HANDOFF_SWITCH_NODE_ID];
    assert!(
        url_bounds.x + url_bounds.width <= handoff_bounds.x,
        "URL bar right edge ({}) must not overlap Handoff switch left edge ({}) at 1280px",
        url_bounds.x + url_bounds.width,
        handoff_bounds.x
    );

    output.textures_delta.clear();
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn runner_frame_actions_and_events_flush_polite_status_and_viewport_subtree_same_cycle() {
    use std::collections::BTreeMap;

    use crate::accessibility::{
        ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole,
    };
    use crate::wgpu_host::accessibility::RecordingAccessKitSink;
    use crate::wgpu_host::{ChromeRenderResult, DesktopLoopCallbackEvent, WgpuHostProxy};

    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();
    let sink = SharedRecordingSink::default();
    let proxy = WgpuHostProxy::recording();

    // Verify RecordingAccessKitSink compatibility alongside SharedRecordingSink inspection.
    let mut probe_sink = RecordingAccessKitSink::new();
    assert!(probe_sink.updates().is_empty());

    let _ = host
        .accesskit_adapter_mut()
        .attach_accessibility_adapter(&mut shell, Box::new(sink.clone()));
    let initial_count = sink.len();
    assert_eq!(initial_count, 1);

    // 1. Idle frame with no actions or pending commands does not dispatch or flush.
    let idle_result = ChromeRenderResult::default();
    let mut called = false;
    let needs_redraw = host.dispatch_post_frame_actions(
        &mut shell,
        &idle_result,
        &proxy,
        |_live_shell, _event, _proxy| {
            called = true;
        },
    );
    assert!(!needs_redraw);
    assert!(!called);
    assert_eq!(sink.len(), initial_count);

    // 2. FrameActions mutating live_shell (mounting viewport subtree + polite status announcement)
    //    flushes both to the AccessKit sink on the same dispatch cycle and requests a redraw.
    let action_result = ChromeRenderResult {
        actions: vec![ChromeRenderAction::ClearHistory],
        ..ChromeRenderResult::default()
    };
    let mut doc_node = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Docs");
    doc_node.children = vec![2];
    doc_node.viewport_bounds = Some(ViewportBounds::new(0.0, 0.0, 800.0, 600.0));
    doc_node.window_bounds = Some(ViewportBounds::new(0.0, 0.0, 800.0, 600.0));

    let mut heading_node = ViewportAccessibilityNode::new(
        2,
        ViewportNodeRole::Heading,
        "Immediate Accessibility Heading",
    );
    heading_node.level = Some(1);
    heading_node.viewport_bounds = Some(ViewportBounds::new(16.0, 16.0, 300.0, 32.0));
    heading_node.window_bounds = Some(ViewportBounds::new(16.0, 16.0, 300.0, 32.0));

    let mut nodes = BTreeMap::new();
    nodes.insert(1, doc_node);
    nodes.insert(2, heading_node);
    let subtree = ViewportAccessibilitySubtree {
        url: "https://docs.example/".to_owned(),
        title: "Docs".to_owned(),
        root_ids: vec![1],
        nodes,
        ..ViewportAccessibilitySubtree::default()
    };

    let needs_redraw = host.dispatch_post_frame_actions(
        &mut shell,
        &action_result,
        &proxy,
        |live_shell, event, _proxy| {
            assert!(matches!(event, DesktopLoopCallbackEvent::FrameActions(_)));
            live_shell.mount_viewport_accessibility(subtree.clone());
            live_shell.announce_polite_status("Navigation complete: Docs loaded");
        },
    );
    assert!(
        needs_redraw,
        "FrameActions dispatch must signal a follow-up window redraw"
    );

    let after_frame_updates = sink.snapshot();
    assert!(
        after_frame_updates.len() > initial_count,
        "FrameActions must flush pending AccessKit updates on the same dispatch cycle"
    );
    let latest_update = after_frame_updates
        .last()
        .expect("expected flushed TreeUpdate after FrameActions");
    let live_node = latest_update
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
        .map(|(_, node)| node)
        .expect("flushed TreeUpdate must include LIVE_ANNOUNCEMENT_NODE_ID");
    assert_eq!(
        live_node.label(),
        Some("Navigation complete: Docs loaded"),
        "polite status announcement must reach AccessKit sink on the same dispatch cycle"
    );
    let heading_node_id = AccessKitBridge::viewport_node_id(2);
    let heading_node = latest_update
        .nodes
        .iter()
        .find(|(id, _)| *id == heading_node_id)
        .map(|(_, node)| node)
        .expect("flushed TreeUpdate must include mounted viewport heading node");
    assert_eq!(
        heading_node.label(),
        Some("Immediate Accessibility Heading")
    );

    // 3. WindowEvent::Resized flushes post-callback AccessKit updates on the same cycle.
    let before_resize_count = sink.len();
    let _ = host.handle_window_resized(1920, 1080, 1.0, |viewport| {
        shell.update_viewport(viewport, crate::SafeAreaInsets::default());
        shell.announce_polite_status("Window resized to 1920x1080");
    });
    assert!(
        sink.len() > before_resize_count,
        "handle_window_resized must flush AccessKit updates after callback returns"
    );
    let resize_update = sink.snapshot();
    let resize_live_node = resize_update
        .last()
        .expect("resize update")
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
        .map(|(_, node)| node)
        .expect("resize TreeUpdate must include LIVE_ANNOUNCEMENT_NODE_ID");
    assert_eq!(
        resize_live_node.label(),
        Some("Window resized to 1920x1080")
    );

    // 4. ActionRequested flushes post-callback AccessKit updates on the same cycle.
    let before_action_count = sink.len();
    let new_tab_req = accesskit::ActionRequest {
        action: accesskit::Action::Click,
        target_tree: accesskit::TreeId::ROOT,
        target_node: AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        data: None,
    };
    let _ = host.dispatch_accesskit_action_event(
        &mut shell,
        &new_tab_req,
        &proxy,
        |live_shell, event, _proxy| {
            assert!(matches!(event, DesktopLoopCallbackEvent::FrameActions(&[])));
            let _ = live_shell.drain_shell_commands();
            live_shell.announce_polite_status("Opened new tab via assistive action");
        },
    );
    assert!(
        sink.len() > before_action_count,
        "ActionRequested must flush AccessKit updates after callback returns"
    );
    let action_update = sink.snapshot();
    let action_live_node = action_update
        .last()
        .expect("action update")
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
        .map(|(_, node)| node)
        .expect("action TreeUpdate must include LIVE_ANNOUNCEMENT_NODE_ID");
    assert_eq!(
        action_live_node.label(),
        Some("Opened new tab via assistive action")
    );

    // Keep probe_sink referenced cleanly.
    probe_sink.push_tree_update(action_update.last().expect("update").clone());
    assert_eq!(probe_sink.updates().len(), 1);
}

#[test]
fn wgpu_host_config_defaults_to_low_power_with_software_fallback_enabled() {
    let default_cfg = WgpuHostConfig::default();
    assert_eq!(
        default_cfg.power_preference,
        wgpu::PowerPreference::LowPower
    );
    assert!(default_cfg.allow_software_fallback);

    // Existing struct-update callers continue to inherit the new defaults cleanly.
    let updated_cfg = WgpuHostConfig {
        initial_viewport: ViewportSize::new(1440, 900, 1.5),
        ..WgpuHostConfig::default()
    };
    assert_eq!(
        updated_cfg.power_preference,
        wgpu::PowerPreference::LowPower
    );
    assert!(updated_cfg.allow_software_fallback);
    assert_eq!(updated_cfg.initial_viewport.width, 1440);
    assert_eq!(updated_cfg.initial_viewport.height, 900);
}

#[test]
fn adapter_planner_orders_default_low_power_then_high_performance_then_software_fallback() {
    use super::{AdapterCandidate, plan_adapter_candidates_with_env};

    let cfg = WgpuHostConfig::default();
    let candidates = plan_adapter_candidates_with_env(&cfg, None);

    assert_eq!(
        candidates,
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );
}

#[test]
fn adapter_planner_respects_configured_high_performance_and_none_preferences() {
    use super::{AdapterCandidate, plan_adapter_candidates_with_env};

    let high_cfg = WgpuHostConfig {
        power_preference: wgpu::PowerPreference::HighPerformance,
        ..WgpuHostConfig::default()
    };
    assert_eq!(
        plan_adapter_candidates_with_env(&high_cfg, None),
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );

    let none_cfg = WgpuHostConfig {
        power_preference: wgpu::PowerPreference::None,
        ..WgpuHostConfig::default()
    };
    assert_eq!(
        plan_adapter_candidates_with_env(&none_cfg, None),
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );
}

#[test]
fn adapter_planner_prioritizes_env_power_preference_override_over_config() {
    use super::{AdapterCandidate, plan_adapter_candidates_with_env};

    // Config asks for LowPower, but WGPU_POWER_PREF=high overrides first hardware tier.
    let low_cfg = WgpuHostConfig::default();
    assert_eq!(
        plan_adapter_candidates_with_env(&low_cfg, Some(wgpu::PowerPreference::HighPerformance)),
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );

    // Config asks for HighPerformance, but WGPU_POWER_PREF=low overrides first hardware tier.
    let high_cfg = WgpuHostConfig {
        power_preference: wgpu::PowerPreference::HighPerformance,
        ..WgpuHostConfig::default()
    };
    assert_eq!(
        plan_adapter_candidates_with_env(&high_cfg, Some(wgpu::PowerPreference::LowPower)),
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );

    // WGPU_POWER_PREF=none tries None first, then configured HighPerformance, then LowPower.
    assert_eq!(
        plan_adapter_candidates_with_env(&high_cfg, Some(wgpu::PowerPreference::None)),
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter: true,
            },
        ]
    );
}

#[test]
fn adapter_planner_omits_software_fallback_when_disabled() {
    use super::{AdapterCandidate, plan_adapter_candidates_with_env};

    let cfg = WgpuHostConfig {
        allow_software_fallback: false,
        ..WgpuHostConfig::default()
    };
    let candidates = plan_adapter_candidates_with_env(&cfg, None);

    assert_eq!(
        candidates,
        vec![
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: false,
            },
            AdapterCandidate {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            },
        ]
    );
    assert!(
        candidates
            .iter()
            .all(|candidate| !candidate.force_fallback_adapter)
    );
}

#[test]
fn adapter_unavailable_diagnostic_formats_plain_language_guidance_for_enabled_and_disabled_fallback()
 {
    use super::{
        WgpuHostError, format_adapter_unavailable_diagnostic, plan_adapter_candidates_with_env,
    };

    let enabled_cfg = WgpuHostConfig::default();
    let enabled_candidates = plan_adapter_candidates_with_env(&enabled_cfg, None);
    let enabled_diag = format_adapter_unavailable_diagnostic(&enabled_candidates, true);
    let enabled_err = WgpuHostError::AdapterUnavailable(enabled_diag).to_string();

    assert!(enabled_err.contains("low-power hardware GPU"));
    assert!(enabled_err.contains("high-performance hardware GPU"));
    assert!(enabled_err.contains("software fallback rasterizer"));
    assert!(enabled_err.contains("Software fallback was attempted"));
    assert!(enabled_err.contains("--headless"));
    assert!(enabled_err.contains("--dry-run"));
    assert!(enabled_err.contains("WGPU_BACKEND"));
    assert!(enabled_err.contains("WGPU_POWER_PREF"));
    assert!(!enabled_err.contains("LowPower"));
    assert!(!enabled_err.contains("HighPerformance"));

    let disabled_cfg = WgpuHostConfig {
        allow_software_fallback: false,
        ..WgpuHostConfig::default()
    };
    let disabled_candidates = plan_adapter_candidates_with_env(&disabled_cfg, None);
    let disabled_diag = format_adapter_unavailable_diagnostic(&disabled_candidates, false);
    let disabled_err = WgpuHostError::AdapterUnavailable(disabled_diag).to_string();

    assert!(disabled_err.contains("low-power hardware GPU"));
    assert!(disabled_err.contains("high-performance hardware GPU"));
    assert!(!disabled_err.contains("software fallback rasterizer"));
    assert!(disabled_err.contains("Software fallback was disabled and not attempted."));
    assert!(disabled_err.contains("--headless"));
    assert!(disabled_err.contains("--dry-run"));
    assert!(disabled_err.contains("WGPU_BACKEND"));
    assert!(disabled_err.contains("WGPU_POWER_PREF"));
}

#[test]
fn wgpu_host_proxy_recording_tracks_app_wakeups() {
    use super::WgpuHostProxy;

    let proxy = WgpuHostProxy::recording();
    assert_eq!(proxy.recorded_wakeup_count(), 0);
    proxy.request_app_wakeup().expect("first wakeup succeeds");
    proxy.request_app_wakeup().expect("second wakeup succeeds");
    assert_eq!(proxy.recorded_wakeup_count(), 2);
    assert_eq!(proxy.take_recorded_wakeups(), 2);
    assert_eq!(proxy.recorded_wakeup_count(), 0);
}

#[test]
fn desktop_chrome_switches_between_light_dark_and_high_contrast_palettes() {
    use browser_core::ThemePreference;

    use super::theme::ChromePalette;

    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();
    host.drawer_state_mut().settings_open = true;

    // 1. Default System preference with no OS hint resolves to standard light.
    let (mut light_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    light_out.textures_delta.clear();
    let light_visuals = host.egui_ctx().global_style().visuals.clone();
    assert!(!light_visuals.dark_mode);
    assert_eq!(
        light_visuals.panel_fill,
        ChromePalette::standard_light().surface_container_low
    );
    let mut texts = Vec::new();
    collect_text_shapes(&light_out.shapes, &mut texts);
    for expected in ["System", "Light", "Dark"] {
        assert!(
            texts.iter().any(|t| t.galley.text() == expected),
            "Settings drawer must expose Theme option '{expected}'"
        );
    }

    // 2. OS reports dark theme while ThemePreference::System is active -> standard dark.
    shell.set_system_prefers_dark(Some(true));
    let (mut dark_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    dark_out.textures_delta.clear();
    let dark_visuals = host.egui_ctx().global_style().visuals.clone();
    assert!(dark_visuals.dark_mode);
    assert_eq!(
        dark_visuals.panel_fill,
        ChromePalette::standard_dark().surface_container_low
    );
    assert_ne!(dark_visuals.panel_fill, light_visuals.panel_fill);

    // 3. High-contrast dark is distinct from standard dark and high-contrast light.
    let mut settings = shell.settings().clone();
    settings.high_contrast_mode = true;
    shell.update_settings(settings.clone());
    let (mut hc_dark_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    hc_dark_out.textures_delta.clear();
    let hc_dark_visuals = host.egui_ctx().global_style().visuals.clone();
    assert!(hc_dark_visuals.dark_mode);
    assert_eq!(
        hc_dark_visuals.panel_fill,
        ChromePalette::high_contrast_dark().surface_container_low
    );

    // 4. Explicit Light override wins over OS dark preference (high-contrast light).
    settings.theme_preference = ThemePreference::Light;
    shell.update_settings(settings.clone());
    let (mut hc_light_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    hc_light_out.textures_delta.clear();
    let hc_light_visuals = host.egui_ctx().global_style().visuals.clone();
    assert!(!hc_light_visuals.dark_mode);
    assert_eq!(
        hc_light_visuals.panel_fill,
        ChromePalette::high_contrast_light().surface_container_low
    );
    assert_ne!(hc_light_visuals.panel_fill, hc_dark_visuals.panel_fill);

    // 5. Explicit Dark override wins over OS light preference.
    shell.set_system_prefers_dark(Some(false));
    settings.high_contrast_mode = false;
    settings.theme_preference = ThemePreference::Dark;
    shell.update_settings(settings);
    let (mut forced_dark_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    forced_dark_out.textures_delta.clear();
    let forced_dark_visuals = host.egui_ctx().global_style().visuals.clone();
    assert!(forced_dark_visuals.dark_mode);
    assert_eq!(
        forced_dark_visuals.panel_fill,
        ChromePalette::standard_dark().surface_container_low
    );
}

#[test]
fn wgpu_egui_host_handle_theme_changed_updates_shell_and_invokes_callback() {
    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();
    assert_eq!(shell.system_prefers_dark(), None);

    let mut observed = Vec::new();
    host.handle_theme_changed(
        &mut shell,
        true,
        &mut |_shell: &mut HeadlessUiShell, prefers_dark: bool| {
            observed.push(prefers_dark);
        },
    );
    assert_eq!(shell.system_prefers_dark(), Some(true));
    assert!(shell.resolved_dark_mode());
    assert_eq!(observed, vec![true]);

    host.handle_theme_changed(
        &mut shell,
        false,
        &mut |_shell: &mut HeadlessUiShell, prefers_dark: bool| {
            observed.push(prefers_dark);
        },
    );
    assert_eq!(shell.system_prefers_dark(), Some(false));
    assert!(!shell.resolved_dark_mode());
    assert_eq!(observed, vec![true, false]);
}

#[test]
fn settings_drawer_disables_adblock_checkbox_when_unavailable_and_enables_when_available() {
    let mut host = WgpuEguiUiHost::default();
    let mut shell = sample_desktop_shell();
    assert!(
        !shell.adblock_available(),
        "HeadlessUiShell must default adblock_available to false"
    );
    host.drawer_state_mut().settings_open = true;

    let (mut unavailable_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    unavailable_out.textures_delta.clear();
    let mut unavailable_texts = Vec::new();
    collect_text_shapes(&unavailable_out.shapes, &mut unavailable_texts);
    assert!(
        unavailable_texts
            .iter()
            .any(|t| t.galley.text() == "Ad & Tracker Blocker"),
        "Settings drawer must still display the Ad & Tracker Blocker label"
    );
    assert!(
        unavailable_texts
            .iter()
            .any(|t| t.galley.text() == "Ad & Tracker Blocker is unavailable in this build."),
        "Settings drawer must display plain-language helper text when adblock is unavailable"
    );

    // Clicking the disabled Ad & Tracker Blocker checkbox must not emit UpdateSettings.
    let checkbox_shape = unavailable_texts
        .iter()
        .find(|t| t.galley.text() == "Ad & Tracker Blocker")
        .expect("Ad & Tracker Blocker text shape must exist");
    let click_pos = egui::pos2(checkbox_shape.pos.x + 8.0, checkbox_shape.pos.y + 6.0);
    let mut click_down = desktop_raw_input(1280.0, 800.0);
    click_down.events.push(egui::Event::PointerMoved(click_pos));
    click_down.events.push(egui::Event::PointerButton {
        pos: click_pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut down_out, down_res) = host.render_chrome_frame(&mut shell, click_down);
    down_out.textures_delta.clear();
    let mut click_up = desktop_raw_input(1280.0, 800.0);
    click_up.events.push(egui::Event::PointerMoved(click_pos));
    click_up.events.push(egui::Event::PointerButton {
        pos: click_pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut up_out, up_res) = host.render_chrome_frame(&mut shell, click_up);
    up_out.textures_delta.clear();
    assert!(
        down_res.actions.is_empty() && up_res.actions.is_empty(),
        "disabled Ad & Tracker Blocker checkbox must not emit UpdateSettings"
    );

    // When adblock is available, helper text disappears and clicking toggles adblock_enabled.
    shell.set_adblock_available(true);
    assert!(shell.adblock_available());
    let (mut available_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    available_out.textures_delta.clear();
    let mut available_texts = Vec::new();
    collect_text_shapes(&available_out.shapes, &mut available_texts);
    assert!(
        !available_texts
            .iter()
            .any(|t| t.galley.text().contains("unavailable in this build")),
        "unavailable helper text must not appear when adblock_available is true"
    );

    let initial_adblock = shell.settings().adblock_enabled;
    let enabled_shape = available_texts
        .iter()
        .find(|t| t.galley.text() == "Ad & Tracker Blocker")
        .expect("Ad & Tracker Blocker text shape must exist");
    let enabled_pos = egui::pos2(enabled_shape.pos.x + 8.0, enabled_shape.pos.y + 6.0);
    let mut enable_down = desktop_raw_input(1280.0, 800.0);
    enable_down
        .events
        .push(egui::Event::PointerMoved(enabled_pos));
    enable_down.events.push(egui::Event::PointerButton {
        pos: enabled_pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut enable_down_out, _) = host.render_chrome_frame(&mut shell, enable_down);
    enable_down_out.textures_delta.clear();
    let mut enable_up = desktop_raw_input(1280.0, 800.0);
    enable_up
        .events
        .push(egui::Event::PointerMoved(enabled_pos));
    enable_up.events.push(egui::Event::PointerButton {
        pos: enabled_pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut enable_up_out, enable_up_res) = host.render_chrome_frame(&mut shell, enable_up);
    enable_up_out.textures_delta.clear();
    assert_eq!(
        shell.settings().adblock_enabled,
        !initial_adblock,
        "enabled Ad & Tracker Blocker checkbox must toggle settings.adblock_enabled"
    );
    assert!(
        enable_up_res
            .actions
            .iter()
            .any(|a| matches!(a, ChromeRenderAction::UpdateSettings(_))),
        "toggling enabled Ad & Tracker Blocker checkbox must emit ChromeRenderAction::UpdateSettings"
    );
}

#[test]
fn format_desktop_window_title_and_host_title_sync_cache_redundant_updates() {
    use browser_core::{StoragePartitionId, TabId, TabState, TabSummary};

    use crate::wgpu_host::format_desktop_window_title;

    assert_eq!(format_desktop_window_title(None), "Rust-browser");
    assert_eq!(format_desktop_window_title(Some("")), "Rust-browser");
    assert_eq!(format_desktop_window_title(Some("   ")), "Rust-browser");
    assert_eq!(
        format_desktop_window_title(Some("  Docs.rs  ")),
        "Docs.rs - Rust-browser"
    );

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    assert_eq!(host.last_window_title(), "Rust-browser");

    // Empty / default shell title matches initial title -> no redundant update.
    assert_eq!(host.sync_window_title_for_shell(&shell), None);

    // Activating a titled tab triggers exactly one title update, then caches it.
    shell.sync_tabs(&[TabSummary {
        id: TabId(1),
        url: "https://www.rust-lang.org".to_owned(),
        title: "Rust Programming Language".to_owned(),
        state: TabState::Ready,
        active: true,
        parent_id: None,
        expanded: true,
        storage_partition: StoragePartitionId("part-1".to_owned()),
    }]);
    assert_eq!(
        host.sync_window_title_for_shell(&shell),
        Some("Rust Programming Language - Rust-browser".to_owned())
    );
    assert_eq!(
        host.last_window_title(),
        "Rust Programming Language - Rust-browser"
    );
    assert_eq!(
        host.sync_window_title_for_shell(&shell),
        None,
        "repeated sync with identical active tab title must be cached"
    );

    // Clearing the title resets back to "Rust-browser".
    shell.sync_tabs(&[TabSummary {
        id: TabId(1),
        url: "about:blank".to_owned(),
        title: "   ".to_owned(),
        state: TabState::Ready,
        active: true,
        parent_id: None,
        expanded: true,
        storage_partition: StoragePartitionId("part-1".to_owned()),
    }]);
    assert_eq!(
        host.sync_window_title_for_shell(&shell),
        Some("Rust-browser".to_owned())
    );
    assert_eq!(host.last_window_title(), "Rust-browser");
}

#[test]
fn loopback_control_bridge_rejects_non_loopback_and_forwards_attach_and_shutdown() {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};

    use crate::host::{GraphicsStackProfile, UiHostCommand};
    use crate::wgpu_host::loopback_bridge::LoopbackBridgeSecret;
    use crate::wgpu_host::{LoopbackControlBridge, WgpuHostProxy};

    let viewport = ViewportSize::new(1280, 800, 1.0);
    let stack = GraphicsStackProfile::UnifiedWgpu30Egui;
    let proxy = WgpuHostProxy::recording();

    // Secret validation and Debug redaction.
    assert!(LoopbackBridgeSecret::from_token("").is_none());
    assert!(LoopbackBridgeSecret::from_token("has space").is_none());
    assert!(LoopbackBridgeSecret::from_token("has\nnewline").is_none());
    let raw_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let secret = LoopbackBridgeSecret::from_token(raw_token).expect("valid token");
    let debug_output = format!("{secret:?}");
    assert!(debug_output.contains("REDACTED"));
    assert!(
        !debug_output.contains(raw_token),
        "Debug output must never leak raw loopback bridge secret"
    );

    // Non-loopback bind address must fail closed with PermissionDenied.
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let err =
        LoopbackControlBridge::bind(non_loopback, proxy.clone(), viewport, stack, secret.clone())
            .expect_err("non-loopback bind must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    let mut bridge = LoopbackControlBridge::bind_ephemeral(proxy.clone(), viewport, stack, secret)
        .expect("ephemeral loopback bridge must bind");
    let addr = bridge.local_addr();
    assert!(addr.ip().is_loopback());

    let send_cmd = |line: &str| -> String {
        let mut stream = TcpStream::connect(addr).expect("connect to loopback bridge");
        stream.write_all(line.as_bytes()).expect("write command");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("read reply");
        reply
    };

    // Unauthenticated and wrong-token requests must be rejected with ERR unauthorized without
    // leaking the expected secret or queueing any UiHostCommand.
    for rejected in [
        "PING\n",
        "ATTACH\n",
        "SHUTDOWN\n",
        "PING wrong-token\n",
        "ATTACH wrong-token\n",
        "SHUTDOWN wrong-token\n",
        "EXPLODE\n",
        &format!("PING {raw_token} extra\n"),
    ] {
        let reply = send_cmd(rejected);
        assert_eq!(
            reply, "ERR unauthorized\n",
            "expected ERR unauthorized for `{rejected:?}`, got `{reply:?}`"
        );
        assert!(
            !reply.contains(raw_token),
            "error response must never leak raw secret"
        );
        assert!(
            proxy.drain_recorded_commands().is_empty(),
            "rejected request `{rejected:?}` must not enqueue UiHostCommand"
        );
    }

    // Authenticated PING returns OK pong without queueing a UiHostCommand.
    let ping_reply = send_cmd(&format!("PING {raw_token}\n"));
    assert!(ping_reply.starts_with("OK pong"));
    assert!(proxy.drain_recorded_commands().is_empty());

    // Authenticated ATTACH forwards UiHostCommand::AttachSurface.
    let attach_reply = send_cmd(&format!("ATTACH {raw_token}\n"));
    assert!(attach_reply.starts_with("OK attach"));
    assert_eq!(
        proxy.drain_recorded_commands(),
        vec![UiHostCommand::AttachSurface { viewport, stack }]
    );

    // Authenticated unknown command returns ERR unknown command and queues nothing.
    let bad_reply = send_cmd(&format!("EXPLODE {raw_token}\n"));
    assert!(bad_reply.starts_with("ERR unknown command"));
    assert!(!bad_reply.contains(raw_token));
    assert!(proxy.drain_recorded_commands().is_empty());

    // Authenticated SHUTDOWN forwards UiHostCommand::Shutdown and exits the bridge loop.
    let shutdown_reply = send_cmd(&format!("SHUTDOWN {raw_token}\n"));
    assert!(shutdown_reply.starts_with("OK shutdown"));
    assert_eq!(
        proxy.drain_recorded_commands(),
        vec![UiHostCommand::Shutdown]
    );
    bridge.stop();

    // After stop(), the bridge must no longer accept connections.
    let mut bridge2 = LoopbackControlBridge::bind_ephemeral(
        proxy.clone(),
        viewport,
        stack,
        LoopbackBridgeSecret::from_token(raw_token).expect("valid token"),
    )
    .expect("second bridge must bind");
    let addr2 = bridge2.local_addr();
    bridge2.stop();
    assert!(
        TcpStream::connect(addr2).is_err(),
        "stopped loopback bridge must refuse new TCP connections"
    );
}

#[test]
fn desktop_chrome_renders_bookmark_toggle_download_cancel_and_settings_privacy_controls() {
    use crate::browsing::{DownloadItem, DownloadStatus, PreAuthGrantSummary};

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.set_url_bar_draft("https://example.org/docs");
    shell.downloads_mut().upsert_download(DownloadItem {
        id: 42,
        filename: "archive.tar.gz".to_owned(),
        source_url: "https://example.org/archive.tar.gz".to_owned(),
        status: DownloadStatus::InProgress {
            received_bytes: 256,
            total_bytes: Some(1024),
        },
    });
    shell.sync_pre_auth_grants(vec![PreAuthGrantSummary {
        grant_id: "grant-1".to_owned(),
        origin: "https://api.example.org".to_owned(),
        action_kind: "form_submit".to_owned(),
        actor: None,
        human_rationale: String::new(),
        duration_label: "Session".to_owned(),
        max_risk_label: "Medium".to_owned(),
    }]);

    // 1. Open Downloads drawer and verify Cancel button renders for InProgress download.
    shell.open_drawer(BrowserDrawerKind::Downloads);
    let (mut dl_out, dl_res) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    dl_out.textures_delta.clear();
    assert!(dl_res.right_drawer_visible);
    let mut dl_texts = Vec::new();
    collect_text_shapes(&dl_out.shapes, &mut dl_texts);
    let cancel_shape = dl_texts
        .iter()
        .find(|t| t.galley.text() == "Cancel")
        .expect("Cancel button must render beside InProgress download");
    let cancel_pos = egui::pos2(cancel_shape.pos.x + 6.0, cancel_shape.pos.y + 6.0);
    let mut cancel_down = desktop_raw_input(1280.0, 800.0);
    cancel_down
        .events
        .push(egui::Event::PointerMoved(cancel_pos));
    cancel_down.events.push(egui::Event::PointerButton {
        pos: cancel_pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut cd_out, _) = host.render_chrome_frame(&mut shell, cancel_down);
    cd_out.textures_delta.clear();
    let mut cancel_up = desktop_raw_input(1280.0, 800.0);
    cancel_up.events.push(egui::Event::PointerMoved(cancel_pos));
    cancel_up.events.push(egui::Event::PointerButton {
        pos: cancel_pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut cu_out, cu_res) = host.render_chrome_frame(&mut shell, cancel_up);
    cu_out.textures_delta.clear();
    assert!(
        cu_res
            .actions
            .contains(&ChromeRenderAction::CancelDownload(42)),
        "clicking Cancel must emit ChromeRenderAction::CancelDownload(42)"
    );

    // 2. Open Settings drawer and verify Pre-Authorization Grant Revoke + Clear Browsing Data + Detach render.
    host.drawer_state_mut().settings_open = true;
    let (mut set_out, set_res) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 1200.0));
    set_out.textures_delta.clear();
    assert!(set_res.right_drawer_visible);
    let mut set_texts = Vec::new();
    collect_text_shapes(&set_out.shapes, &mut set_texts);
    assert!(
        set_texts
            .iter()
            .any(|t| t.galley.text() == "Active Pre-Authorization Grants"),
        "Settings drawer must render Active Pre-Authorization Grants heading"
    );
    assert!(
        set_texts.iter().any(|t| t.galley.text() == "Revoke"),
        "Settings drawer must render Revoke button for active grant"
    );
    assert!(
        set_texts
            .iter()
            .any(|t| t.galley.text() == "Clear Selected Data"),
        "Settings drawer must render Clear Selected Data button"
    );
    assert!(
        set_texts
            .iter()
            .any(|t| t.galley.text() == "Detach Window to Background"),
        "Settings drawer must render Detach Window to Background button"
    );
}

#[test]
fn wgpu_host_handle_scale_factor_changed_syncs_host_shell_and_emits_scale_event() {
    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(ViewportSize::new(1280, 800, 1.0))
        .expect("attach should succeed");
    let _ = host.drain_events();

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    let mut observed = None;
    let updated = host.handle_scale_factor_changed(2560, 1600, 2.0, |viewport| {
        observed = Some(viewport);
        shell.update_viewport(viewport, crate::layout::SafeAreaInsets::default());
    });

    assert_eq!(updated, ViewportSize::new(1280, 800, 2.0));
    assert_eq!(observed, Some(ViewportSize::new(1280, 800, 2.0)));
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 800, 2.0),
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    let events = host.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, UiHostEvent::ScaleFactorChanged { scale_factor } if (*scale_factor - 2.0).abs() < f32::EPSILON)),
        "expected ScaleFactorChanged(2.0), got {events:?}"
    );
    assert!((shell.layout().scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
    // 1280x800 has shortest side 800px (Tablet, 44pt base target -> 88px physical at 2.0x).
    assert_eq!(
        shell.layout().scale_metrics.min_touch_target_physical_px,
        88
    );

    // Transition back to 1.0x display.
    let back = host.handle_scale_factor_changed(1280, 800, 1.0, |viewport| {
        shell.update_viewport(viewport, crate::layout::SafeAreaInsets::default());
    });
    assert_eq!(back, ViewportSize::new(1280, 800, 1.0));
    let back_events = host.drain_events();
    assert!(
        back_events
            .iter()
            .any(|e| matches!(e, UiHostEvent::ScaleFactorChanged { scale_factor } if (*scale_factor - 1.0).abs() < f32::EPSILON)),
        "expected ScaleFactorChanged(1.0), got {back_events:?}"
    );
    assert!((shell.layout().scale_metrics.scale_factor - 1.0).abs() < f32::EPSILON);
}

#[test]
fn responsive_min_target_px_scales_by_form_factor_without_double_scaling() {
    for (width, height, expected_target) in [
        (1440_u32, 900_u32, 32.0_f32),
        (768_u32, 1024_u32, 44.0_f32),
        (375_u32, 667_u32, 48.0_f32),
    ] {
        for font_scale in [1.0_f32, 2.0_f32] {
            let mut shell = HeadlessUiShell::new(
                ViewportSize::new(width, height, 1.0),
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                },
            );
            let mut settings = shell.settings().clone();
            settings.font_scale = font_scale;
            shell.update_settings(settings);

            let derived = super::chrome::responsive_min_target_px(&shell);
            assert!(
                (derived - expected_target).abs() < 1e-2,
                "expected {expected_target}pt at {width}x{height} @ {font_scale}x without double-scaling, got {derived}"
            );
        }
    }
}

#[test]
fn responsive_chrome_zero_overflow_across_phone_tablet_desktop_at_100_and_200_zoom() {
    use crate::accessibility::AccessKitBridge;
    use crate::layout::ChromePlacement;

    let tracked = [
        ("BACK_BUTTON", AccessKitBridge::BACK_BUTTON_NODE_ID),
        ("FORWARD_BUTTON", AccessKitBridge::FORWARD_BUTTON_NODE_ID),
        (
            "RELOAD_STOP_BUTTON",
            AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        ),
        ("URL_BAR", AccessKitBridge::URL_BAR_NODE_ID),
        ("EMERGENCY_STOP", AccessKitBridge::EMERGENCY_STOP_NODE_ID),
        ("HANDOFF_SWITCH", AccessKitBridge::HANDOFF_SWITCH_NODE_ID),
        ("NEW_TAB_BUTTON", AccessKitBridge::NEW_TAB_BUTTON_NODE_ID),
    ];

    for (width, height, expected_placement) in [
        (375_u32, 667_u32, ChromePlacement::BottomReachableBar),
        (768_u32, 1024_u32, ChromePlacement::TopAddressBar),
        (1280_u32, 800_u32, ChromePlacement::TopAddressBar),
    ] {
        for font_scale in [1.0_f32, 2.0_f32] {
            let mut host = WgpuEguiUiHost::default();
            let mut shell = HeadlessUiShell::new(
                ViewportSize::new(width, height, 1.0),
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                },
            );
            shell.attach_accessibility_adapter();
            let mut settings = shell.settings().clone();
            settings.font_scale = font_scale;
            shell.update_settings(settings);
            assert_eq!(shell.layout().chrome_placement, expected_placement);

            let mut result = super::ChromeRenderResult::default();
            for _ in 0..3 {
                let ppp = host.egui_ctx().pixels_per_point();
                let (mut out, res) = host.render_chrome_frame(
                    &mut shell,
                    desktop_raw_input(width as f32 / ppp, height as f32 / ppp),
                );
                out.textures_delta.clear();
                result = res;
            }

            let wf = width as f32;
            let hf = height as f32;
            for (name, node_id) in tracked {
                let bounds = result
                    .chrome_bounds
                    .get(&node_id)
                    .copied()
                    .unwrap_or_else(|| {
                        panic!("missing {name} bounds at {width}x{height} @ {font_scale}x")
                    });
                assert!(
                    bounds.width > 0.0 && bounds.height > 0.0,
                    "{name} must have positive bounds at {width}x{height} @ {font_scale}x: {bounds:?}"
                );
                assert!(
                    bounds.x >= -0.5 && bounds.x + bounds.width <= wf + 0.5,
                    "{name} overflowed horizontally at {width}x{height} @ {font_scale}x: x=[{:.1}, {:.1}] vs {wf}",
                    bounds.x,
                    bounds.x + bounds.width
                );
                assert!(
                    bounds.y >= -0.5 && bounds.y + bounds.height <= hf + 0.5,
                    "{name} overflowed vertically at {width}x{height} @ {font_scale}x: y=[{:.1}, {:.1}] vs {hf}",
                    bounds.y,
                    bounds.y + bounds.height
                );
            }

            let viewport = result
                .chrome_bounds
                .get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID)
                .copied()
                .expect("web viewport bounds should be recorded");
            let url_bounds = result.chrome_bounds[&AccessKitBridge::URL_BAR_NODE_ID];
            match expected_placement {
                ChromePlacement::BottomReachableBar => {
                    assert!(
                        url_bounds.y >= viewport.y + viewport.height - 1.0,
                        "BottomReachableBar URL_BAR ({url_bounds:?}) must sit below WEB_VIEWPORT ({viewport:?}) at {width}x{height} @ {font_scale}x"
                    );
                }
                ChromePlacement::TopAddressBar => {
                    assert!(
                        url_bounds.y + url_bounds.height <= viewport.y + 1.0,
                        "TopAddressBar URL_BAR ({url_bounds:?}) must sit above WEB_VIEWPORT ({viewport:?}) at {width}x{height} @ {font_scale}x"
                    );
                }
            }
        }
    }
}

#[test]
fn responsive_chrome_respects_safe_area_insets_on_top_and_bottom_bars() {
    use crate::accessibility::AccessKitBridge;
    use crate::layout::SafeAreaInsets;

    let insets = SafeAreaInsets {
        top: 44,
        bottom: 34,
        left: 16,
        right: 16,
    };

    // TopAddressBar with safe-area insets.
    let mut top_host = WgpuEguiUiHost::default();
    let mut top_shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    top_shell.attach_accessibility_adapter();
    top_shell.update_viewport(ViewportSize::new(1280, 800, 1.0), insets);
    let (mut top_out, top_res) =
        top_host.render_chrome_frame(&mut top_shell, desktop_raw_input(1280.0, 800.0));
    top_out.textures_delta.clear();
    let top_url = top_res.chrome_bounds[&AccessKitBridge::URL_BAR_NODE_ID];
    assert!(
        top_url.y >= 44.0,
        "TopAddressBar URL bar ({top_url:?}) must respect top safe area 44px"
    );
    let top_back = top_res.chrome_bounds[&AccessKitBridge::BACK_BUTTON_NODE_ID];
    assert!(
        top_back.x >= 16.0,
        "TopAddressBar back button ({top_back:?}) must respect left safe area 16px"
    );

    // BottomReachableBar with safe-area insets (2 frames so Panel::bottom settles height).
    let mut bot_host = WgpuEguiUiHost::default();
    let mut bot_shell = HeadlessUiShell::new(
        ViewportSize::new(375, 667, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    bot_shell.attach_accessibility_adapter();
    bot_shell.update_viewport(ViewportSize::new(375, 667, 1.0), insets);
    let mut bot_res = super::ChromeRenderResult::default();
    for _ in 0..2 {
        let (mut bot_out, res) =
            bot_host.render_chrome_frame(&mut bot_shell, desktop_raw_input(375.0, 667.0));
        bot_out.textures_delta.clear();
        bot_res = res;
    }
    let bot_stop = bot_res.chrome_bounds[&AccessKitBridge::EMERGENCY_STOP_NODE_ID];
    assert!(
        bot_stop.y + bot_stop.height <= 667.0 - 34.0 + 1.0,
        "BottomReachableBar Emergency Stop ({bot_stop:?}) must respect bottom safe area 34px"
    );
    assert!(
        bot_stop.x >= 16.0 && bot_stop.x + bot_stop.width <= 375.0 - 16.0 + 1.0,
        "BottomReachableBar Emergency Stop ({bot_stop:?}) must respect horizontal safe area 16px"
    );
}

#[test]
fn compact_phone_chrome_exposes_tab_drawer_toggle_new_tab_and_dismissible_overlay() {
    use crate::accessibility::AccessKitBridge;

    fn click_point(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        width: f32,
        height: f32,
        pos: egui::Pos2,
    ) -> super::ChromeRenderResult {
        let mut down = desktop_raw_input(width, height);
        down.events.push(egui::Event::PointerMoved(pos));
        down.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        let (mut down_out, _) = host.render_chrome_frame(shell, down);
        down_out.textures_delta.clear();

        let mut up = desktop_raw_input(width, height);
        up.events.push(egui::Event::PointerMoved(pos));
        up.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        let (mut up_out, res) = host.render_chrome_frame(shell, up);
        up_out.textures_delta.clear();
        res
    }

    let mut host = WgpuEguiUiHost::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(375, 667, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut tabs = InMemoryTabManager::new("compact-phone-session");
    let _ = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("initial tab should be created");
    shell.sync_tabs(&tabs.list_tabs());
    shell.attach_accessibility_adapter();
    assert!(!shell.layout().show_tab_sidebar);
    assert!(!shell.is_tab_drawer_open());

    // Run two frames so Panel::bottom settles its measured height before hit-testing.
    let (mut warm_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(375.0, 667.0));
    warm_out.textures_delta.clear();
    let (mut init_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(375.0, 667.0));
    init_out.textures_delta.clear();
    let new_tab_pos = find_text_center_in_shapes(&init_out.shapes, "+ New Tab")
        .expect("compact bottom bar must render + New Tab button");
    let more_pos = find_text_center_in_shapes(&init_out.shapes, "More")
        .expect("compact bottom bar must render More menu button");
    assert!(more_pos.x < 375.0 && more_pos.y < 667.0);
    let tabs_pos = find_text_center_in_shapes(&init_out.shapes, "Tabs (1)")
        .expect("compact bottom bar must render Tabs (1) toggle");

    // Click + New Tab -> queues BrowserControlCommand::NewTab on the shell.
    let _ = shell.drain_shell_commands();
    let _ = click_point(&mut host, &mut shell, 375.0, 667.0, new_tab_pos);
    let queued = shell.drain_shell_commands();
    assert!(
        queued.iter().any(|cmd| matches!(
            cmd,
            crate::input::ShellActionCommand::BrowserControl(
                crate::browsing::BrowserControlCommand::NewTab
            )
        )),
        "clicking + New Tab must queue BrowserControlCommand::NewTab, got {queued:?}"
    );

    // Click Tabs toggle -> opens dismissible tab drawer overlay.
    let _ = click_point(&mut host, &mut shell, 375.0, 667.0, tabs_pos);
    assert!(
        shell.is_tab_drawer_open(),
        "clicking Tabs toggle must open the compact tab drawer overlay"
    );

    let (mut open_out, open_res) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(375.0, 667.0));
    open_out.textures_delta.clear();
    let overlay_bounds = open_res
        .chrome_bounds
        .get(&AccessKitBridge::TAB_TREE_NODE_ID)
        .copied()
        .expect("open compact tab drawer overlay must record TAB_TREE_NODE_ID bounds");
    assert!(
        overlay_bounds.x >= 0.0 && overlay_bounds.x + overlay_bounds.width <= 375.0,
        "tab drawer overlay must fit within 375px width: {overlay_bounds:?}"
    );

    // Clicking outside the overlay dismisses it.
    let outside_pos = egui::pos2(360.0, 80.0);
    let _ = click_point(&mut host, &mut shell, 375.0, 667.0, outside_pos);
    assert!(
        !shell.is_tab_drawer_open(),
        "clicking outside the tab drawer overlay must dismiss it"
    );

    // Reopen and dismiss with Escape.
    shell.set_tab_drawer_open(true);
    let (mut reopen_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(375.0, 667.0));
    reopen_out.textures_delta.clear();
    let mut esc_input = desktop_raw_input(375.0, 667.0);
    esc_input.events.push(egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: Some(egui::Key::Escape),
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut esc_out, _) = host.render_chrome_frame(&mut shell, esc_input);
    esc_out.textures_delta.clear();
    assert!(
        !shell.is_tab_drawer_open(),
        "pressing Escape must dismiss the compact tab drawer overlay"
    );

    // Desktop with collapsed sidebar also exposes Tabs + New Tab in the top bar and restores sidebar.
    let mut desktop_host = WgpuEguiUiHost::default();
    let mut desktop_shell = sample_desktop_shell();
    desktop_shell.toggle_tab_sidebar_collapsed();
    assert!(desktop_shell.is_tab_sidebar_collapsed());
    let (mut desk_out, _) =
        desktop_host.render_chrome_frame(&mut desktop_shell, desktop_raw_input(1280.0, 800.0));
    desk_out.textures_delta.clear();
    let desk_tabs_pos = find_text_center_in_shapes(&desk_out.shapes, "Tabs (3)")
        .expect("collapsed desktop sidebar must expose Tabs toggle in top bar");
    assert!(
        find_text_center_in_shapes(&desk_out.shapes, "+ New Tab").is_some(),
        "collapsed desktop sidebar must expose + New Tab in top bar"
    );
    let _ = click_point(
        &mut desktop_host,
        &mut desktop_shell,
        1280.0,
        800.0,
        desk_tabs_pos,
    );
    assert!(
        !desktop_shell.is_tab_sidebar_collapsed(),
        "clicking Tabs toggle on desktop must expand the collapsed sidebar"
    );
}

#[test]
fn narrow_viewport_clamps_bottom_sheet_drawer_right_drawer_and_safety_modal() {
    use crate::accessibility::AccessKitBridge;
    use crate::safety_prompt::SafetyPromptModel;

    // 1. Phone bottom sheet drawer at 375x667 stays strictly inside 375x667.
    let mut phone_host = WgpuEguiUiHost::default();
    let mut phone_shell = HeadlessUiShell::new(
        ViewportSize::new(375, 667, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    phone_shell.attach_accessibility_adapter();
    phone_host.drawer_state_mut().settings_open = true;
    let (mut phone_out, phone_res) =
        phone_host.render_chrome_frame(&mut phone_shell, desktop_raw_input(375.0, 667.0));
    phone_out.textures_delta.clear();
    assert!(phone_res.right_drawer_visible);
    let sheet_bounds = phone_res.chrome_bounds[&AccessKitBridge::SETTINGS_PANEL_NODE_ID];
    assert!(
        sheet_bounds.x >= -0.5 && sheet_bounds.x + sheet_bounds.width <= 375.5,
        "phone bottom sheet must fit within 375px width: {sheet_bounds:?}"
    );
    assert!(
        sheet_bounds.y >= -0.5 && sheet_bounds.y + sheet_bounds.height <= 667.5,
        "phone bottom sheet must fit within 667px height: {sheet_bounds:?}"
    );

    // 2. Tablet right drawer at 768x1024 @ 2.0x zoom stays clamped within 768px with positive viewport.
    let mut tablet_host = WgpuEguiUiHost::default();
    let mut tablet_shell = HeadlessUiShell::new(
        ViewportSize::new(768, 1024, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    tablet_shell.attach_accessibility_adapter();
    let mut settings = tablet_shell.settings().clone();
    settings.font_scale = 2.0;
    tablet_shell.update_settings(settings);
    tablet_host.drawer_state_mut().settings_open = true;
    let mut tablet_res = super::ChromeRenderResult::default();
    for _ in 0..3 {
        let ppp = tablet_host.egui_ctx().pixels_per_point();
        let (mut out, res) = tablet_host.render_chrome_frame(
            &mut tablet_shell,
            desktop_raw_input(768.0 / ppp, 1024.0 / ppp),
        );
        out.textures_delta.clear();
        tablet_res = res;
    }
    let drawer_bounds = tablet_res.chrome_bounds[&AccessKitBridge::SETTINGS_PANEL_NODE_ID];
    let vp_bounds = tablet_res.chrome_bounds[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
    assert!(
        drawer_bounds.x >= 0.0 && drawer_bounds.x + drawer_bounds.width <= 768.5,
        "tablet right drawer must fit within 768px at 200% zoom: {drawer_bounds:?}"
    );
    assert!(
        vp_bounds.width > 100.0,
        "tablet viewport must keep usable width alongside clamped sidebar and drawer: {vp_bounds:?}"
    );

    // 3. SafetyPromptModel at 375x667 (1.0x and 2.0x) never clips its modal, input, or actions.
    for font_scale in [1.0_f32, 2.0_f32] {
        let mut modal_host = WgpuEguiUiHost::default();
        let mut modal_shell = HeadlessUiShell::new(
            ViewportSize::new(375, 667, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        modal_shell.attach_accessibility_adapter();
        let mut s = modal_shell.settings().clone();
        s.font_scale = font_scale;
        modal_shell.update_settings(s);
        let prompt = SafetyPromptModel::from_taint_decision(
            &browser_core::TaintDecision::RequireHumanApproval {
                reason: "Untrusted web content attempted a privileged form submission".to_owned(),
            },
            "web_dom",
        )
        .expect("taint prompt should construct");
        modal_shell.open_safety_prompt(prompt);

        let mut modal_res = super::ChromeRenderResult::default();
        for _ in 0..3 {
            let ppp = modal_host.egui_ctx().pixels_per_point();
            let (mut out, res) = modal_host.render_chrome_frame(
                &mut modal_shell,
                desktop_raw_input(375.0 / ppp, 667.0 / ppp),
            );
            out.textures_delta.clear();
            modal_res = res;
        }
        assert!(modal_res.safety_prompt_visible);
        let modal_bounds = modal_res.chrome_bounds[&AccessKitBridge::SAFETY_PROMPT_NODE_ID];
        let msg_bounds =
            modal_res.chrome_bounds[&AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID];
        assert!(
            modal_bounds.x >= -0.5 && modal_bounds.x + modal_bounds.width <= 375.5,
            "safety modal clipped horizontally at 375x667 @ {font_scale}x: {modal_bounds:?}"
        );
        assert!(
            msg_bounds.x >= -0.5 && msg_bounds.x + msg_bounds.width <= 375.5,
            "safety modal message input clipped at 375x667 @ {font_scale}x: {msg_bounds:?}"
        );
        for action_idx in 0..2 {
            let btn_bounds =
                modal_res.chrome_bounds[&AccessKitBridge::safety_prompt_action_node_id(action_idx)];
            assert!(
                btn_bounds.x >= -0.5 && btn_bounds.x + btn_bounds.width <= 375.5,
                "safety modal action[{action_idx}] clipped at 375x667 @ {font_scale}x: {btn_bounds:?}"
            );
        }
    }
}

#[test]
fn wgpu_host_mixed_dpi_pre_resize_pixels_preserve_logical_viewport_and_request_scaled_size() {
    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(ViewportSize::new(1280, 800, 1.0))
        .expect("attach should succeed");
    let _ = host.drain_events();

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    // 1.0x -> 2.0x: winit reports pre-resize physical pixels (1280x800) when ScaleFactorChanged fires.
    let (planned_2x, req_w_2x, req_h_2x) = host.plan_scale_factor_transition(1280, 800, 2.0);
    assert_eq!(planned_2x, ViewportSize::new(1280, 800, 2.0));
    assert_eq!((req_w_2x, req_h_2x), (2560, 1600));

    let mut observed_2x = None;
    let updated_2x = host.handle_scale_factor_changed(1280, 800, 2.0, |viewport| {
        observed_2x = Some(viewport);
        shell.update_viewport(viewport, crate::layout::SafeAreaInsets::default());
    });
    assert_eq!(updated_2x, ViewportSize::new(1280, 800, 2.0));
    assert_eq!(observed_2x, Some(ViewportSize::new(1280, 800, 2.0)));
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 800, 2.0),
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    assert_eq!(shell.layout().viewport, ViewportSize::new(1280, 800, 2.0));

    // 2.0x -> 1.0x: winit reports pre-resize physical pixels (2560x1600) when ScaleFactorChanged fires.
    let (planned_1x, req_w_1x, req_h_1x) = host.plan_scale_factor_transition(2560, 1600, 1.0);
    assert_eq!(planned_1x, ViewportSize::new(1280, 800, 1.0));
    assert_eq!((req_w_1x, req_h_1x), (1280, 800));

    let mut observed_1x = None;
    let updated_1x = host.handle_scale_factor_changed(2560, 1600, 1.0, |viewport| {
        observed_1x = Some(viewport);
        shell.update_viewport(viewport, crate::layout::SafeAreaInsets::default());
    });
    assert_eq!(updated_1x, ViewportSize::new(1280, 800, 1.0));
    assert_eq!(observed_1x, Some(ViewportSize::new(1280, 800, 1.0)));
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 800, 1.0),
            scale_factor: 1.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    assert_eq!(shell.layout().viewport, ViewportSize::new(1280, 800, 1.0));
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn desktop_window_attributes_enforce_320x240_logical_minimum_bounds() {
    let expected_min = winit::dpi::Size::Logical(winit::dpi::LogicalSize::new(320.0, 240.0));

    let standard = super::runner::build_desktop_window_attributes(
        "Rust Browser",
        ViewportSize::new(1280, 800, 1.0),
    );
    assert_eq!(standard.title, "Rust Browser");
    assert!(!standard.visible);
    assert_eq!(standard.min_inner_size, Some(expected_min));
    assert_eq!(
        standard.inner_size,
        Some(winit::dpi::Size::Logical(winit::dpi::LogicalSize::new(
            1280.0, 800.0
        )))
    );

    let clamped =
        super::runner::build_desktop_window_attributes("Compact", ViewportSize::new(160, 120, 1.0));
    assert_eq!(clamped.min_inner_size, Some(expected_min));
    assert_eq!(clamped.inner_size, Some(expected_min));
}

#[test]
fn format_egui_shortcut_combo_formats_macos_bracket_navigation_keys() {
    let cmd_mods = egui::Modifiers {
        mac_cmd: true,
        command: true,
        ..Default::default()
    };
    assert_eq!(
        super::keyboard::format_egui_shortcut_combo(egui::Key::OpenBracket, cmd_mods),
        Some("Cmd+[".to_owned())
    );
    assert_eq!(
        super::keyboard::format_egui_shortcut_combo(egui::Key::CloseBracket, cmd_mods),
        Some("Cmd+]".to_owned())
    );

    let map = crate::ShortcutMap::default();
    let back_combo = super::keyboard::format_egui_shortcut_combo(egui::Key::OpenBracket, cmd_mods)
        .expect("OpenBracket must format");
    let fwd_combo = super::keyboard::format_egui_shortcut_combo(egui::Key::CloseBracket, cmd_mods)
        .expect("CloseBracket must format");
    assert_eq!(
        map.resolve_combo(&back_combo),
        Some(crate::ShortcutAction::NavigateBack)
    );
    assert_eq!(
        map.resolve_combo(&fwd_combo),
        Some(crate::ShortcutAction::NavigateForward)
    );
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn dispatch_first_frame_presented_once_ignores_skipped_frames_and_fires_once() {
    use super::{DesktopLoopCallbackEvent, WgpuHostProxy};

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let proxy = WgpuHostProxy::recording();
    let mut first_frame_presented = false;
    let mut presented_events = 0usize;

    // Skipped frames (e.g. Timeout, Occluded, Outdated, Lost) must not emit FirstFramePresented.
    assert!(!super::dispatch_first_frame_presented_once(
        &mut shell,
        false,
        &mut first_frame_presented,
        &proxy,
        |_, event, _| {
            if matches!(event, DesktopLoopCallbackEvent::FirstFramePresented) {
                presented_events += 1;
            }
        },
    ));
    assert!(!first_frame_presented);
    assert_eq!(presented_events, 0);

    // First real presentation emits FirstFramePresented exactly once.
    assert!(super::dispatch_first_frame_presented_once(
        &mut shell,
        true,
        &mut first_frame_presented,
        &proxy,
        |_, event, _| {
            if matches!(event, DesktopLoopCallbackEvent::FirstFramePresented) {
                presented_events += 1;
            }
        },
    ));
    assert!(first_frame_presented);
    assert_eq!(presented_events, 1);

    // Subsequent presented frames or surface re-attachments remain no-ops.
    assert!(!super::dispatch_first_frame_presented_once(
        &mut shell,
        true,
        &mut first_frame_presented,
        &proxy,
        |_, event, _| {
            if matches!(event, DesktopLoopCallbackEvent::FirstFramePresented) {
                presented_events += 1;
            }
        },
    ));
    assert_eq!(presented_events, 1);
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[test]
fn dispatch_surface_initialized_events_requests_redraw_even_without_os_theme() {
    use super::{DesktopLoopCallbackEvent, WgpuHostProxy};

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let proxy = WgpuHostProxy::recording();

    // When OS theme detection returns None, redraw must still be requested.
    shell.set_system_prefers_dark(None);
    let mut theme_events = Vec::new();
    let mut redraw_requests = 0usize;
    super::dispatch_surface_initialized_events(
        &mut shell,
        &proxy,
        |_, event, _| {
            if let DesktopLoopCallbackEvent::ThemeChanged { prefers_dark } = event {
                theme_events.push(prefers_dark);
            }
        },
        || redraw_requests += 1,
    );
    assert!(theme_events.is_empty());
    assert_eq!(redraw_requests, 1);

    // When OS theme detection returns Some(true), both ThemeChanged and redraw fire.
    shell.set_system_prefers_dark(Some(true));
    super::dispatch_surface_initialized_events(
        &mut shell,
        &proxy,
        |_, event, _| {
            if let DesktopLoopCallbackEvent::ThemeChanged { prefers_dark } = event {
                theme_events.push(prefers_dark);
            }
        },
        || redraw_requests += 1,
    );
    assert_eq!(theme_events, vec![true]);
    assert_eq!(redraw_requests, 2);
}

#[test]
fn desktop_status_bar_renders_high_contrast_error_pill_and_dismisses_without_stealing_focus() {
    use crate::accessibility::{
        AccessibleRole, AnnouncementSeverity, ChromeFocusTarget, LivePoliteness,
    };
    use crate::wgpu_host::theme::{ChromePalette, wcag_contrast_ratio};

    assert_eq!(AnnouncementSeverity::default(), AnnouncementSeverity::Info);

    fn find_text_shape_rect_and_color(
        shapes: &[egui::epaint::ClippedShape],
        label: &str,
    ) -> Option<(egui::Rect, egui::Color32)> {
        fn walk(shape: &egui::epaint::Shape, label: &str) -> Option<(egui::Rect, egui::Color32)> {
            match shape {
                egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    let color = text.galley.job.sections.first().map_or(
                        text.override_text_color
                            .unwrap_or(egui::Color32::TRANSPARENT),
                        |s| s.format.color,
                    );
                    Some((rect, color))
                }
                egui::epaint::Shape::Vec(children) => {
                    children.iter().find_map(|child| walk(child, label))
                }
                _ => None,
            }
        }
        shapes
            .iter()
            .find_map(|clipped| walk(&clipped.shape, label))
    }

    let error_copy =
        "Navigation blocked by security policy. Check the address and try a public HTTPS URL.";

    // Verify error pill renders with WCAG 2.2 AA contrast across all four ChromePalette themes.
    for (is_dark, high_contrast) in [(false, false), (true, false), (false, true), (true, true)] {
        let palette = ChromePalette::resolve(is_dark, high_contrast);
        assert!(
            wcag_contrast_ratio(palette.error_text, palette.window_bg) >= 4.5,
            "error pill text must satisfy WCAG 2.2 AA 4.5:1 on pill fill"
        );
        assert!(
            wcag_contrast_ratio(palette.error_text, palette.surface_container_low) >= 3.0,
            "error pill border must satisfy WCAG 2.2 AA 3.0:1 on status bar fill"
        );

        let mut shell = sample_desktop_shell();
        shell.set_system_prefers_dark(Some(is_dark));
        shell.settings_mut().high_contrast_mode = high_contrast;
        shell.announce_error_status(error_copy);

        let mut host = WgpuEguiUiHost::default();
        let (mut out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1600.0, 900.0));
        let (_, msg_color) = find_text_shape_rect_and_color(&out.shapes, error_copy)
            .expect("error pill message must be rendered in status bar");
        assert_eq!(msg_color, palette.error_text);

        let (_, dismiss_color) = find_text_shape_rect_and_color(&out.shapes, "Dismiss")
            .expect("Dismiss button must be rendered inside error pill");
        assert_eq!(dismiss_color, palette.error_text);
        out.textures_delta.clear();
    }

    // Verify assertive metadata, focus preservation, and clicking Dismiss clears the error pill.
    let mut shell = sample_desktop_shell();
    shell.set_focus(ChromeFocusTarget::UrlBar);
    let focus_rev_before = shell.focus_revision();
    let seq_before = shell.announcement_sequence();

    shell.announce_error_status(error_copy);
    assert_eq!(shell.announcement_sequence(), seq_before + 1);
    assert_eq!(shell.latest_announcement().role, AccessibleRole::Alert);
    assert_eq!(
        shell.latest_announcement().politeness,
        LivePoliteness::Assertive
    );
    assert_eq!(
        shell.latest_announcement().severity,
        AnnouncementSeverity::Error
    );
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
    assert_eq!(shell.focus_revision(), focus_rev_before);

    let mut host = WgpuEguiUiHost::default();
    let _ = click_top_bar_button(&mut host, &mut shell, "Dismiss");

    assert_eq!(
        shell.latest_announcement().severity,
        AnnouncementSeverity::Info
    );
    assert_eq!(
        shell.latest_announcement().politeness,
        LivePoliteness::Polite
    );
    assert_eq!(shell.latest_announcement().role, AccessibleRole::Status);
    assert!(shell.latest_announcement().message.is_empty());
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::UrlBar,
        "dismissing status bar error pill must not steal keyboard focus"
    );
    assert_eq!(shell.focus_revision(), focus_rev_before);

    // Subsequent frame omits the dismissed error text and Dismiss button.
    let (mut after_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1600.0, 900.0));
    assert!(find_text_center_in_shapes(&after_out.shapes, error_copy).is_none());
    assert!(find_text_center_in_shapes(&after_out.shapes, "Dismiss").is_none());
    after_out.textures_delta.clear();
}

fn click_point_in_viewport(
    host: &mut WgpuEguiUiHost,
    shell: &mut HeadlessUiShell,
    width: f32,
    height: f32,
    pos: egui::Pos2,
) -> super::ChromeRenderResult {
    let mut down = desktop_raw_input(width, height);
    down.events.push(egui::Event::PointerMoved(pos));
    down.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut down_out, _) = host.render_chrome_frame(shell, down);
    down_out.textures_delta.clear();

    let mut up = desktop_raw_input(width, height);
    up.events.push(egui::Event::PointerMoved(pos));
    up.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (mut up_out, res) = host.render_chrome_frame(shell, up);
    up_out.textures_delta.clear();
    res
}

#[test]
fn waiting_for_human_banner_renders_recovery_buttons_at_100_and_200_zoom_and_emits_actions() {
    use crate::safety_prompt::SafetyPromptActionKind;
    use browser_core::HandoffReason;

    for font_scale in [1.0_f32, 2.0_f32] {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, 1.0),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            },
        );
        shell.settings_mut().font_scale = font_scale;
        // Modal is dismissed so the user relies on the paused banner recovery buttons.
        assert!(shell.active_safety_prompt().is_none());

        let mut host = WgpuEguiUiHost::default();
        // Warmup frames let `ctx.set_zoom_factor(font_scale)` and stacked top panels settle.
        for _ in 0..3 {
            let ppp = host.egui_ctx().pixels_per_point();
            let (mut warmup_out, _) =
                host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0 / ppp, 800.0 / ppp));
            warmup_out.textures_delta.clear();
        }

        let ppp = host.egui_ctx().pixels_per_point();
        let logical_w = 1280.0 / ppp;
        let logical_h = 800.0 / ppp;
        let (mut out, res) =
            host.render_chrome_frame(&mut shell, desktop_raw_input(logical_w, logical_h));
        out.textures_delta.clear();
        assert!(
            res.active_mode_banner_visible,
            "WaitingForHuman banner must be visible at font_scale={font_scale}"
        );

        for label in ["Review Prompt", "Take Manual Control", "Resume Agent"] {
            let center = find_text_center_in_shapes(&out.shapes, label).unwrap_or_else(|| {
                panic!("missing '{label}' button in paused banner at font_scale={font_scale}")
            });
            assert!(
                center.x >= 0.0 && center.x <= logical_w,
                "banner button '{label}' clipped horizontally at font_scale={font_scale}: center={center:?}, max_x={logical_w}"
            );
        }

        let review_pos = find_text_center_in_shapes(&out.shapes, "Review Prompt").unwrap();
        let take_manual_pos =
            find_text_center_in_shapes(&out.shapes, "Take Manual Control").unwrap();
        let resume_pos = find_text_center_in_shapes(&out.shapes, "Resume Agent").unwrap();

        let review_res =
            click_point_in_viewport(&mut host, &mut shell, logical_w, logical_h, review_pos);
        assert!(
            review_res
                .actions
                .contains(&ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui
                )),
            "clicking Review Prompt at font_scale={font_scale} must emit RequestControlMode(HumanGui), got {:?}",
            review_res.actions
        );

        let take_manual_res =
            click_point_in_viewport(&mut host, &mut shell, logical_w, logical_h, take_manual_pos);
        assert!(
            take_manual_res
                .actions
                .contains(&ChromeRenderAction::ResolveSafetyPrompt {
                    action: SafetyPromptActionKind::TakeManualControl,
                    pre_auth: None,
                }),
            "clicking Take Manual Control at font_scale={font_scale} must emit ResolveSafetyPrompt(TakeManualControl), got {:?}",
            take_manual_res.actions
        );

        let resume_res =
            click_point_in_viewport(&mut host, &mut shell, logical_w, logical_h, resume_pos);
        assert!(
            resume_res
                .actions
                .contains(&ChromeRenderAction::ResolveSafetyPrompt {
                    action: SafetyPromptActionKind::ResumeAgent,
                    pre_auth: None,
                }),
            "clicking Resume Agent at font_scale={font_scale} must emit ResolveSafetyPrompt(ResumeAgent), got {:?}",
            resume_res.actions
        );
    }
}

#[test]
fn tab_tree_parent_chevron_toggles_expansion_and_docked_sidebar_collapses_and_reopens() {
    let mut tabs = InMemoryTabManager::new("wave34c-tab-tree");
    let root = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let _child = tabs
        .create_child_tab(root, "https://doc.rust-lang.org/book/")
        .expect("child tab");
    let _leaf = tabs.create_tab("https://crates.io").expect("leaf tab");

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.tab_tree().visible_nodes().len(), 3);

    // 1. Expanded parent tab renders "v" chevron; clicking emits ToggleTabExpanded { expanded: false }.
    let mut host = WgpuEguiUiHost::default();
    let (mut out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    let collapse_chevron_pos = find_text_center_in_shapes(&out.shapes, "v")
        .expect("expanded parent tab must render 'v' chevron button");
    out.textures_delta.clear();

    let collapse_res =
        click_point_in_viewport(&mut host, &mut shell, 1280.0, 800.0, collapse_chevron_pos);
    assert!(
        collapse_res
            .actions
            .contains(&ChromeRenderAction::ToggleTabExpanded {
                tab_id: root,
                expanded: false,
            }),
        "clicking 'v' chevron must emit ToggleTabExpanded(false), got {:?}",
        collapse_res.actions
    );

    // 2. Apply collapse to tab manager & resync -> child hidden and chevron switches to ">".
    tabs.set_tab_expanded(root, false)
        .expect("collapse parent tab");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.tab_tree().visible_nodes().len(), 2);

    let (mut collapsed_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    collapsed_out.textures_delta.clear();
    let expand_chevron_pos = collapsed_out
        .shapes
        .iter()
        .find_map(|clipped| match &clipped.shape {
            egui::Shape::Text(text) if text.galley.text().trim() == ">" => {
                let rect = text.visual_bounding_rect();
                (rect.center().y > 60.0).then_some(rect.center())
            }
            _ => None,
        })
        .expect("collapsed parent tab must render '>' chevron button inside Tab Tree");

    let expand_res =
        click_point_in_viewport(&mut host, &mut shell, 1280.0, 800.0, expand_chevron_pos);
    assert!(
        expand_res
            .actions
            .contains(&ChromeRenderAction::ToggleTabExpanded {
                tab_id: root,
                expanded: true,
            }),
        "clicking '>' chevron must emit ToggleTabExpanded(true), got {:?}",
        expand_res.actions
    );

    // 3. Docked Tab Tree sidebar header collapse button collapses sidebar and reveals Tabs (3).
    assert!(!shell.is_tab_sidebar_collapsed());
    let (mut open_out, _) = host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    let collapse_sidebar_pos = find_text_center_in_shapes(&open_out.shapes, "«")
        .expect("docked Tab Tree sidebar header must render collapse button");
    open_out.textures_delta.clear();

    let _ = click_point_in_viewport(&mut host, &mut shell, 1280.0, 800.0, collapse_sidebar_pos);
    assert!(
        shell.is_tab_sidebar_collapsed(),
        "clicking docked sidebar collapse button must collapse the sidebar"
    );

    // 4. Reopen sidebar via the top-bar Tabs (3) button.
    let (mut collapsed_bar_out, _) =
        host.render_chrome_frame(&mut shell, desktop_raw_input(1280.0, 800.0));
    let reopen_pos = find_text_center_in_shapes(&collapsed_bar_out.shapes, "Tabs (3)")
        .expect("collapsing sidebar must reveal Tabs (3) button in top nav");
    collapsed_bar_out.textures_delta.clear();

    let _ = click_point_in_viewport(&mut host, &mut shell, 1280.0, 800.0, reopen_pos);
    assert!(
        !shell.is_tab_sidebar_collapsed(),
        "clicking Tabs (3) must reopen the docked Tab Tree sidebar"
    );
}
