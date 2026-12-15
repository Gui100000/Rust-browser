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
}

impl SharedRecordingSink {
    fn len(&self) -> usize {
        self.updates.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn snapshot(&self) -> Vec<accesskit::TreeUpdate> {
        self.updates.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AccessKitForwardingSink for SharedRecordingSink {
    fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
        if let Ok(mut guard) = self.updates.lock() {
            guard.push(update);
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
        ViewportSize::new(1280, 800, 1.0),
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
