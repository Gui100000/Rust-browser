use browser_core::{ExecutionMode, ViewportSize};

use super::*;
use crate::layout::Rect;

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn host_bridge_state_is_send_and_sync() {
    assert_send_sync::<HostBridgeState>();
    assert_send_sync::<GraphicsStackProfile>();
    assert_send_sync::<SurfaceAttachmentState>();
    assert_send_sync::<DirtyRect>();
    assert_send_sync::<TextureHandleId>();
    assert_send_sync::<UiHostCommand>();
    assert_send_sync::<UiHostEvent>();
    assert_send_sync::<UiHostError>();
}

#[test]
fn graphics_stack_profile_metadata_matches_architecture() {
    assert!(!GraphicsStackProfile::HeadlessCpu.uses_wgpu());
    assert!(!GraphicsStackProfile::HeadlessCpu.requires_main_thread_event_loop());

    assert!(GraphicsStackProfile::UnifiedWgpu30Egui.uses_wgpu());
    assert!(GraphicsStackProfile::UnifiedWgpu30Egui.requires_main_thread_event_loop());

    assert!(!GraphicsStackProfile::MobileNativeHost.uses_wgpu());
    assert!(GraphicsStackProfile::MobileNativeHost.requires_main_thread_event_loop());
}

#[test]
fn repeated_headless_gui_hot_swap_cycles_reuse_single_event_loop() {
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
    let desktop = ViewportSize::new(1440, 900, 2.0);
    let compact = ViewportSize::new(390, 844, 3.0);

    for cycle in 1..=5_u64 {
        let vp = if cycle % 2 == 1 { desktop } else { compact };

        // Headless -> Gui
        assert!(
            bridge
                .request_mode_transition(ExecutionMode::Gui, vp)
                .unwrap()
        );
        // Redundant Gui transition request while still Detached is allowed only once attached.
        for cmd in bridge.drain_commands() {
            if let Some(event) = host.apply_command(cmd).unwrap() {
                bridge.apply_event(event);
            }
        }
        assert!(host.attachment_state().is_attached());
        assert_eq!(host.attachment_state().viewport(), Some(vp));
        assert_eq!(
            host.attachment_state().stack(),
            Some(GraphicsStackProfile::UnifiedWgpu30Egui)
        );
        assert_eq!(bridge.headless_to_gui_transitions(), cycle);

        // Already in Gui: request_mode_transition returns Ok(false).
        assert!(
            !bridge
                .request_mode_transition(ExecutionMode::Gui, vp)
                .unwrap()
        );

        // Present a zero-copy GPU texture frame.
        let update = FrameSurfaceUpdate::gpu_texture(
            vp,
            TextureHandleId::new(100 + cycle),
            vec![DirtyRect::new(0, 0, vp.width, vp.height)],
            Some(cycle),
        );
        host.present_frame(&update).unwrap();
        assert_eq!(host.presented_frames(), cycle);
        assert_eq!(host.last_frame_sequence(), Some(cycle));

        // Gui -> Headless
        assert!(
            bridge
                .request_mode_transition(ExecutionMode::Headless, vp)
                .unwrap()
        );
        for cmd in bridge.drain_commands() {
            if let Some(event) = host.apply_command(cmd).unwrap() {
                bridge.apply_event(event);
            }
        }
        assert!(host.attachment_state().is_detached());
        assert_eq!(bridge.gui_to_headless_transitions(), cycle);
        assert_eq!(host.event_loop_generation(), 1);
    }

    assert_eq!(host.attach_count(), 5);
    assert_eq!(host.detach_count(), 5);
    assert_eq!(bridge.total_mode_transitions(), 10);
    assert_eq!(host.event_loop_generation(), 1);
}

#[test]
fn host_bridge_command_queue_is_strictly_bounded() {
    let mut bridge = HostBridgeState::with_command_capacity(GraphicsStackProfile::HeadlessCpu, 3);
    assert_eq!(bridge.max_pending_commands(), 3);

    bridge
        .enqueue_command(UiHostCommand::RequestRedraw)
        .unwrap();
    bridge
        .enqueue_command(UiHostCommand::RequestRedraw)
        .unwrap();
    bridge
        .enqueue_command(UiHostCommand::RequestRedraw)
        .unwrap();
    assert_eq!(bridge.pending_command_len(), 3);

    let err = bridge
        .enqueue_command(UiHostCommand::RequestRedraw)
        .unwrap_err();
    assert_eq!(err, UiHostError::CommandQueueFull { capacity: 3 });

    let drained = bridge.drain_commands();
    assert_eq!(drained.len(), 3);
    assert_eq!(bridge.pending_command_len(), 0);

    // Zero capacity is clamped to at least 1.
    let zero_cap = HostBridgeState::with_command_capacity(GraphicsStackProfile::HeadlessCpu, 0);
    assert_eq!(zero_cap.max_pending_commands(), 1);
}

#[test]
fn shutdown_prevents_further_commands_and_frame_presentation() {
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::HeadlessCpu);
    let mut host = HeadlessStubUiHost::new();
    let viewport = ViewportSize::new(800, 600, 1.0);

    let attach_event = host.attach_surface(viewport).unwrap();
    bridge.apply_event(attach_event);

    bridge.enqueue_command(UiHostCommand::Shutdown).unwrap();
    assert!(bridge.is_shut_down());
    assert_eq!(
        bridge.enqueue_command(UiHostCommand::RequestRedraw),
        Err(UiHostError::HostShutDown)
    );

    for cmd in bridge.drain_commands() {
        if let Some(event) = host.apply_command(cmd).unwrap() {
            bridge.apply_event(event);
        }
    }
    assert!(host.is_shut_down());
    assert!(host.attachment_state().is_detached());
    assert_eq!(bridge.gui_to_headless_transitions(), 1);

    let frame = FrameSurfaceUpdate::gpu_texture(viewport, TextureHandleId::new(1), vec![], None);
    assert_eq!(host.present_frame(&frame), Err(UiHostError::HostShutDown));
    assert_eq!(
        host.attach_surface(viewport),
        Err(UiHostError::HostShutDown)
    );
}

#[test]
fn frame_surface_update_validates_cpu_rgba_and_bounds_debug_output() {
    let mut host = HeadlessStubUiHost::new();
    let viewport = ViewportSize::new(64, 64, 1.0);

    // Presenting while detached fails cleanly.
    let valid_pixels = vec![0xAA_u8; 64 * 64 * 4];
    let update = FrameSurfaceUpdate::cpu_rgba(
        viewport,
        64,
        64,
        &valid_pixels,
        vec![DirtyRect::new(0, 0, 32, 32)],
        Some(7),
    );
    assert_eq!(
        host.present_frame(&update),
        Err(UiHostError::SurfaceDetached)
    );

    // Attach and present valid CPU RGBA buffer.
    host.attach_surface(viewport).unwrap();
    host.present_frame(&update).unwrap();
    assert_eq!(host.presented_frames(), 1);
    assert_eq!(host.last_frame_sequence(), Some(7));

    // Bounded Debug must report byte_len without dumping raw pixel bytes (0xAA = 170).
    let debug_str = format!("{update:?}");
    assert!(debug_str.contains("byte_len: 16384"));
    assert!(!debug_str.contains("170, 170, 170"));

    // Invalid CPU RGBA buffer length is rejected.
    let short_pixels = vec![0_u8; 16];
    let invalid = FrameSurfaceUpdate::cpu_rgba(viewport, 64, 64, &short_pixels, vec![], None);
    assert_eq!(
        host.present_frame(&invalid),
        Err(UiHostError::InvalidFramePayloadLength {
            expected: 16384,
            actual: 16,
        })
    );

    // Many dirty rects are truncated in Debug output.
    let many_rects: Vec<DirtyRect> = (0..20).map(|i| DirtyRect::new(i, 0, 1, 1)).collect();
    let many_update =
        FrameSurfaceUpdate::gpu_texture(viewport, TextureHandleId::new(9), many_rects, None);
    let many_debug = format!("{many_update:?}");
    assert!(many_debug.contains("dirty_rects_count: 20"));
}

#[test]
fn dirty_rect_clamps_to_viewport_and_converts_with_layout_rect() {
    let vp = ViewportSize::new(800, 600, 1.0);
    let overflow = DirtyRect::new(750, 580, 200, 100);
    assert_eq!(
        overflow.clamped_to_viewport(vp),
        DirtyRect::new(750, 580, 50, 20)
    );

    let outside = DirtyRect::new(1000, 700, 50, 50);
    let clamped_outside = outside.clamped_to_viewport(vp);
    assert!(clamped_outside.is_empty());

    let layout_rect = Rect::new(10, 20, 300, 400);
    assert_eq!(DirtyRect::from_rect(layout_rect).to_rect(), layout_rect);
}

#[test]
fn scale_factor_and_window_close_events_update_bridge_state() {
    let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
    let viewport = ViewportSize::new(1280, 720, 1.0);

    let attached = host.attach_surface(viewport).unwrap();
    bridge.apply_event(attached);

    // Viewport update with scale change emits ScaleFactorChanged.
    let event = host
        .apply_command(UiHostCommand::UpdateViewport {
            viewport: ViewportSize::new(1280, 720, 2.0),
        })
        .unwrap()
        .expect("scale factor change should emit event");
    assert_eq!(event, UiHostEvent::ScaleFactorChanged { scale_factor: 2.0 });
    bridge.apply_event(event);

    assert_eq!(
        bridge.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 720, 2.0),
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );

    bridge.apply_event(UiHostEvent::RedrawRequested);
    assert_eq!(bridge.redraw_requests_received(), 1);

    bridge.apply_event(UiHostEvent::WindowCloseRequested);
    assert!(bridge.window_close_requested());

    // Non-finite scale factor is sanitized to 1.0.
    bridge.apply_event(UiHostEvent::ScaleFactorChanged {
        scale_factor: f32::NAN,
    });
    assert_eq!(
        bridge.attachment_state().viewport().map(|v| v.scale_factor),
        Some(1.0)
    );
}
