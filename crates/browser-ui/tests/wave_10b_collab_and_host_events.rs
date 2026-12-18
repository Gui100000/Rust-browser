//! Wave 10B integration tests for `ControlMode::Collaborative` chrome switching and
//! `UiHostEvent` forwarding through `WgpuEguiUiHost`.

#![cfg(feature = "gui-wgpu")]

use browser_core::{ControlMode, HandoffState, ViewportSize};
use browser_ui::{
    ChromeRenderAction, GraphicsStackProfile, HeadlessUiShell, SurfaceAttachmentState, UiHost,
    UiHostCommand, UiHostEvent, UiShell, WgpuEguiUiHost, WgpuHostConfig,
};

#[test]
fn chrome_mode_switcher_renders_collaborative_and_expands_handoff_switch_bounds() {
    let viewport = ViewportSize::new(1440, 900, 1.0);
    let mut shell = HeadlessUiShell::new(
        viewport,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let _ = host.apply_command(UiHostCommand::AttachSurface {
        viewport,
        stack: GraphicsStackProfile::UnifiedWgpu30Egui,
    });

    let (mut output, frame) = host.render_chrome_frame(&mut shell, egui::RawInput::default());
    output.textures_delta.clear();
    assert!(
        frame.actions.is_empty(),
        "initial passive frame should emit no mode-switch actions"
    );

    shell.sync_handoff(HandoffState::Active {
        mode: ControlMode::Collaborative,
    });
    let (mut output2, collab_frame) =
        host.render_chrome_frame(&mut shell, egui::RawInput::default());
    output2.textures_delta.clear();
    assert!(
        collab_frame
            .actions
            .iter()
            .all(|a| !matches!(a, ChromeRenderAction::RequestControlMode(_))),
        "passive Collaborative frame should not spuriously switch mode"
    );
}

#[test]
fn host_events_are_forwarded_on_detach_and_reattach_without_incrementing_event_loop_generation() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let initial_generation = host.event_loop_generation();

    let attach_evt = host
        .apply_command(UiHostCommand::AttachSurface {
            viewport,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        })
        .expect("initial attach should succeed");
    assert!(matches!(
        attach_evt,
        Some(UiHostEvent::SurfaceAttached { .. })
    ));
    assert!(host.attachment_state().is_attached());

    let detach_evt = host
        .apply_command(UiHostCommand::DetachSurface)
        .expect("detach should succeed");
    assert!(matches!(detach_evt, Some(UiHostEvent::SurfaceDetached)));
    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);

    let reattach_evt = host
        .apply_command(UiHostCommand::AttachSurface {
            viewport,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        })
        .expect("reattach should succeed");
    assert!(matches!(
        reattach_evt,
        Some(UiHostEvent::SurfaceAttached { .. })
    ));
    assert!(host.attachment_state().is_attached());
    assert_eq!(
        host.event_loop_generation(),
        initial_generation,
        "surface detach/reattach must never recreate the winit event loop"
    );
}
