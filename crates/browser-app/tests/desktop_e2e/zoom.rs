//! End-to-end desktop viewport zoom parity assertions for `desktop_e2e_harness`.

use browser_core::{ExecutionMode, ViewportSize};
use browser_ui::{InputEvent, InputOutcome, UiCommand};

use super::http_fixture_server::LocalHttpFixtureServer;
use super::loopback_desktop_app;

/// Verifies portable (`--no-default-features` and `gui-wgpu`) keyboard zoom shortcuts,
/// clamping to `[0.5, 4.0]`, non-finite rejection, shell mirroring, and AccessKit viewport
/// node bounds scaling via `sync_viewport_accessibility()`.
pub fn verify_portable_desktop_viewport_zoom() {
    let server = LocalHttpFixtureServer::start();
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = loopback_desktop_app(ExecutionMode::Gui, viewport);
    app.navigate_active_tab(server.url("/articles"))
        .expect("load /articles fixture");
    app.sync_viewport_accessibility();

    let baseline_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| {
            sub.nodes.values().find_map(|n| {
                n.window_bounds
                    .filter(|b| b.width > 10.0 && b.height > 10.0)
                    .map(|b| (n.id, b))
            })
        })
        .expect("mounted viewport accessibility subtree must contain a non-empty node");

    assert!((app.web_engine().viewport_zoom() - 1.0).abs() < f32::EPSILON);
    assert!((app.ui().viewport_zoom() - 1.0).abs() < f32::EPSILON);

    // Ctrl+= zooms in to 125% and scales projected accessibility bounds.
    let outcome = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+=".to_owned(),
    });
    assert_eq!(outcome, InputOutcome::Command(UiCommand::ZoomIn));
    assert!((app.web_engine().viewport_zoom() - 1.25).abs() < 1e-4);
    assert!((app.ui().viewport_zoom() - 1.25).abs() < 1e-4);

    let zoomed_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| sub.nodes.get(&baseline_bounds.0))
        .and_then(|n| n.window_bounds)
        .expect("baseline node must remain present after zoom");
    assert!(
        zoomed_bounds.width > baseline_bounds.1.width * 1.15,
        "AccessKit node width must scale up after zoom: before={:?}, after={:?}",
        baseline_bounds.1,
        zoomed_bounds
    );

    // Invalid deltas are ignored without mutating zoom.
    for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -2.0] {
        assert!(!app.zoom_viewport_by(invalid));
        assert!((app.web_engine().viewport_zoom() - 1.25).abs() < 1e-4);
    }

    // Clamping to [0.5, 4.0].
    assert!(app.zoom_viewport_by(10.0));
    assert!((app.web_engine().viewport_zoom() - 4.0).abs() < 1e-4);
    assert!((app.ui().viewport_zoom() - 4.0).abs() < 1e-4);

    assert!(app.zoom_viewport_by(0.05));
    assert!((app.web_engine().viewport_zoom() - 0.5).abs() < 1e-4);
    assert!((app.ui().viewport_zoom() - 0.5).abs() < 1e-4);

    // Ctrl+0 resets cleanly to 100% and restores accessibility bounds.
    let reset_outcome = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+0".to_owned(),
    });
    assert_eq!(reset_outcome, InputOutcome::Command(UiCommand::ResetZoom));
    assert!((app.web_engine().viewport_zoom() - 1.0).abs() < 1e-4);
    assert!((app.ui().viewport_zoom() - 1.0).abs() < 1e-4);

    let restored_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| sub.nodes.get(&baseline_bounds.0))
        .and_then(|n| n.window_bounds)
        .expect("baseline node must remain present after reset");
    assert!(
        (restored_bounds.width - baseline_bounds.1.width).abs() < 1.0,
        "AccessKit node width must return to baseline after Ctrl+0: before={:?}, restored={:?}",
        baseline_bounds.1,
        restored_bounds
    );
}

/// Verifies full `gui-wgpu` desktop host zoom pipeline: `process_desktop_frame` with
/// `ChromeRenderAction::ZoomViewport`, `ChromeRenderAction::ResetViewportZoom`, and
/// `ShellActionCommand::Core(UiCommand::ZoomIn/ZoomOut/ResetZoom)` -> `PureRustWebEngine::viewport_zoom()`
/// -> `sync_shell_from_app` -> `sync_viewport_accessibility()` -> `WgpuEguiUiHost::render_chrome_frame`.
#[cfg(feature = "gui-wgpu")]
pub fn verify_gui_wgpu_desktop_viewport_zoom() {
    use browser_app::desktop_host::{
        drain_bridge_commands, present_active_page_frame, process_desktop_frame,
        sync_shell_from_app,
    };
    use browser_ui::{
        ChromeRenderAction, ShellActionCommand, UiCommand, WgpuEguiUiHost, WgpuHostConfig,
    };

    let server = LocalHttpFixtureServer::start();
    let viewport = ViewportSize::new(1280, 900, 1.0);
    let mut app = loopback_desktop_app(ExecutionMode::Gui, viewport);
    app.navigate_active_tab(server.url("/articles"))
        .expect("load /articles fixture");
    app.sync_viewport_accessibility();

    let baseline_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| {
            sub.nodes.values().find_map(|n| {
                n.window_bounds
                    .filter(|b| b.width > 10.0 && b.height > 10.0)
                    .map(|b| (n.id, b))
            })
        })
        .expect("mounted viewport accessibility subtree must contain a non-empty node");

    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let _ = drain_bridge_commands(&mut app, &mut host);
    present_active_page_frame(&app, &mut host).expect("present initial frame");

    let mut live_shell = app.ui().clone();
    sync_shell_from_app(&app, &mut live_shell);

    // 1. ChromeRenderAction::ZoomViewport(1.5) -> engine + live_shell + AccessKit + chrome render.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ZoomViewport { delta: 1.5 }],
        None,
    );
    assert!((app.web_engine().viewport_zoom() - 1.5).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 1.5).abs() < 1e-4);

    let zoomed_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| sub.nodes.get(&baseline_bounds.0))
        .and_then(|n| n.window_bounds)
        .expect("baseline node must remain present after ZoomViewport");
    assert!(
        zoomed_bounds.width > baseline_bounds.1.width * 1.4,
        "AccessKit node width must scale with ZoomViewport(1.5): before={:?}, after={:?}",
        baseline_bounds.1,
        zoomed_bounds
    );

    let (mut zoomed_out, zoomed_res) =
        host.render_chrome_frame(&mut live_shell, Default::default());
    zoomed_out.textures_delta.clear();
    assert!(!zoomed_out.shapes.is_empty());
    assert!(zoomed_res.viewport_rect_points.is_some());

    // 2. Non-finite / non-positive deltas are ignored; extreme deltas clamp to [0.5, 4.0].
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[
            ChromeRenderAction::ZoomViewport { delta: f32::NAN },
            ChromeRenderAction::ZoomViewport {
                delta: f32::INFINITY,
            },
            ChromeRenderAction::ZoomViewport { delta: 0.0 },
            ChromeRenderAction::ZoomViewport { delta: -2.0 },
        ],
        None,
    );
    assert!((app.web_engine().viewport_zoom() - 1.5).abs() < 1e-4);

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ZoomViewport { delta: 10.0 }],
        None,
    );
    assert!((app.web_engine().viewport_zoom() - 4.0).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 4.0).abs() < 1e-4);

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ZoomViewport { delta: 0.01 }],
        None,
    );
    assert!((app.web_engine().viewport_zoom() - 0.5).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 0.5).abs() < 1e-4);

    // 3. ShellActionCommand::Core(UiCommand::ResetZoom / ZoomIn / ZoomOut) drained cleanly.
    live_shell.push_shell_command(ShellActionCommand::Core(UiCommand::ResetZoom));
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!((app.web_engine().viewport_zoom() - 1.0).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 1.0).abs() < 1e-4);

    live_shell.push_shell_command(ShellActionCommand::Core(UiCommand::ZoomIn));
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!((app.web_engine().viewport_zoom() - 1.25).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 1.25).abs() < 1e-4);

    // 4. ChromeRenderAction::ResetViewportZoom restores 100% on engine, live_shell, and AccessKit.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ResetViewportZoom],
        None,
    );
    assert!((app.web_engine().viewport_zoom() - 1.0).abs() < 1e-4);
    assert!((live_shell.viewport_zoom() - 1.0).abs() < 1e-4);

    let restored_bounds = app
        .ui()
        .viewport_accessibility()
        .and_then(|sub| sub.nodes.get(&baseline_bounds.0))
        .and_then(|n| n.window_bounds)
        .expect("baseline node must remain present after ResetViewportZoom");
    assert!(
        (restored_bounds.width - baseline_bounds.1.width).abs() < 1.0,
        "AccessKit node width must return to baseline after ResetViewportZoom: before={:?}, restored={:?}",
        baseline_bounds.1,
        restored_bounds
    );
}
