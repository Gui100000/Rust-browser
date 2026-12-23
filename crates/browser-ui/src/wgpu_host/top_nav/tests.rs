use browser_core::{ControlMode, HandoffState, ViewportSize};

use crate::accessibility::{AccessKitBridge, ViewportBounds};
use crate::browsing::TabNavigationState;
use crate::host::SurfaceAttachmentState;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::chrome::{ChromeRenderResult, render_desktop_chrome};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

const TRACKED_TOP_BAR_NODES: [(&str, accesskit::NodeId); 6] = [
    ("BACK_BUTTON", AccessKitBridge::BACK_BUTTON_NODE_ID),
    ("FORWARD_BUTTON", AccessKitBridge::FORWARD_BUTTON_NODE_ID),
    (
        "RELOAD_STOP_BUTTON",
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
    ),
    ("URL_BAR", AccessKitBridge::URL_BAR_NODE_ID),
    ("EMERGENCY_STOP", AccessKitBridge::EMERGENCY_STOP_NODE_ID),
    ("HANDOFF_SWITCH", AccessKitBridge::HANDOFF_SWITCH_NODE_ID),
];

fn bounds_overlap(a: ViewportBounds, b: ViewportBounds) -> bool {
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
}

fn render_at_zoom(width: f32, height: f32, font_scale: f32) -> ChromeRenderResult {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(width as u32, height as u32, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.attach_accessibility_adapter();
    shell.set_navigation_state(TabNavigationState {
        can_go_back: true,
        can_go_forward: true,
        is_loading: false,
    });
    let mut settings = shell.settings().clone();
    settings.font_scale = font_scale;
    shell.update_settings(settings);

    let ctx = egui::Context::default();
    let mut drawer_state = ChromeDrawerInputState::default();
    let mut result = ChromeRenderResult::default();

    // Run two frames so ctx.set_zoom_factor(font_scale) from frame 1 takes effect on frame 2.
    for _ in 0..2 {
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        };
        let mut output = ctx.run_ui(raw_input, |ui| {
            result = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_state,
            );
        });
        output.textures_delta.clear();
    }
    assert!(
        (ctx.pixels_per_point() - font_scale).abs() < 1e-3,
        "expected pixels_per_point to match font_scale {font_scale}, got {}",
        ctx.pixels_per_point()
    );
    result
}

#[test]
fn top_nav_bar_reflows_at_200_percent_zoom_without_clipping_or_overlap() {
    let result = render_at_zoom(1280.0, 800.0, 2.0);
    let mut rects: Vec<(&str, ViewportBounds)> = Vec::with_capacity(TRACKED_TOP_BAR_NODES.len());

    for (name, node_id) in TRACKED_TOP_BAR_NODES {
        let bounds = result
            .chrome_bounds
            .get(&node_id)
            .copied()
            .unwrap_or_else(|| panic!("missing chrome bounds for {name}"));
        assert!(
            bounds.width > 0.0 && bounds.height > 0.0,
            "{name} must have positive dimensions, got {bounds:?}"
        );
        assert!(
            bounds.x >= 0.0 && bounds.x + bounds.width <= 1280.0,
            "{name} clipped outside [0.0, 1280.0]: x=[{:.1}, {:.1}]",
            bounds.x,
            bounds.x + bounds.width
        );
        rects.push((name, bounds));
    }

    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (name_a, a) = rects[i];
            let (name_b, b) = rects[j];
            assert!(
                !bounds_overlap(a, b),
                "{name_a} ({a:?}) overlaps {name_b} ({b:?}) at 200% zoom"
            );
        }
    }

    // Row 2 (Handoff Switch + Emergency Stop) must reflow below Row 1 (URL bar).
    let url_bounds = result.chrome_bounds[&AccessKitBridge::URL_BAR_NODE_ID];
    let handoff_bounds = result.chrome_bounds[&AccessKitBridge::HANDOFF_SWITCH_NODE_ID];
    let stop_bounds = result.chrome_bounds[&AccessKitBridge::EMERGENCY_STOP_NODE_ID];
    assert!(
        handoff_bounds.y >= url_bounds.y + url_bounds.height,
        "HANDOFF_SWITCH ({handoff_bounds:?}) should sit on Row 2 below URL_BAR ({url_bounds:?})"
    );
    assert!(
        stop_bounds.y >= url_bounds.y + url_bounds.height,
        "EMERGENCY_STOP ({stop_bounds:?}) should sit on Row 2 below URL_BAR ({url_bounds:?})"
    );
}

#[test]
fn top_nav_bar_stays_single_row_at_100_percent_zoom_on_1280x800() {
    // Shortest-side classification requires >= 900px for Desktop 32pt single-row targets.
    let result = render_at_zoom(1280.0, 900.0, 1.0);
    let mut rects: Vec<(&str, ViewportBounds)> = Vec::with_capacity(TRACKED_TOP_BAR_NODES.len());

    for (name, node_id) in TRACKED_TOP_BAR_NODES {
        let bounds = result
            .chrome_bounds
            .get(&node_id)
            .copied()
            .unwrap_or_else(|| panic!("missing chrome bounds for {name}"));
        assert!(
            bounds.x >= 0.0 && bounds.x + bounds.width <= 1280.0,
            "{name} clipped outside [0.0, 1280.0] at 100% zoom: x=[{:.1}, {:.1}]",
            bounds.x,
            bounds.x + bounds.width
        );
        rects.push((name, bounds));
    }

    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (name_a, a) = rects[i];
            let (name_b, b) = rects[j];
            assert!(
                !bounds_overlap(a, b),
                "{name_a} ({a:?}) overlaps {name_b} ({b:?}) at 100% zoom"
            );
            // All tracked top-bar controls must share the same single horizontal row.
            let vertical_overlap = a.y.max(b.y) < (a.y + a.height).min(b.y + b.height);
            assert!(
                vertical_overlap,
                "{name_a} ({a:?}) and {name_b} ({b:?}) should stay on one row at 1280x800 @ 100% zoom"
            );
        }
    }

    let viewport = result
        .viewport_rect_points
        .expect("viewport rect should be reported at 100% zoom");
    assert!(
        viewport[3] >= 700.0,
        "single-row top bar at 1280x800 must preserve desktop viewport height (got {:.1}pt)",
        viewport[3]
    );
}
