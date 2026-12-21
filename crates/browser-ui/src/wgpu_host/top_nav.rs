//! Responsive desktop top navigation bar for `egui 0.38` chrome.
//!
//! Renders a single-row bar on wide desktop viewports (`>= 1100.0` logical points, such as
//! `1280x800` at `font_scale = 1.0`) and automatically reflows into two wrapping rows when
//! logical width narrows (such as `1280x800` at `font_scale = 2.0` / 200% zoom) so all 19
//! controls remain visible, clickable, and non-overlapping under WCAG 2.2 SC 1.4.4 / 1.4.10.

use browser_core::ControlMode;

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::browsing::BrowserDrawerKind;
use crate::input::InputEvent;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::keyboard::{record_chrome_bounds, url_bar_egui_id};
use crate::wgpu_host::theme::ChromePalette;

use super::{
    ChromeRenderAction, ChromeRenderResult, MIN_TARGET_PX, muted_selectable_text,
    paint_focus_ring_if_focused, selectable_button_text,
};

/// Minimum logical width (in `egui` points) required to render all 19 top navigation bar
/// controls on a single horizontal row without colliding or clipping.
const TOP_BAR_SINGLE_ROW_MIN_WIDTH: f32 = 1100.0;

/// Renders the desktop top navigation bar, automatically switching between a single-row desktop
/// strip and a two-row wrapping layout when logical width drops below
/// [`TOP_BAR_SINGLE_ROW_MIN_WIDTH`].
pub(super) fn render_top_nav_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
) {
    if ui.available_width() >= TOP_BAR_SINGLE_ROW_MIN_WIDTH {
        ui.horizontal(|ui| {
            render_nav_and_url_controls(ui, shell, palette, result, keyboard_moved_focus, false);

            // Right-aligned Handoff Switch, Crimson Emergency Stop, Drawers, and Settings
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_host_drawer_toggles(ui, shell, palette, drawer_state, true);
                render_tab_context_toggle(ui, shell, palette, drawer_state);
                render_utility_drawer_toggles(ui, shell, palette, drawer_state, true);
                render_emergency_stop_button(ui, shell, palette, result);
                render_handoff_switch(ui, shell, palette, result, true);
            });
        });
    } else {
        ui.vertical(|ui| {
            // Row 1: Brand title, Back, Forward, Reload/Stop, HTTPS badge, expanding address bar, Bookmark star
            ui.horizontal_wrapped(|ui| {
                render_nav_and_url_controls(ui, shell, palette, result, keyboard_moved_focus, true);
            });

            // Row 2: 4-segment Handoff Switch, crimson Emergency Stop, and 9 drawer toggles
            ui.horizontal_wrapped(|ui| {
                render_handoff_switch(ui, shell, palette, result, false);
                render_emergency_stop_button(ui, shell, palette, result);
                render_utility_drawer_toggles(ui, shell, palette, drawer_state, false);
                render_tab_context_toggle(ui, shell, palette, drawer_state);
                render_host_drawer_toggles(ui, shell, palette, drawer_state, false);
            });
        });
    }
}

fn render_nav_and_url_controls(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
    two_row_mode: bool,
) {
    ui.strong("Rust-browser");
    ui.add_space(4.0);

    let nav = shell.navigation_state();
    let back_resp = ui
        .add_enabled(
            nav.can_go_back,
            egui::Button::new("<").min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
        )
        .on_hover_text("Back");
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::BACK_BUTTON_NODE_ID,
        back_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::BackButton,
        back_resp.rect,
    );
    if back_resp.clicked() {
        let _ = shell.navigate_back();
    }

    let fwd_resp = ui
        .add_enabled(
            nav.can_go_forward,
            egui::Button::new(">").min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
        )
        .on_hover_text("Forward");
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::FORWARD_BUTTON_NODE_ID,
        fwd_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::ForwardButton,
        fwd_resp.rect,
    );
    if fwd_resp.clicked() {
        let _ = shell.navigate_forward();
    }

    let reload_label = if nav.is_loading { "Stop" } else { "Reload" };
    let reload_tip = if nav.is_loading {
        "Stop loading"
    } else {
        "Reload"
    };
    let reload_resp = ui
        .add(egui::Button::new(reload_label).min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)))
        .on_hover_text(reload_tip);
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        reload_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::ReloadStopButton,
        reload_resp.rect,
    );
    if reload_resp.clicked() {
        let _ = shell.reload_or_stop();
    }

    // Security lock indicator + Address Bar omnibox
    let lock_text = if shell.url_bar().is_secure {
        "HTTPS"
    } else {
        "URL"
    };
    ui.colored_label(
        if shell.url_bar().is_secure {
            palette.primary_accent
        } else {
            palette.on_surface_variant
        },
        lock_text,
    );

    let mut url_draft = shell.url_bar().value.clone();
    let address_width = if two_row_mode {
        let bookmark_reserve = MIN_TARGET_PX + ui.spacing().item_spacing.x + 8.0;
        let max_row_width = ui.max_rect().width().max(120.0);
        (ui.available_width() - bookmark_reserve)
            .max(120.0)
            .min(max_row_width)
    } else {
        (ui.available_width() - 900.0).max(120.0)
    };
    let url_resp = ui.add_sized(
        [address_width, 28.0],
        egui::TextEdit::singleline(&mut url_draft)
            .id(url_bar_egui_id())
            .hint_text("Enter URL or search..."),
    );
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::URL_BAR_NODE_ID,
        url_resp.rect,
    );
    paint_focus_ring_if_focused(ui, shell, palette, ChromeFocusTarget::UrlBar, url_resp.rect);
    if !keyboard_moved_focus && url_resp.gained_focus() {
        shell.set_focus(ChromeFocusTarget::UrlBar);
    }
    if url_resp.changed() {
        shell.set_url_bar_draft(url_draft);
    }
    if url_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        let _ = shell.submit_url_bar();
    }

    let is_bookmarked = shell
        .bookmarks()
        .entries
        .iter()
        .any(|b| b.url == shell.url_bar().value);
    if ui
        .add(
            egui::Button::new(selectable_button_text(
                if is_bookmarked { "★" } else { "☆" },
                is_bookmarked,
                palette,
            ))
            .selected(is_bookmarked)
            .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
        )
        .on_hover_text(if is_bookmarked {
            "Remove bookmark for this page"
        } else {
            "Bookmark this page"
        })
        .clicked()
    {
        result
            .actions
            .push(ChromeRenderAction::ToggleActiveTabBookmark);
    }
}

fn render_host_drawer_toggles(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    reverse_for_rtl: bool,
) {
    let items = [
        (
            2u8,
            "Media",
            "Post-Capture Screenshot & Video Editor",
            ChromeFocusTarget::MediaEditorPanel,
        ),
        (
            1,
            "Meta",
            "Universal File Metadata & Properties Inspector",
            ChromeFocusTarget::MetadataInspectorPanel,
        ),
        (0, "Settings", "Settings", ChromeFocusTarget::SettingsPanel),
    ];
    let iter_items: [(u8, &str, &str, ChromeFocusTarget); 3] = if reverse_for_rtl {
        [items[2], items[1], items[0]]
    } else {
        items
    };
    for (idx, label, tip, focus_target) in iter_items {
        let is_open = match idx {
            0 => drawer_state.settings_open,
            1 => drawer_state.metadata_inspector_open,
            _ => drawer_state.media_editor_open,
        };
        if ui
            .add(
                egui::Button::new(selectable_button_text(label, is_open, palette))
                    .selected(is_open)
                    .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
            )
            .on_hover_text(tip)
            .clicked()
        {
            let now_open = !is_open;
            drawer_state.settings_open = idx == 0 && now_open;
            drawer_state.metadata_inspector_open = idx == 1 && now_open;
            drawer_state.media_editor_open = idx == 2 && now_open;
            if now_open {
                if drawer_state.previous_focus.is_none() {
                    drawer_state.previous_focus = Some(shell.focus_state().active_target);
                }
                shell.set_focus(focus_target);
            } else if let Some(prev) = drawer_state.previous_focus.take() {
                shell.set_focus(prev);
            }
        }
    }
}

fn render_tab_context_toggle(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
) {
    let ctx_open = !drawer_state.settings_open
        && !drawer_state.media_editor_open
        && !drawer_state.metadata_inspector_open
        && shell.is_tab_context_panel_open();
    let ctx_tip = format!(
        "Dual Tab Context: {} | {}",
        shell.tab_context_panel().active_mode_badge(),
        shell.tab_context_panel().sandbox_invariant_badge()
    );
    if ui
        .add(
            egui::Button::new(selectable_button_text("Ctx", ctx_open, palette))
                .selected(ctx_open)
                .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
        )
        .on_hover_text(ctx_tip)
        .clicked()
    {
        drawer_state.settings_open = false;
        drawer_state.media_editor_open = false;
        drawer_state.metadata_inspector_open = false;
        if ctx_open {
            shell.close_tab_context_panel();
        } else {
            shell.open_tab_context_panel();
        }
    }
}

fn render_utility_drawer_toggles(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    reverse_for_rtl: bool,
) {
    let items = [
        (BrowserDrawerKind::Bookmarks, "BM"),
        (BrowserDrawerKind::History, "Hist"),
        (BrowserDrawerKind::Downloads, "DL"),
        (BrowserDrawerKind::AiInspector, "AI"),
        (BrowserDrawerKind::ActionLog, "Log"),
    ];
    let iter_items = if reverse_for_rtl {
        [items[4], items[3], items[2], items[1], items[0]]
    } else {
        items
    };
    for (drawer, short_label) in iter_items {
        let is_open = !drawer_state.settings_open
            && !drawer_state.media_editor_open
            && !drawer_state.metadata_inspector_open
            && !shell.is_tab_context_panel_open()
            && shell.active_drawer() == Some(drawer);
        if ui
            .add(
                egui::Button::new(selectable_button_text(short_label, is_open, palette))
                    .selected(is_open)
                    .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
            )
            .on_hover_text(drawer.accessible_name())
            .clicked()
        {
            drawer_state.settings_open = false;
            drawer_state.media_editor_open = false;
            drawer_state.metadata_inspector_open = false;
            if shell.is_tab_context_panel_open() {
                shell.close_tab_context_panel();
            }
            if is_open {
                shell.close_drawer();
            } else {
                shell.open_drawer(drawer);
            }
        }
    }
}

fn render_emergency_stop_button(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
) {
    let stop_btn = egui::Button::new(
        egui::RichText::new("Emergency Stop")
            .color(palette.on_emergency)
            .strong(),
    )
    .fill(palette.emergency_crimson)
    .min_size(egui::vec2(MIN_TARGET_PX, 28.0));
    let stop_resp = ui
        .add(stop_btn)
        .on_hover_text("Halt AI agent immediately and activate Zero-Token Sleep");
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        stop_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::EmergencyStopButton,
        stop_resp.rect,
    );
    if stop_resp.clicked() {
        let _ = shell.handle_input_command(InputEvent::EmergencyStopHotkey);
        result.actions.push(ChromeRenderAction::EmergencyStop);
    }
}

fn render_handoff_switch(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    reverse_for_rtl: bool,
) {
    let handoff_switch = shell.handoff_switch();
    let is_waiting = handoff_switch.waiting_for_human;
    let active_mode = handoff_switch.active_mode;
    let items = [
        (
            ControlMode::HumanGui,
            "Human",
            Some("Interactive Human browsing mode"),
        ),
        (
            ControlMode::Collaborative,
            "Collab",
            Some("Switch to Collaborative mode for shared Human + AI co-browsing"),
        ),
        (
            ControlMode::AutonomousAgent,
            "AI Agent Mode",
            Some("Switch to AI Agent Mode with live agent controls and Emergency Stop"),
        ),
        (
            ControlMode::HeadlessGrounding,
            "Headless",
            Some("Switch to Headless Grounding mode (keeps window open and preserves tabs)"),
        ),
    ];
    let iter_items = if reverse_for_rtl {
        [items[3], items[2], items[1], items[0]]
    } else {
        items
    };
    let mut handoff_union = egui::Rect::NOTHING;
    for (mode, label, hover_tip) in iter_items {
        let is_active = !is_waiting && active_mode == mode;
        let mut resp = ui.add(
            egui::Button::new(muted_selectable_text(label, is_active, palette))
                .selected(is_active)
                .min_size(egui::vec2(MIN_TARGET_PX, 26.0)),
        );
        if let Some(tip) = hover_tip {
            resp = resp.on_hover_text(tip);
        }
        if resp.clicked() && !is_active {
            result
                .actions
                .push(ChromeRenderAction::RequestControlMode(mode));
        }
        handoff_union = handoff_union.union(resp.rect);
    }
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        handoff_union,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::HandoffSwitch,
        handoff_union,
    );
}

#[cfg(test)]
mod tests {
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
        let mut rects: Vec<(&str, ViewportBounds)> =
            Vec::with_capacity(TRACKED_TOP_BAR_NODES.len());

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
        let result = render_at_zoom(1280.0, 800.0, 1.0);
        let mut rects: Vec<(&str, ViewportBounds)> =
            Vec::with_capacity(TRACKED_TOP_BAR_NODES.len());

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
}
