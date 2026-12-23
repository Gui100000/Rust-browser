//! Responsive desktop top navigation bar for `egui 0.38` chrome.
//!
//! Renders a single-row bar on wide desktop viewports (`>= 1100.0` logical points, such as
//! `1280x800` at `font_scale = 1.0`) and automatically reflows into two wrapping rows when
//! logical width narrows (such as `1280x800` at `font_scale = 2.0` / 200% zoom) so all 19
//! controls remain visible, clickable, and non-overlapping under WCAG 2.2 SC 1.4.4 / 1.4.10.

#[path = "top_nav/drawer_toggles.rs"]
mod drawer_toggles;
#[path = "top_nav/handoff.rs"]
mod handoff;
#[path = "top_nav/nav_controls.rs"]
mod nav_controls;

#[cfg(test)]
#[path = "top_nav/tests.rs"]
mod tests;

use crate::layout::LayoutMode;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::theme::ChromePalette;

use self::drawer_toggles::{
    render_compact_more_menu, render_host_drawer_toggles, render_tab_context_toggle,
    render_utility_drawer_toggles,
};
use self::handoff::{render_emergency_stop_button, render_handoff_switch};
use self::nav_controls::render_nav_and_url_controls;
use super::{ChromeRenderResult, responsive_min_target_px};

/// Minimum logical width (in `egui` points) required to render all top navigation bar
/// controls on a single horizontal row without colliding or clipping.
const TOP_BAR_SINGLE_ROW_MIN_WIDTH: f32 = 1100.0;

/// Logical width threshold (in `egui` points) below which secondary drawer toggles collapse
/// into an accessible `More` menu so narrow split-screen and phone viewports never overflow.
const COMPACT_TOOLBAR_MAX_WIDTH: f32 = 520.0;

/// Renders the responsive navigation bar, automatically switching between a single-row desktop
/// strip, a two-row wrapping layout, and a compact phone/narrow toolbar with a `More` menu and
/// compact Tab Drawer / `+ New Tab` controls.
///
/// Returns the `egui::Rect` of the `Tabs` drawer toggle button when rendered so the caller can
/// exclude it from outside-click overlay dismissal.
pub(super) fn render_top_nav_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
) -> Option<egui::Rect> {
    let layout = shell.layout();
    let base_target_px = responsive_min_target_px(shell);
    let show_compact_tab_controls = !layout.show_tab_sidebar || shell.is_tab_sidebar_collapsed();
    let available_w = ui.available_width();
    let content_h = ui.ctx().content_rect().height();
    let is_compact = layout.mode == LayoutMode::PhoneCompactSinglePane
        || available_w < COMPACT_TOOLBAR_MAX_WIDTH;
    // On ultra-short zoomed compact viewports (e.g., 375x667 at 200% zoom -> 187.5x333.5pt),
    // cap unzoomed point height to 28pt (56px physical at 2.0x) so wrapped rows leave usable
    // web viewport height while still exceeding the 48px physical phone touch target.
    let target_px = if is_compact && content_h < 400.0 {
        base_target_px.min(28.0)
    } else {
        base_target_px
    };
    let zoom_pct = (shell.viewport_zoom() * 100.0).round() as u32;
    let show_zoom_badge = zoom_pct != 100;
    let single_row_min_w = TOP_BAR_SINGLE_ROW_MIN_WIDTH
        + (target_px - 32.0).max(0.0) * 24.0
        + if show_zoom_badge { 200.0 } else { 0.0 };
    let is_single_row = !is_compact && available_w >= single_row_min_w;
    let mut toggle_rect = None;

    if is_single_row {
        ui.horizontal(|ui| {
            toggle_rect = render_nav_and_url_controls(
                ui,
                shell,
                palette,
                result,
                keyboard_moved_focus,
                false,
                false,
                show_compact_tab_controls,
                target_px,
            );

            // Right-aligned Handoff Switch, Crimson Emergency Stop, Drawers, and Settings
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_host_drawer_toggles(ui, shell, palette, drawer_state, true, target_px);
                render_tab_context_toggle(ui, shell, palette, drawer_state, target_px);
                render_utility_drawer_toggles(ui, shell, palette, drawer_state, true, target_px);
                render_emergency_stop_button(ui, shell, palette, result, target_px);
                render_handoff_switch(ui, shell, palette, result, true, target_px);
            });
        });
    } else {
        ui.vertical(|ui| {
            if is_compact {
                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
            }
            // Row 1: Compact tab controls (when sidebar hidden), nav buttons, expanding URL bar, bookmark
            ui.horizontal_wrapped(|ui| {
                toggle_rect = render_nav_and_url_controls(
                    ui,
                    shell,
                    palette,
                    result,
                    keyboard_moved_focus,
                    true,
                    is_compact,
                    show_compact_tab_controls,
                    target_px,
                );
            });

            // Row 2: 4-segment Handoff Switch, crimson Emergency Stop, and drawer toggles or More menu
            ui.horizontal_wrapped(|ui| {
                render_handoff_switch(ui, shell, palette, result, false, target_px);
                render_emergency_stop_button(ui, shell, palette, result, target_px);
                if is_compact {
                    render_compact_more_menu(ui, shell, palette, drawer_state, target_px);
                } else {
                    render_utility_drawer_toggles(
                        ui,
                        shell,
                        palette,
                        drawer_state,
                        false,
                        target_px,
                    );
                    render_tab_context_toggle(ui, shell, palette, drawer_state, target_px);
                    render_host_drawer_toggles(ui, shell, palette, drawer_state, false, target_px);
                }
            });
        });
    }

    toggle_rect
}
