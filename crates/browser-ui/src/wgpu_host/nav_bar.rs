//! Responsive geometry helpers, safe-area margin clamping, non-double-scaled touch target
//! sizing, and compact slide-over Tab Drawer overlay for desktop `egui 0.38` chrome.
//!
//! Extracted from [`super`] to keep every desktop UI production module strictly under 1,000 lines.

use browser_core::TabId;

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::layout::{ChromePlacement, ResponsiveLayout};
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::keyboard::record_chrome_bounds;
use crate::wgpu_host::theme::ChromePalette;

use super::{
    ChromeRenderAction, ChromeRenderResult, MIN_TARGET_PX, muted_selectable_text,
    paint_focus_ring_if_focused,
};

/// Derives the logical `egui` minimum interactive target size (in unzoomed points) from
/// [`ResponsiveLayout::min_touch_target_px`] divided by the active accessibility `font_scale`,
/// clamped to at least [`MIN_TARGET_PX`] (`24.0`).
///
/// Dividing by `font_scale` prevents double-scaling because [`super::apply_desktop_theme`]
/// already applies `ctx.set_zoom_factor(font_scale)`.
#[must_use]
pub(crate) fn responsive_min_target_px(shell: &HeadlessUiShell) -> f32 {
    let font_scale = shell.settings().sanitized_font_scale().max(0.5);
    let raw = shell.layout().min_touch_target_px as f32 / font_scale;
    if raw.is_finite() {
        raw.max(MIN_TARGET_PX)
    } else {
        MIN_TARGET_PX
    }
}

/// Converts a logical-pixel safe-area inset into an unzoomed `egui::Margin` `i8` delta.
#[must_use]
pub(super) fn safe_area_inset_i8(inset_px: u32, font_scale: f32) -> i8 {
    let scaled = (inset_px as f32 / font_scale.max(0.5)).round();
    if scaled.is_finite() && scaled > 0.0 {
        scaled.clamp(0.0, f32::from(i8::MAX)) as i8
    } else {
        0
    }
}

/// Adds scaled safe-area insets onto a panel frame's inner margins without overflowing `i8`.
pub(super) fn apply_safe_area_margins(
    mut frame: egui::Frame,
    left: i8,
    right: i8,
    top: i8,
    bottom: i8,
) -> egui::Frame {
    frame.inner_margin.left = frame.inner_margin.left.saturating_add(left);
    frame.inner_margin.right = frame.inner_margin.right.saturating_add(right);
    frame.inner_margin.top = frame.inner_margin.top.saturating_add(top);
    frame.inner_margin.bottom = frame.inner_margin.bottom.saturating_add(bottom);
    frame
}

/// Computes `(default_width, min_width, max_width)` for the docked left Tab Tree sidebar in
/// unzoomed `egui` points, derived from `layout.tab_sidebar_rect.width` and clamped to `content_w`.
#[must_use]
pub(super) fn clamped_sidebar_widths(
    content_w: f32,
    layout: &ResponsiveLayout,
    font_scale: f32,
) -> (f32, f32, f32) {
    let safe_content_w = if content_w.is_finite() && content_w > 0.0 {
        content_w
    } else {
        320.0
    };
    let max_w = (safe_content_w * 0.4).clamp(110.0, 360.0);
    let layout_w = (layout.tab_sidebar_rect.width as f32 / font_scale.max(0.5)).max(0.0);
    let default_w = if layout_w > 0.0 {
        layout_w.min(max_w)
    } else {
        240.0_f32.min(max_w)
    };
    let min_w = 180.0_f32.min(default_w).max(96.0).min(max_w);
    (default_w.max(min_w), min_w, max_w)
}

/// Computes `(default_width, min_width, max_width)` for the docked right utility/settings drawer
/// in unzoomed `egui` points, derived from `layout.drawer_panel_rect.width` and clamped to `content_w`.
#[must_use]
pub(super) fn clamped_right_drawer_widths(
    content_w: f32,
    layout: &ResponsiveLayout,
    font_scale: f32,
) -> (f32, f32, f32) {
    let safe_content_w = if content_w.is_finite() && content_w > 0.0 {
        content_w
    } else {
        320.0
    };
    let max_w = (safe_content_w * 0.5).clamp(130.0, 440.0);
    let layout_w = (layout.drawer_panel_rect.width as f32 / font_scale.max(0.5)).max(0.0);
    let default_w = if layout_w > 0.0 {
        layout_w.min(max_w)
    } else {
        280.0_f32.min(max_w)
    };
    let min_w = 200.0_f32.min(default_w).max(120.0).min(max_w);
    (default_w.max(min_w), min_w, max_w)
}

/// Computes `(default_height, min_height, max_height)` for a phone-mode bottom sheet drawer in
/// unzoomed `egui` points, derived from `layout.drawer_panel_rect.height` and clamped to `content_h`.
#[must_use]
pub(super) fn clamped_bottom_sheet_heights(
    content_h: f32,
    layout: &ResponsiveLayout,
    font_scale: f32,
) -> (f32, f32, f32) {
    let safe_content_h = if content_h.is_finite() && content_h > 0.0 {
        content_h
    } else {
        400.0
    };
    let max_h = (safe_content_h * 0.65).max(96.0);
    let layout_h = (layout.drawer_panel_rect.height as f32 / font_scale.max(0.5)).max(0.0);
    let default_h = if layout_h > 0.0 {
        layout_h.min(max_h)
    } else {
        (safe_content_h * 0.45).min(max_h)
    };
    let min_h = 96.0_f32.min(default_h).max(64.0).min(max_h);
    (default_h.max(min_h), min_h, max_h)
}

/// Renders the dismissible left overlay Tab Drawer when `!layout.show_tab_sidebar && shell.is_tab_drawer_open()`.
///
/// The overlay is clamped strictly within `ctx.content_rect()` and `safe_area`, records
/// [`AccessKitBridge::TAB_TREE_NODE_ID`] bounds, provides an explicit close button, and dismisses
/// on pointer clicks outside the overlay (and outside `toggle_button_rect`) in addition to Escape.
pub(super) fn render_tab_drawer_overlay(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    was_open_before_nav: bool,
    toggle_button_rect: Option<egui::Rect>,
) {
    let layout = shell.layout();
    if layout.show_tab_sidebar || !shell.is_tab_drawer_open() {
        return;
    }

    let ctx = ui.ctx().clone();
    let content_rect = ctx.content_rect();
    let font_scale = shell.settings().sanitized_font_scale().max(0.5);
    let safe_left = f32::from(safe_area_inset_i8(layout.safe_area.left, font_scale));
    let safe_top = f32::from(safe_area_inset_i8(layout.safe_area.top, font_scale));
    let safe_bottom = f32::from(safe_area_inset_i8(layout.safe_area.bottom, font_scale));

    let max_overlay_w = (content_rect.width() - safe_left - 16.0).max(120.0);
    let desired_w = (layout.tab_sidebar_rect.width as f32 / font_scale).max(200.0);
    let overlay_w = desired_w.min(max_overlay_w).min(340.0);

    let (top_y, bottom_y) = match layout.chrome_placement {
        ChromePlacement::TopAddressBar => {
            let start_y = result
                .viewport_rect_points
                .map_or(content_rect.min.y + safe_top, |vp| vp[1])
                .max(content_rect.min.y + safe_top);
            let end_y = (content_rect.max.y - safe_bottom).max(start_y + 80.0);
            (start_y, end_y)
        }
        ChromePlacement::BottomReachableBar => {
            let start_y = content_rect.min.y + safe_top;
            let end_y = result
                .viewport_rect_points
                .map_or(content_rect.max.y - safe_bottom, |vp| vp[1] + vp[3])
                .min(content_rect.max.y - safe_bottom)
                .max(start_y + 80.0);
            (start_y, end_y)
        }
    };
    let overlay_h = (bottom_y - top_y).max(80.0);
    let anchor_pos = egui::pos2(content_rect.min.x + safe_left, top_y);

    let mut close_requested = false;
    let area_resp = egui::Area::new(egui::Id::unique("rust_browser_tab_drawer_overlay"))
        .order(egui::Order::Foreground)
        .fixed_pos(anchor_pos)
        .show(&ctx, |ui| {
            egui::Frame::side_top_panel(ui.style())
                .fill(palette.surface_container_low)
                .stroke(egui::Stroke::new(1.0, palette.primary_accent))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width((overlay_w - 16.0).max(100.0));
                    ui.set_max_width((overlay_w - 16.0).max(100.0));
                    ui.set_max_height((overlay_h - 16.0).max(64.0));
                    close_requested = render_tab_tree_contents(ui, shell, palette, result, true);
                });
        });

    let overlay_rect = area_resp.response.rect;
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::TAB_TREE_NODE_ID,
        overlay_rect,
    );

    let clicked_outside = was_open_before_nav
        && ctx.input(|input| {
            input.pointer.any_released()
                && input.pointer.interact_pos().is_some_and(|pos| {
                    !overlay_rect.contains(pos)
                        && toggle_button_rect.is_none_or(|toggle_rect| !toggle_rect.contains(pos))
                })
        });

    if close_requested || clicked_outside {
        shell.set_tab_drawer_open(false);
    }
}

/// Renders the hierarchical Tab Tree header, scrollable parent/child tab rows (with expand/collapse
/// chevrons for parent tabs and matching indent alignment for leaf tabs), and `+ New Tab` button.
///
/// When `show_close_button` is `true` (compact overlay drawer), renders a drawer close (`×`) button
/// and returns `true` if clicked. When `false` (docked desktop sidebar), renders a collapse (`«`)
/// button that calls [`HeadlessUiShell::toggle_tab_sidebar_collapsed`].
pub(super) fn render_tab_tree_contents(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    show_close_button: bool,
) -> bool {
    let target_px = responsive_min_target_px(shell);
    let total_tabs = shell.tab_tree().nodes.len();
    let mut close_drawer_clicked = false;
    let mut collapse_sidebar_clicked = false;
    let header_resp = ui.horizontal(|ui| {
        ui.strong("Tab Tree");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if show_close_button {
                if ui
                    .add_sized([target_px, target_px], egui::Button::new("×"))
                    .on_hover_text("Close Tab Drawer")
                    .clicked()
                {
                    close_drawer_clicked = true;
                }
            } else if ui
                .add_sized([target_px, target_px], egui::Button::new("«"))
                .on_hover_text("Collapse Tab Tree sidebar")
                .clicked()
            {
                collapse_sidebar_clicked = true;
            }
            let suffix = if total_tabs == 1 { "Tab" } else { "Tabs" };
            ui.weak(format!("{total_tabs} Open {suffix}"));
        });
    });
    if collapse_sidebar_clicked {
        shell.toggle_tab_sidebar_collapsed();
    }
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::TabTree,
        header_resp.response.rect,
    );
    ui.separator();

    let visible_tabs: Vec<(TabId, String, usize, bool, bool, bool)> = shell
        .tab_tree()
        .visible_nodes()
        .into_iter()
        .map(|n| {
            (
                n.tab_id,
                n.title.clone(),
                n.depth,
                n.active,
                n.has_children,
                n.expanded,
            )
        })
        .collect();

    let mut close_tab_id: Option<TabId> = None;
    let scroll_height = (ui.available_height() - (target_px + 16.0)).max(40.0);
    egui::ScrollArea::vertical()
        .max_height(scroll_height)
        .show(ui, |ui| {
            for (tab_id, title, depth, active, has_children, expanded) in visible_tabs {
                let indent_px = f32::from(u16::try_from(depth).unwrap_or(8).min(8)) * 14.0;
                ui.push_id(tab_id.0, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(indent_px);
                        if has_children {
                            let chevron = if expanded { "v" } else { ">" };
                            let hover = if expanded {
                                "Collapse child tabs"
                            } else {
                                "Expand child tabs"
                            };
                            if ui
                                .add_sized([target_px, target_px], egui::Button::new(chevron))
                                .on_hover_text(hover)
                                .clicked()
                            {
                                result.actions.push(ChromeRenderAction::ToggleTabExpanded {
                                    tab_id,
                                    expanded: !expanded,
                                });
                            }
                        } else {
                            let _ = ui.allocate_exact_size(
                                egui::vec2(target_px, target_px),
                                egui::Sense::hover(),
                            );
                        }
                        let display_title = if title.trim().is_empty() {
                            "New Tab".to_owned()
                        } else {
                            title
                        };
                        let tab_width = (ui.available_width() - target_px - 8.0).max(40.0);
                        let label = muted_selectable_text(&display_title, active, palette);
                        let tab_resp = ui
                            .add_sized(
                                [tab_width, target_px],
                                egui::Button::selectable(active, label).truncate(),
                            )
                            .on_hover_text(&display_title);
                        record_chrome_bounds(
                            ui,
                            shell,
                            result,
                            AccessKitBridge::tab_node_id(tab_id),
                            tab_resp.rect,
                        );
                        paint_focus_ring_if_focused(
                            ui,
                            shell,
                            palette,
                            ChromeFocusTarget::TabItem(tab_id),
                            tab_resp.rect,
                        );
                        if tab_resp.clicked() {
                            result.actions.push(ChromeRenderAction::SelectTab(tab_id));
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_sized([target_px, target_px], egui::Button::new("×"))
                                .on_hover_text("Close tab")
                                .clicked()
                            {
                                close_tab_id = Some(tab_id);
                            }
                        });
                    });
                });
            }
        });

    if let Some(tab_id) = close_tab_id {
        let _ = shell.close_tab(tab_id);
    }

    ui.separator();
    let new_tab_resp = ui.add_sized(
        [ui.available_width(), target_px.max(32.0)],
        egui::Button::new("+ New Tab"),
    );
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        new_tab_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::NewTabButton,
        new_tab_resp.rect,
    );
    if new_tab_resp.clicked() {
        let _ = shell.new_tab();
    }
    close_drawer_clicked
}
