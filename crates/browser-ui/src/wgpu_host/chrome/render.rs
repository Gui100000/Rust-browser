//! Multi-pane desktop and responsive mobile chrome orchestration for `egui 0.38`.

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget, FocusVisibleMode};
use crate::browsing::BrowserDrawerKind;
use crate::host::SurfaceAttachmentState;
use crate::layout::{ChromePlacement, LayoutMode};
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::drawers::{
    ChromeDrawerInputState, render_settings_drawer, render_utility_drawer,
};
use crate::wgpu_host::keyboard::{
    record_chrome_bounds, route_desktop_keyboard_events, sync_egui_focus_from_shell,
};
use crate::wgpu_host::media_and_metadata::{
    render_media_editor_drawer, render_metadata_inspector_drawer,
};
use crate::wgpu_host::mode_chrome::{
    render_active_mode_banner, top_bar_frame, viewport_panel_frame,
};
use crate::wgpu_host::tab_context::render_tab_context_drawer;
use crate::wgpu_host::theme::ChromePalette;
use crate::wgpu_host::viewport::ViewportSurfaceBinding;

use super::{
    ChromeRenderResult, apply_desktop_theme, find_bar, nav_bar, paint_focus_ring, top_nav,
    viewport_chrome,
};

/// Renders the complete multi-pane desktop browser chrome directly from [`HeadlessUiShell`] state.
///
/// This function is pure `egui 0.38` UI construction and runs identically inside a live `wgpu 30`
/// window or inside a headless `egui::Context::run_ui` CI test.
pub fn render_desktop_chrome(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
    drawer_state: &mut ChromeDrawerInputState,
) -> ChromeRenderResult {
    let palette = apply_desktop_theme(ui.ctx(), shell);

    let mut result = ChromeRenderResult {
        compatibility_notice_count: shell.compatibility_notices().len(),
        ..ChromeRenderResult::default()
    };

    let keyboard_moved_focus = route_desktop_keyboard_events(ui, shell, drawer_state, &mut result);
    record_chrome_bounds(
        ui,
        shell,
        &mut result,
        AccessKitBridge::ROOT_NODE_ID,
        ui.ctx().content_rect(),
    );

    let layout = shell.layout();
    let font_scale = shell.settings().sanitized_font_scale().max(0.5);
    let safe_left = nav_bar::safe_area_inset_i8(layout.safe_area.left, font_scale);
    let safe_right = nav_bar::safe_area_inset_i8(layout.safe_area.right, font_scale);
    let safe_top = nav_bar::safe_area_inset_i8(layout.safe_area.top, font_scale);
    let safe_bottom = nav_bar::safe_area_inset_i8(layout.safe_area.bottom, font_scale);
    let content_rect = ui.ctx().content_rect();
    let was_tab_drawer_open = shell.is_tab_drawer_open();

    // 1. Primary Navigation Bar (top on desktop/tablet, bottom-reachable on compact phone)
    let mut tab_drawer_toggle_rect: Option<egui::Rect> = None;
    match layout.chrome_placement {
        ChromePlacement::TopAddressBar => {
            let nav_frame = nav_bar::apply_safe_area_margins(
                top_bar_frame(ui, shell, &palette),
                safe_left,
                safe_right,
                safe_top,
                0,
            );
            egui::Panel::top("rust_browser_top_bar")
                .frame(nav_frame)
                .show(ui, |ui| {
                    tab_drawer_toggle_rect = render_top_nav_bar(
                        ui,
                        shell,
                        &palette,
                        drawer_state,
                        &mut result,
                        keyboard_moved_focus,
                    );
                });
        }
        ChromePlacement::BottomReachableBar => {
            let nav_frame = nav_bar::apply_safe_area_margins(
                top_bar_frame(ui, shell, &palette),
                safe_left,
                safe_right,
                0,
                safe_bottom,
            );
            let default_bar_h = (layout.chrome_bar_rect.height as f32 / font_scale)
                .max(48.0)
                .min((content_rect.height() * 0.45).max(48.0));
            egui::Panel::bottom("rust_browser_bottom_bar")
                .default_size(default_bar_h)
                .frame(nav_frame)
                .show(ui, |ui| {
                    tab_drawer_toggle_rect = render_top_nav_bar(
                        ui,
                        shell,
                        &palette,
                        drawer_state,
                        &mut result,
                        keyboard_moved_focus,
                    );
                });
        }
    }

    // 1b. Dedicated AI Agent / Headless Grounding / Waiting-for-Human mode banner
    result.active_mode_banner_visible =
        render_active_mode_banner(ui, shell, &palette, drawer_state, &mut result);

    // 2. Non-blocking CompatibilityNotice banners (never steal keyboard focus)
    if !shell.compatibility_notices().is_empty() {
        egui::Panel::top("rust_browser_compatibility_notices")
            .frame(nav_bar::apply_safe_area_margins(
                egui::Frame::side_top_panel(ui.style())
                    .fill(palette.notice_bg)
                    .stroke(egui::Stroke::new(1.0, palette.notice_border))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
                safe_left,
                safe_right,
                0,
                0,
            ))
            .show(ui, |ui| {
                for notice in shell.compatibility_notices() {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("Compatibility notice ({}):", notice.feature));
                        ui.label(&notice.message);
                        ui.weak(&notice.non_circumvention_disclosure);
                    });
                }
            });
    }

    // 3. Bottom Status Bar (GPU/CPU surface status + Accessibility Tree status)
    let status_bottom_inset = match layout.chrome_placement {
        ChromePlacement::TopAddressBar => safe_bottom,
        ChromePlacement::BottomReachableBar => 0,
    };
    let status_panel = egui::Panel::bottom("rust_browser_status_bar")
        .frame(nav_bar::apply_safe_area_margins(
            egui::Frame::side_top_panel(ui.style())
                .fill(palette.surface_container_low)
                .inner_margin(egui::Margin::symmetric(12, 4)),
            safe_left,
            safe_right,
            0,
            status_bottom_inset,
        ))
        .show(ui, |ui| {
            render_status_bar(ui, shell, &palette, attachment, viewport_binding);
        });
    record_chrome_bounds(
        ui,
        shell,
        &mut result,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
        status_panel.response.rect,
    );

    // 4. Left Vertical Tab Tree Sidebar (clamped from ResponsiveLayout::tab_sidebar_rect)
    if layout.show_tab_sidebar && !shell.is_tab_sidebar_collapsed() {
        let (default_w, min_w, max_w) =
            nav_bar::clamped_sidebar_widths(content_rect.width(), &layout, font_scale);
        let sidebar_top_inset = match layout.chrome_placement {
            ChromePlacement::TopAddressBar => 0,
            ChromePlacement::BottomReachableBar => safe_top,
        };
        let tab_panel = egui::Panel::left("rust_browser_tab_tree_sidebar")
            .default_size(default_w)
            .min_size(min_w)
            .max_size(max_w)
            .frame(nav_bar::apply_safe_area_margins(
                egui::Frame::side_top_panel(ui.style())
                    .fill(palette.surface_container_low)
                    .inner_margin(egui::Margin::same(8)),
                safe_left,
                0,
                sidebar_top_inset,
                0,
            ))
            .show(ui, |ui| {
                let _ = nav_bar::render_tab_tree_contents(ui, shell, &palette, &mut result, false);
            });
        record_chrome_bounds(
            ui,
            shell,
            &mut result,
            AccessKitBridge::TAB_TREE_NODE_ID,
            tab_panel.response.rect,
        );
    }

    // 5. Collapsible Drawer (right pane on Desktop/Tablet, bottom sheet on PhoneCompactSinglePane)
    let active_drawer = shell.active_drawer();
    let tab_context_open = shell.is_tab_context_panel_open();
    if drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
        || tab_context_open
        || active_drawer.is_some()
    {
        result.right_drawer_visible = true;
        drawer_state.begin_drawer_focus_frame();
        let drawer_rect = if layout.mode == LayoutMode::PhoneCompactSinglePane {
            let (default_h, min_h, max_h) =
                nav_bar::clamped_bottom_sheet_heights(content_rect.height(), &layout, font_scale);
            egui::Panel::bottom("rust_browser_bottom_sheet_drawer")
                .default_size(default_h)
                .min_size(min_h)
                .max_size(max_h)
                .frame(nav_bar::apply_safe_area_margins(
                    egui::Frame::side_top_panel(ui.style())
                        .fill(palette.surface_container_low)
                        .inner_margin(egui::Margin::same(10)),
                    safe_left,
                    safe_right,
                    0,
                    0,
                ))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("rust_browser_bottom_sheet_scroll")
                        .show(ui, |ui| {
                            render_active_drawer_body(
                                ui,
                                shell,
                                drawer_state,
                                active_drawer,
                                tab_context_open,
                                &mut result,
                            );
                        });
                })
                .response
                .rect
        } else {
            let (default_w, min_w, max_w) =
                nav_bar::clamped_right_drawer_widths(content_rect.width(), &layout, font_scale);
            let drawer_top_inset = match layout.chrome_placement {
                ChromePlacement::TopAddressBar => 0,
                ChromePlacement::BottomReachableBar => safe_top,
            };
            egui::Panel::right("rust_browser_right_drawer")
                .default_size(default_w)
                .min_size(min_w)
                .max_size(max_w)
                .frame(nav_bar::apply_safe_area_margins(
                    egui::Frame::side_top_panel(ui.style())
                        .fill(palette.surface_container_low)
                        .inner_margin(egui::Margin::same(12)),
                    0,
                    safe_right,
                    drawer_top_inset,
                    0,
                ))
                .show(ui, |ui| {
                    render_active_drawer_body(
                        ui,
                        shell,
                        drawer_state,
                        active_drawer,
                        tab_context_open,
                        &mut result,
                    );
                })
                .response
                .rect
        };
        let drawer_node_id = if drawer_state.settings_open {
            Some(AccessKitBridge::SETTINGS_PANEL_NODE_ID)
        } else if drawer_state.media_editor_open {
            Some(AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID)
        } else if drawer_state.metadata_inspector_open {
            Some(AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID)
        } else if tab_context_open {
            Some(AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID)
        } else {
            active_drawer.map(|d| match d {
                BrowserDrawerKind::Bookmarks => AccessKitBridge::BOOKMARKS_DRAWER_NODE_ID,
                BrowserDrawerKind::History => AccessKitBridge::HISTORY_DRAWER_NODE_ID,
                BrowserDrawerKind::Downloads => AccessKitBridge::DOWNLOADS_DRAWER_NODE_ID,
                BrowserDrawerKind::AiInspector => AccessKitBridge::AI_INSPECTOR_PANEL_NODE_ID,
                BrowserDrawerKind::ActionLog => AccessKitBridge::ACTION_LOG_PANEL_NODE_ID,
            })
        };
        if let Some(node_id) = drawer_node_id {
            record_chrome_bounds(ui, shell, &mut result, node_id, drawer_rect);
        }
    } else {
        drawer_state.clear_drawer_focus_frame();
    }

    // 6. Central Web Content Viewport
    let viewport_top_inset = match layout.chrome_placement {
        ChromePlacement::TopAddressBar => 0,
        ChromePlacement::BottomReachableBar => safe_top,
    };
    egui::CentralPanel::default()
        .frame(nav_bar::apply_safe_area_margins(
            viewport_panel_frame(ui, shell, &palette),
            0,
            0,
            viewport_top_inset,
            0,
        ))
        .show(ui, |ui| {
            let rect = ui.available_rect_before_wrap();
            result.viewport_rect_points =
                Some([rect.min.x, rect.min.y, rect.width(), rect.height()]);
            record_chrome_bounds(
                ui,
                shell,
                &mut result,
                AccessKitBridge::WEB_VIEWPORT_NODE_ID,
                rect,
            );
            render_central_viewport(ui, shell, viewport_binding, &mut result);
            if shell.focus_state().focus_visible == FocusVisibleMode::Keyboard
                && shell.focus_state().active_target == ChromeFocusTarget::WebViewport
                && rect.width() > 8.0
                && rect.height() > 8.0
            {
                paint_focus_ring(ui, &palette, rect.shrink(4.0));
            }
        });

    // 6b. Compact Slide-Over Tab Drawer Overlay (when sidebar is hidden and drawer is open)
    nav_bar::render_tab_drawer_overlay(
        ui,
        shell,
        &palette,
        &mut result,
        was_tab_drawer_open,
        tab_drawer_toggle_rect,
    );

    // 6c. Non-blocking floating Find-in-Page bar (strictly below SafetyPromptModel priority)
    find_bar::render_find_in_page_overlay(
        ui.ctx(),
        shell,
        &palette,
        result.viewport_rect_points,
        &mut result,
    );

    // 7. Blocking SafetyPromptModel Modal Overlay (Granular Pre-Auth / Taint / Handoff)
    if shell.active_safety_prompt().is_some() {
        result.safety_prompt_visible = true;
        render_safety_prompt_modal(ui.ctx(), shell, &palette, &mut result);
    }

    if keyboard_moved_focus {
        sync_egui_focus_from_shell(ui.ctx(), shell, drawer_state);
    }

    result
}

fn render_active_drawer_body(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    active_drawer: Option<BrowserDrawerKind>,
    tab_context_open: bool,
    result: &mut ChromeRenderResult,
) {
    if drawer_state.settings_open {
        render_settings_drawer(ui, shell, drawer_state, result);
    } else if drawer_state.media_editor_open {
        render_media_editor_drawer(ui, shell, drawer_state, result);
    } else if drawer_state.metadata_inspector_open {
        render_metadata_inspector_drawer(ui, shell, drawer_state, result);
    } else if tab_context_open {
        render_tab_context_drawer(ui, shell, drawer_state, result);
    } else if let Some(drawer) = active_drawer {
        render_utility_drawer(ui, shell, drawer, drawer_state, result);
    }
}

fn render_top_nav_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
) -> Option<egui::Rect> {
    top_nav::render_top_nav_bar(
        ui,
        shell,
        palette,
        drawer_state,
        result,
        keyboard_moved_focus,
    )
}

fn render_central_viewport(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    viewport_binding: Option<ViewportSurfaceBinding>,
    result: &mut ChromeRenderResult,
) {
    viewport_chrome::render_central_viewport(ui, shell, viewport_binding, result);
}

fn render_safety_prompt_modal(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
) {
    crate::wgpu_host::safety_prompt::render_safety_prompt_modal(ctx, shell, palette, result);
}

fn render_status_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
) {
    crate::wgpu_host::safety_prompt::render_status_bar(
        ui,
        shell,
        palette,
        attachment,
        viewport_binding,
    );
}
