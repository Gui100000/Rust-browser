//! Navigation buttons, compact tab triggers, address bar omnibox, bookmark toggle, and zoom badge.

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::keyboard::{record_chrome_bounds, url_bar_egui_id};
use crate::wgpu_host::theme::ChromePalette;

use super::super::{
    ChromeRenderAction, ChromeRenderResult, paint_focus_ring_if_focused, selectable_button_text,
};

/// Renders compact tab controls (when the sidebar is hidden or collapsed), brand label,
/// Back/Forward/Reload controls, HTTPS/URL lock indicator, omnibox address bar, bookmark toggle,
/// and viewport zoom reset badge.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_nav_and_url_controls(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
    two_row_mode: bool,
    is_compact: bool,
    show_compact_tab_controls: bool,
    target_px: f32,
) -> Option<egui::Rect> {
    let mut toggle_rect = None;

    if show_compact_tab_controls {
        let tabs_open = shell.is_tab_drawer_open();
        let tab_count = shell.tab_tree().nodes.len();
        let tabs_label = format!("Tabs ({tab_count})");
        let tabs_resp = ui
            .add(
                egui::Button::new(selectable_button_text(&tabs_label, tabs_open, palette))
                    .selected(tabs_open)
                    .min_size(egui::vec2(target_px, target_px)),
            )
            .on_hover_text(if shell.is_tab_sidebar_collapsed() {
                "Show Tab Tree sidebar"
            } else if tabs_open {
                "Close Tab Drawer"
            } else {
                "Open Tab Drawer"
            });
        toggle_rect = Some(tabs_resp.rect);
        if tabs_resp.clicked() {
            if shell.is_tab_sidebar_collapsed() {
                shell.toggle_tab_sidebar_collapsed();
            } else {
                shell.set_tab_drawer_open(!tabs_open);
            }
        }

        let new_tab_resp = ui
            .add(egui::Button::new("+ New Tab").min_size(egui::vec2(target_px, target_px)))
            .on_hover_text("Open a new tab");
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
    }

    if !is_compact {
        ui.strong("Rust-browser");
        ui.add_space(4.0);
    }

    let nav = shell.navigation_state();
    let back_resp = ui
        .add_enabled(
            nav.can_go_back,
            egui::Button::new("<").min_size(egui::vec2(target_px, target_px)),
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
            egui::Button::new(">").min_size(egui::vec2(target_px, target_px)),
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
        .add(egui::Button::new(reload_label).min_size(egui::vec2(target_px, target_px)))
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

    let zoom_pct = (shell.viewport_zoom() * 100.0).round() as u32;
    let show_zoom_badge = zoom_pct != 100;
    let zoom_badge_reserve = if show_zoom_badge {
        target_px.max(48.0) + ui.spacing().item_spacing.x
    } else {
        0.0
    };

    let mut url_draft = shell.url_bar().value.clone();
    let address_width = if two_row_mode {
        let bookmark_reserve = target_px + ui.spacing().item_spacing.x + zoom_badge_reserve + 8.0;
        let max_row_width = ui.max_rect().width().max(64.0);
        let min_url_width = (if is_compact { 64.0_f32 } else { 120.0_f32 }).min(max_row_width);
        (ui.available_width() - bookmark_reserve)
            .max(min_url_width)
            .min(max_row_width)
    } else {
        let target_extra = (target_px - 32.0).max(0.0) * 12.0;
        let right_reserve = if show_compact_tab_controls {
            980.0 + target_extra + zoom_badge_reserve
        } else {
            930.0 + target_extra + zoom_badge_reserve
        };
        (ui.available_width() - right_reserve).max(100.0)
    };
    let url_resp = ui.add_sized(
        [address_width, target_px.max(28.0)],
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
            .min_size(egui::vec2(target_px, target_px)),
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

    if show_zoom_badge {
        let badge_label = format!("{zoom_pct}%");
        if ui
            .add(
                egui::Button::new(selectable_button_text(&badge_label, true, palette))
                    .selected(true)
                    .min_size(egui::vec2(target_px.max(44.0), target_px)),
            )
            .on_hover_text("Page zoom level — click or press Ctrl+0 to reset to 100%")
            .clicked()
        {
            result.actions.push(ChromeRenderAction::ResetViewportZoom);
        }
    }

    toggle_rect
}
