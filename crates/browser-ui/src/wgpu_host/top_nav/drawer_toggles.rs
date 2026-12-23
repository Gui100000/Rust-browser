//! Drawer toggle buttons and compact overflow `More` menu for the top navigation bar.

use crate::accessibility::ChromeFocusTarget;
use crate::browsing::BrowserDrawerKind;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::theme::ChromePalette;

use super::super::selectable_button_text;

/// Renders the compact `More` overflow menu containing utility drawers, tab context, and host
/// drawer toggles on narrow split-screen and phone viewports.
pub(super) fn render_compact_more_menu(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    target_px: f32,
) {
    let any_drawer_open = drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
        || shell.is_tab_context_panel_open()
        || shell.active_drawer().is_some();
    let more_button = egui::Button::new(selectable_button_text("More", any_drawer_open, palette))
        .selected(any_drawer_open)
        .min_size(egui::vec2(target_px, target_px));
    egui::containers::menu::MenuButton::from_button(more_button).ui(ui, |ui| {
        render_utility_drawer_toggles(ui, shell, palette, drawer_state, false, target_px);
        render_tab_context_toggle(ui, shell, palette, drawer_state, target_px);
        ui.separator();
        render_host_drawer_toggles(ui, shell, palette, drawer_state, false, target_px);
    });
}

/// Renders the Media Editor, File Metadata Inspector, and Settings drawer toggle buttons.
pub(super) fn render_host_drawer_toggles(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    reverse_for_rtl: bool,
    target_px: f32,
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
                    .min_size(egui::vec2(target_px, target_px)),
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

/// Renders the Dual/Secondary Per-Tab Context (`Ctx`) drawer toggle button.
pub(super) fn render_tab_context_toggle(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    target_px: f32,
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
                .min_size(egui::vec2(target_px, target_px)),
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

/// Renders the Bookmarks, History, Downloads, AI Inspector, and Action Log drawer toggle buttons.
pub(super) fn render_utility_drawer_toggles(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    reverse_for_rtl: bool,
    target_px: f32,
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
                    .min_size(egui::vec2(target_px, target_px)),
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
