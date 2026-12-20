//! Settings drawer sections for Pre-Authorization Grant management, Scoped Clear Browsing Data,
//! and Optional Detached Background Mode.
//!
//! Extracted from [`super::drawers`] to keep every desktop UI module concise and readable.

use browser_core::ClearBrowsingDataScope;

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 interactive target size in logical pixels.
const MIN_SETTINGS_TARGET_PX: f32 = 24.0;

/// Renders the active pre-authorization grants list, scoped Clear Browsing Data controls, and
/// optional Detached Background Mode trigger inside the Settings drawer.
pub(crate) fn render_settings_privacy_and_background_sections(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    render_pre_auth_grants_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(8.0);
    ui.separator();
    render_clear_browsing_data_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(8.0);
    ui.separator();
    render_detached_background_mode_section(ui, shell, &palette, drawer_state, result);
}

fn render_pre_auth_grants_section(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Active Pre-Authorization Grants");
    let grants = shell.pre_auth_grants();
    if grants.is_empty() {
        ui.weak("No active agent pre-authorization grants.");
        return;
    }

    for grant in grants {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.strong(&grant.origin);
                ui.small(format!(
                    "{} | {} | max risk: {}",
                    grant.action_kind, grant.duration_label, grant.max_risk_label
                ));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let revoke_resp = ui
                    .add(
                        egui::Button::new("Revoke")
                            .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
                    )
                    .on_hover_text("Revoke this pre-authorization grant and clear its cookies");
                drawer_state.record_focusable_response(ui, shell, palette, &revoke_resp);
                if revoke_resp.clicked() {
                    result
                        .actions
                        .push(ChromeRenderAction::RevokePreAuthorization(
                            grant.grant_id.clone(),
                        ));
                }
            });
        });
        ui.separator();
    }
}

fn render_clear_browsing_data_section(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Clear Browsing Data");
    let mut scope: ClearBrowsingDataScope = drawer_state.clear_data_scope;
    for (flag, label) in [
        (&mut scope.history, "Browsing history"),
        (&mut scope.cookies, "Cookies & OAuth vault"),
        (&mut scope.storage, "Site storage & partitions"),
        (&mut scope.cache, "HTTP & rendering cache"),
        (&mut scope.open_tabs, "Close all open tabs"),
    ] {
        let cb_resp = ui.checkbox(flag, label);
        drawer_state.record_focusable_response(ui, shell, palette, &cb_resp);
    }
    drawer_state.clear_data_scope = scope;

    let selected_scope = scope;
    let can_clear = !selected_scope.is_empty();
    let clear_resp = ui
        .add_enabled(
            can_clear,
            egui::Button::new("Clear Selected Data")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text("Erase the selected browsing data categories");
    drawer_state.record_focusable_response(ui, shell, palette, &clear_resp);
    if clear_resp.clicked() {
        result
            .actions
            .push(ChromeRenderAction::ClearBrowsingData(selected_scope));
    }
}

fn render_detached_background_mode_section(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Detached Background Mode");
    ui.small(
        "Top-bar Headless mode keeps this window open. Detach closes the window while keeping tabs alive behind a local 127.0.0.1 recovery bridge.",
    );
    let detach_resp = ui
        .add(
            egui::Button::new("Detach Window to Background")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text(
            "Detach the desktop window into background mode (re-attach or shut down via local 127.0.0.1 bridge)",
        );
    drawer_state.record_focusable_response(ui, shell, palette, &detach_resp);
    if detach_resp.clicked() {
        result.actions.push(ChromeRenderAction::DetachToBackground);
    }
}
