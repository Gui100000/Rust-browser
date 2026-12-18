//! Settings drawer sections for Pre-Authorization Grant management, Scoped Clear Browsing Data,
//! and Optional Detached Background Mode.
//!
//! Extracted from [`super::drawers`] to keep every desktop UI module concise and readable.

use browser_core::ClearBrowsingDataScope;

use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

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
    render_pre_auth_grants_section(ui, shell, result);
    ui.add_space(8.0);
    ui.separator();
    render_clear_browsing_data_section(ui, drawer_state, result);
    ui.add_space(8.0);
    ui.separator();
    render_detached_background_mode_section(ui, result);
}

fn render_pre_auth_grants_section(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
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
                if ui
                    .add(
                        egui::Button::new("Revoke")
                            .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
                    )
                    .on_hover_text("Revoke this pre-authorization grant and clear its cookies")
                    .clicked()
                {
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
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Clear Browsing Data");
    let scope: &mut ClearBrowsingDataScope = &mut drawer_state.clear_data_scope;
    ui.checkbox(&mut scope.history, "Browsing history");
    ui.checkbox(&mut scope.cookies, "Cookies & OAuth vault");
    ui.checkbox(&mut scope.storage, "Site storage & partitions");
    ui.checkbox(&mut scope.cache, "HTTP & rendering cache");
    ui.checkbox(&mut scope.open_tabs, "Close all open tabs");

    let selected_scope = *scope;
    let can_clear = !selected_scope.is_empty();
    if ui
        .add_enabled(
            can_clear,
            egui::Button::new("Clear Selected Data")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text("Erase the selected browsing data categories")
        .clicked()
    {
        result
            .actions
            .push(ChromeRenderAction::ClearBrowsingData(selected_scope));
    }
}

fn render_detached_background_mode_section(
    ui: &mut egui::Ui,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Detached Background Mode");
    ui.small(
        "Top-bar Headless mode keeps this window open. Detach closes the window while keeping tabs alive behind a local 127.0.0.1 recovery bridge.",
    );
    if ui
        .add(
            egui::Button::new("Detach Window to Background")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text(
            "Detach the desktop window into background mode (re-attach or shut down via local 127.0.0.1 bridge)",
        )
        .clicked()
    {
        result.actions.push(ChromeRenderAction::DetachToBackground);
    }
}
