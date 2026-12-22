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
/// Maximum byte length rendered in the read-only encrypted bundle export preview.
const MAX_BUNDLE_PREVIEW_BYTES: usize = 8 * 1024;

/// Renders the active pre-authorization grants list, scoped Clear Browsing Data controls,
/// encrypted profile migration backup/restore controls, and optional Detached Background Mode
/// trigger inside the Settings drawer.
pub(crate) fn render_settings_privacy_and_background_sections(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    render_pre_auth_grants_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(4.0);
    ui.separator();
    render_clear_browsing_data_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(4.0);
    ui.separator();
    render_detached_background_mode_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(4.0);
    ui.separator();
    render_encrypted_profile_migration_section(ui, shell, &palette, drawer_state, result);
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
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = ui.spacing().interact_size.y.max(MIN_SETTINGS_TARGET_PX);
        ui.spacing_mut().item_spacing.y = ui.spacing().item_spacing.y.min(2.0);
        for (flag, label, hover_text) in [
            (
                &mut scope.history,
                "Browsing history (keeps open tabs)",
                "Erase saved browsing history and migration backups without closing open tabs",
            ),
            (
                &mut scope.cookies,
                "Cookies & OAuth vault",
                "Clear site cookies and saved OAuth tokens",
            ),
            (
                &mut scope.storage,
                "Site storage & partitions",
                "Clear saved site storage and reset tab storage partitions",
            ),
            (
                &mut scope.cache,
                "HTTP & rendering cache",
                "Clear cached page data and rendering caches",
            ),
            (
                &mut scope.open_tabs,
                "Close all open tabs (optional)",
                "Close every currently open tab; unchecked by default so open tabs stay open",
            ),
        ] {
            let cb_resp = ui.checkbox(flag, label).on_hover_text(hover_text);
            drawer_state.record_focusable_response(ui, shell, palette, &cb_resp);
        }
    });
    drawer_state.clear_data_scope = scope;

    let selected_scope = scope;
    let can_clear = !selected_scope.is_empty();
    let clear_resp = ui
        .add_enabled(
            can_clear,
            egui::Button::new("Clear Selected Data")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text("Erase the selected browsing data categories and their migration backups");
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

fn render_encrypted_profile_migration_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Encrypted Profile Backup & Restore");
    ui.small(
        "Encrypts selected categories with Argon2id + XChaCha20Poly1305. Passphrases are never logged.",
    );
    let mut include_bookmarks = drawer_state.migration_include_bookmarks;
    let mut include_history = drawer_state.migration_include_history;
    let mut include_settings = drawer_state.migration_include_settings;
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = ui.spacing().interact_size.y.max(MIN_SETTINGS_TARGET_PX);
        ui.spacing_mut().item_spacing.y = ui.spacing().item_spacing.y.min(2.0);
        for (flag, label) in [
            (&mut include_bookmarks, "Bookmarks"),
            (&mut include_history, "Browsing history"),
            (&mut include_settings, "Settings"),
        ] {
            let cb_resp = ui.checkbox(flag, label);
            drawer_state.record_focusable_response(ui, shell, palette, &cb_resp);
        }
    });
    drawer_state.migration_include_bookmarks = include_bookmarks;
    drawer_state.migration_include_history = include_history;
    drawer_state.migration_include_settings = include_settings;

    let pass_resp = ui.add_sized(
        [ui.available_width().max(120.0), MIN_SETTINGS_TARGET_PX],
        egui::TextEdit::singleline(&mut drawer_state.migration_passphrase_draft)
            .password(true)
            .hint_text("Encryption passphrase..."),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &pass_resp);

    let has_passphrase = !drawer_state.migration_passphrase_draft.is_empty();
    let any_category = drawer_state.migration_include_bookmarks
        || drawer_state.migration_include_history
        || drawer_state.migration_include_settings;
    let export_resp = ui
        .add_enabled(
            has_passphrase && any_category,
            egui::Button::new("Export Encrypted Bundle")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text("Create an Argon2id + XChaCha20Poly1305 encrypted profile backup");
    drawer_state.record_focusable_response(ui, shell, palette, &export_resp);
    if export_resp.clicked() && has_passphrase && any_category {
        let passphrase = std::mem::take(&mut drawer_state.migration_passphrase_draft);
        result
            .actions
            .push(ChromeRenderAction::ExportEncryptedBundle {
                passphrase,
                include_bookmarks: drawer_state.migration_include_bookmarks,
                include_history: drawer_state.migration_include_history,
                include_settings: drawer_state.migration_include_settings,
            });
    }

    let bundle_edit_resp = ui.add_sized(
        [ui.available_width().max(120.0), MIN_SETTINGS_TARGET_PX],
        egui::TextEdit::singleline(&mut drawer_state.migration_bundle_draft)
            .hint_text("Paste encrypted bundle JSON to restore..."),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &bundle_edit_resp);

    let has_bundle = !drawer_state.migration_bundle_draft.trim().is_empty();
    let has_passphrase_for_import = !drawer_state.migration_passphrase_draft.is_empty();
    let import_resp = ui
        .add_enabled(
            has_bundle && has_passphrase_for_import && any_category,
            egui::Button::new("Import Encrypted Bundle")
                .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
        )
        .on_hover_text("Decrypt and restore selected categories from the pasted bundle");
    drawer_state.record_focusable_response(ui, shell, palette, &import_resp);
    if import_resp.clicked() && has_bundle && has_passphrase_for_import && any_category {
        let payload = std::mem::take(&mut drawer_state.migration_bundle_draft);
        let passphrase = std::mem::take(&mut drawer_state.migration_passphrase_draft);
        result
            .actions
            .push(ChromeRenderAction::ImportEncryptedBundle {
                payload,
                passphrase,
                include_bookmarks: drawer_state.migration_include_bookmarks,
                include_history: drawer_state.migration_include_history,
                include_settings: drawer_state.migration_include_settings,
            });
    }

    if let Some(status) = shell.migration_feedback().bundle_status.as_deref() {
        ui.small(status);
    }

    let mut clear_export = false;
    if let Some(payload) = shell.migration_feedback().bundle_export.as_deref() {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong(format!("Encrypted Bundle ({} bytes)", payload.len()));
            let clear_resp = ui.add(
                egui::Button::new("Clear")
                    .min_size(egui::vec2(MIN_SETTINGS_TARGET_PX, MIN_SETTINGS_TARGET_PX)),
            );
            drawer_state.record_focusable_response(ui, shell, palette, &clear_resp);
            if clear_resp.clicked() {
                clear_export = true;
            }
        });
        let (mut preview_slice, truncated) =
            truncate_utf8_prefix(payload, MAX_BUNDLE_PREVIEW_BYTES);
        egui::ScrollArea::vertical()
            .id_salt("settings_encrypted_bundle_export_scroll")
            .max_height(84.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut preview_slice)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .interactive(false),
                );
            });
        if truncated {
            ui.weak(format!(
                "Preview truncated to {} of {} bytes.",
                preview_slice.len(),
                payload.len()
            ));
        }
    }
    if clear_export {
        shell.migration_feedback_mut().bundle_export = None;
    }
}

fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}
