//! Right-hand collapsible `egui 0.38` drawer for per-tab Dual/Secondary Browser Context
//! controls (`TabContextMode`, per-tab agent settings, Human -> Agent selective copy, and
//! un-bypassable Terminal Sandbox & HITL Gate status banner).

use browser_core::{SelectiveCopyItem, TabContextMode};

use crate::accessibility::ChromeFocusTarget;
use crate::shell::HeadlessUiShell;
use crate::tab_context_ui::{
    HITL_TERMINAL_GATE_INVARIANT_LABEL, SANDBOX_AND_HITL_INVARIANT_BADGE,
    TERMINAL_SANDBOX_INVARIANT_LABEL,
};
use crate::wgpu_host::chrome::{ChromeRenderResult, paint_focus_ring_if_focused};
use crate::wgpu_host::drawers::ChromeDrawerInputState;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// Renders the Dual/Secondary Per-Tab Context controls drawer driven from [`HeadlessUiShell`].
pub(crate) fn render_tab_context_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    _result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let header_resp = ui.horizontal(|ui| {
        ui.heading("Dual Tab Context");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let close_resp = ui
                .add_sized([MIN_TARGET_PX, MIN_TARGET_PX], egui::Button::new("×"))
                .on_hover_text("Close Dual Tab Context panel");
            drawer_state.record_focusable_response(ui, shell, &palette, &close_resp);
            if close_resp.clicked() {
                shell.close_tab_context_panel();
            }
        });
    });
    paint_focus_ring_if_focused(
        ui,
        shell,
        &palette,
        ChromeFocusTarget::TabContextPanel,
        header_resp.response.rect,
    );
    ui.separator();

    let mode = shell.tab_context_panel().active_mode();
    let mode_badge = shell.tab_context_panel().active_mode_badge();
    let mode_color = match mode {
        TabContextMode::DualIsolated => palette.primary_accent,
        TabContextMode::UnifiedShared => palette.error_text,
    };

    // 1. Mode badge + Un-bypassable Terminal Sandbox & HITL Gate invariant banner.
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Context Mode:");
            ui.colored_label(mode_color, mode_badge);
        });
        ui.add_space(4.0);
        ui.colored_label(palette.status_positive, SANDBOX_AND_HITL_INVARIANT_BADGE);
        ui.weak(TERMINAL_SANDBOX_INVARIANT_LABEL);
        ui.weak(HITL_TERMINAL_GATE_INVARIANT_LABEL);
    });

    if let Some(err) = shell.tab_context_panel().last_error.clone() {
        ui.add_space(4.0);
        ui.colored_label(palette.error_text, format!("Error: {err}"));
    }

    let Some(active_tab_id) = shell.tab_context_panel().active_tab_id else {
        ui.add_space(8.0);
        ui.weak("No active tab selected.");
        return;
    };

    ui.add_space(6.0);
    ui.weak(format!("Active Tab ID: {}", active_tab_id.0));

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 2. Toggle DualIsolated <-> UnifiedShared with explicit risk acknowledgment.
        ui.separator();
        ui.strong("Isolation Mode Toggle");
        match mode {
            TabContextMode::DualIsolated => {
                ui.weak("Opting into Unified Shared shares this tab's browsing context with the agent at your own risk.");
                let mut risk_ack = shell.tab_context_panel().risk_ack_draft.clone();
                let risk_resp = ui.add(
                    egui::TextEdit::singleline(&mut risk_ack)
                        .hint_text("Type risk acknowledgment confirmation..."),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &risk_resp);
                if risk_resp.changed() {
                    shell.tab_context_panel_mut().risk_ack_draft = risk_ack.clone();
                }
                let can_opt_in = !risk_ack.trim().is_empty();
                let opt_in_resp = ui.add_enabled(
                    can_opt_in,
                    egui::Button::new("Opt in to Unified Shared")
                        .min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &opt_in_resp);
                if opt_in_resp.clicked()
                    && let Ok((_, cmd)) = shell
                        .tab_context_panel_mut()
                        .apply_opt_in_unified_shared(risk_ack)
                {
                    shell.push_tab_context_command(cmd);
                }
            }
            TabContextMode::UnifiedShared => {
                if let Some(ack) = shell
                    .tab_context_panel()
                    .active_context()
                    .and_then(|ctx| ctx.unified_risk_ack())
                {
                    ui.weak(format!("Acknowledged risk: {}", ack.acknowledgment_note));
                }
                let restore_resp = ui.add(
                    egui::Button::new("Restore Dual Isolated (Default)")
                        .min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
                );
                drawer_state.record_focusable_response(ui, shell, &palette, &restore_resp);
                if restore_resp.clicked()
                    && let Ok(cmd) = shell.tab_context_panel_mut().apply_restore_dual_isolated()
                {
                    shell.push_tab_context_command(cmd);
                }
            }
        }

        // 3. Per-Tab Agent Settings Inspector & Editor.
        ui.add_space(8.0);
        ui.separator();
        ui.strong("Per-Tab Agent Settings");
        let existing_settings: Vec<(String, String)> = shell
            .tab_context_panel()
            .active_context()
            .map(|ctx| {
                ctx.agent_profile()
                    .settings
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut remove_key: Option<String> = None;
        if existing_settings.is_empty() {
            ui.weak("No isolated agent settings configured for this tab.");
        } else {
            for (k, v) in existing_settings {
                ui.horizontal(|ui| {
                    ui.strong(&k);
                    ui.label(format!("= {v}"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let remove_resp = ui
                            .add_sized([MIN_TARGET_PX, MIN_TARGET_PX], egui::Button::new("×"))
                            .on_hover_text("Remove agent setting");
                        drawer_state.record_focusable_response(ui, shell, &palette, &remove_resp);
                        if remove_resp.clicked() {
                            remove_key = Some(k.clone());
                        }
                    });
                });
            }
        }
        if let Some(key) = remove_key
            && let Ok(cmd) = shell.tab_context_panel_mut().apply_remove_agent_setting(&key)
        {
            shell.push_tab_context_command(cmd);
        }

        let mut key_draft = shell.tab_context_panel().setting_key_draft.clone();
        let mut val_draft = shell.tab_context_panel().setting_value_draft.clone();
        let key_resp = ui.add(egui::TextEdit::singleline(&mut key_draft).hint_text("Setting key..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &key_resp);
        if key_resp.changed() {
            shell.tab_context_panel_mut().setting_key_draft = key_draft.clone();
        }
        let val_resp =
            ui.add(egui::TextEdit::singleline(&mut val_draft).hint_text("Setting value..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &val_resp);
        if val_resp.changed() {
            shell.tab_context_panel_mut().setting_value_draft = val_draft.clone();
        }
        ui.horizontal_wrapped(|ui| {
            let can_save = !key_draft.trim().is_empty();
            let save_resp = ui.add_enabled(
                can_save,
                egui::Button::new("Save Setting").min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &save_resp);
            if save_resp.clicked()
                && let Ok(cmd) = shell
                    .tab_context_panel_mut()
                    .apply_set_agent_setting(key_draft.clone(), val_draft.clone())
            {
                shell.tab_context_panel_mut().setting_key_draft.clear();
                shell.tab_context_panel_mut().setting_value_draft.clear();
                shell.push_tab_context_command(cmd);
            }
            let copy_setting_resp = ui.add_enabled(
                can_save,
                egui::Button::new("Copy Setting -> Agent")
                    .min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &copy_setting_resp);
            if copy_setting_resp.clicked()
                && let Ok((_, cmd)) = shell.tab_context_panel_mut().apply_selective_copy(
                    SelectiveCopyItem::Setting {
                        key: key_draft,
                        value: val_draft,
                    },
                )
            {
                shell.tab_context_panel_mut().setting_key_draft.clear();
                shell.tab_context_panel_mut().setting_value_draft.clear();
                shell.push_tab_context_command(cmd);
            }
        });

        // 4. Selective Copy Human -> Agent (CookiePartitionEntry, OAuthHandleRef, StorageEntry).
        ui.add_space(8.0);
        ui.separator();
        ui.strong("Selective Copy (Human -> Agent)");

        // Cookie Partition Entry
        ui.weak("Cookie Partition Entry");
        let mut c_domain = shell.tab_context_panel().copy_cookie_domain_draft.clone();
        let mut c_name = shell.tab_context_panel().copy_cookie_name_draft.clone();
        let mut c_part = shell
            .tab_context_panel()
            .copy_cookie_partition_draft
            .clone();
        let c_domain_resp =
            ui.add(egui::TextEdit::singleline(&mut c_domain).hint_text("Cookie domain..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &c_domain_resp);
        if c_domain_resp.changed() {
            shell.tab_context_panel_mut().copy_cookie_domain_draft = c_domain.clone();
        }
        let c_name_resp =
            ui.add(egui::TextEdit::singleline(&mut c_name).hint_text("Cookie name..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &c_name_resp);
        if c_name_resp.changed() {
            shell.tab_context_panel_mut().copy_cookie_name_draft = c_name.clone();
        }
        let c_part_resp =
            ui.add(egui::TextEdit::singleline(&mut c_part).hint_text("Partition ID..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &c_part_resp);
        if c_part_resp.changed() {
            shell.tab_context_panel_mut().copy_cookie_partition_draft = c_part.clone();
        }
        let copy_cookie_resp = ui.add_enabled(
            !c_domain.trim().is_empty()
                && !c_name.trim().is_empty()
                && !c_part.trim().is_empty(),
            egui::Button::new("Copy Cookie -> Agent").min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &copy_cookie_resp);
        if copy_cookie_resp.clicked()
            && let Ok((_, cmd)) = shell.tab_context_panel_mut().apply_selective_copy(
                SelectiveCopyItem::CookiePartitionEntry {
                    domain: c_domain,
                    name: c_name,
                    partition_id: c_part,
                },
            )
        {
            shell.tab_context_panel_mut().copy_cookie_domain_draft.clear();
            shell.tab_context_panel_mut().copy_cookie_name_draft.clear();
            shell
                .tab_context_panel_mut()
                .copy_cookie_partition_draft
                .clear();
            shell.push_tab_context_command(cmd);
        }

        // OAuth Handle Ref
        ui.add_space(6.0);
        ui.weak("OAuth Handle Reference");
        let mut o_prov = shell.tab_context_panel().copy_oauth_provider_draft.clone();
        let mut o_handle = shell.tab_context_panel().copy_oauth_handle_draft.clone();
        let mut o_scopes = shell.tab_context_panel().copy_oauth_scopes_draft.clone();
        let o_prov_resp =
            ui.add(egui::TextEdit::singleline(&mut o_prov).hint_text("OAuth provider..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &o_prov_resp);
        if o_prov_resp.changed() {
            shell.tab_context_panel_mut().copy_oauth_provider_draft = o_prov.clone();
        }
        let o_handle_resp =
            ui.add(egui::TextEdit::singleline(&mut o_handle).hint_text("OAuth handle ID..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &o_handle_resp);
        if o_handle_resp.changed() {
            shell.tab_context_panel_mut().copy_oauth_handle_draft = o_handle.clone();
        }
        let o_scopes_resp = ui.add(
            egui::TextEdit::singleline(&mut o_scopes).hint_text("Scopes (comma-separated)..."),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &o_scopes_resp);
        if o_scopes_resp.changed() {
            shell.tab_context_panel_mut().copy_oauth_scopes_draft = o_scopes.clone();
        }
        let copy_oauth_resp = ui.add_enabled(
            !o_prov.trim().is_empty() && !o_handle.trim().is_empty(),
            egui::Button::new("Copy OAuth Handle -> Agent")
                .min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &copy_oauth_resp);
        if copy_oauth_resp.clicked() {
            let scopes: Vec<String> = o_scopes
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if let Ok((_, cmd)) = shell.tab_context_panel_mut().apply_selective_copy(
                SelectiveCopyItem::OAuthHandleRef {
                    provider_id: o_prov,
                    handle_id: o_handle,
                    scopes,
                },
            ) {
                shell.tab_context_panel_mut().copy_oauth_provider_draft.clear();
                shell.tab_context_panel_mut().copy_oauth_handle_draft.clear();
                shell.tab_context_panel_mut().copy_oauth_scopes_draft.clear();
                shell.push_tab_context_command(cmd);
            }
        }

        // Storage Entry
        ui.add_space(6.0);
        ui.weak("Origin Storage Entry");
        let mut s_origin = shell.tab_context_panel().copy_storage_origin_draft.clone();
        let mut s_key = shell.tab_context_panel().copy_storage_key_draft.clone();
        let mut s_val = shell.tab_context_panel().copy_storage_value_draft.clone();
        let s_origin_resp =
            ui.add(egui::TextEdit::singleline(&mut s_origin).hint_text("Origin URL..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &s_origin_resp);
        if s_origin_resp.changed() {
            shell.tab_context_panel_mut().copy_storage_origin_draft = s_origin.clone();
        }
        let s_key_resp =
            ui.add(egui::TextEdit::singleline(&mut s_key).hint_text("Storage key..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &s_key_resp);
        if s_key_resp.changed() {
            shell.tab_context_panel_mut().copy_storage_key_draft = s_key.clone();
        }
        let s_val_resp =
            ui.add(egui::TextEdit::singleline(&mut s_val).hint_text("Storage value..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &s_val_resp);
        if s_val_resp.changed() {
            shell.tab_context_panel_mut().copy_storage_value_draft = s_val.clone();
        }
        let copy_storage_resp = ui.add_enabled(
            !s_origin.trim().is_empty() && !s_key.trim().is_empty(),
            egui::Button::new("Copy Storage -> Agent")
                .min_size(egui::vec2(MIN_TARGET_PX, 28.0)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &copy_storage_resp);
        if copy_storage_resp.clicked()
            && let Ok((_, cmd)) = shell.tab_context_panel_mut().apply_selective_copy(
                SelectiveCopyItem::StorageEntry {
                    origin: s_origin,
                    key: s_key,
                    value: s_val,
                },
            )
        {
            shell.tab_context_panel_mut().copy_storage_origin_draft.clear();
            shell.tab_context_panel_mut().copy_storage_key_draft.clear();
            shell.tab_context_panel_mut().copy_storage_value_draft.clear();
            shell.push_tab_context_command(cmd);
        }

        // 5. Recent Redacted Selective Copy Audit Log.
        let audit_entries: Vec<String> = shell
            .tab_context_panel()
            .active_context()
            .map(|ctx| {
                ctx.copy_audit_log()
                    .iter()
                    .rev()
                    .take(8)
                    .map(|rec| format!("[{}] {}", rec.item_kind, rec.redacted_summary))
                    .collect()
            })
            .unwrap_or_default();
        if !audit_entries.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.strong("Recent Selective Copies (Redacted)");
            for line in audit_entries {
                ui.weak(line);
            }
        }
    });
}
