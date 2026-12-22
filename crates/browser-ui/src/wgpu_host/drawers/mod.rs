//! Right-hand collapsible drawers and panels rendered in `egui 0.38` from [`HeadlessUiShell`]:
//! Settings, Bookmarks, History, Downloads, Live AI Inspector & Rollback, and Segmented Action Log.

mod browsing;
mod inspector;
mod inspector_diagnostics;
#[cfg(test)]
mod tests;

use browser_core::{
    ActionLogFileFormat, AgentAutonomyLevel, ClearBrowsingDataScope, ImportMode, ThemePreference,
};

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget, FocusVisibleMode};
use crate::browsing::BrowserDrawerKind;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::translation_ui::AgentTranslationOverrideMode;
use crate::wgpu_host::chrome::{
    ChromeRenderAction, ChromeRenderResult, paint_focus_ring, paint_focus_ring_if_focused,
    responsive_min_target_px, selectable_button_text,
};
use crate::wgpu_host::keyboard::{record_chrome_bounds, translation_language_egui_id};
use crate::wgpu_host::settings_privacy::render_settings_privacy_and_background_sections;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 interactive target size in logical pixels.
pub(super) const MIN_DRAWER_TARGET_PX: f32 = 24.0;

/// Derives the logical `egui` minimum interactive target size for drawer controls from
/// `ResponsiveLayout::min_touch_target_px` without double-scaling under `font_scale`.
#[must_use]
pub(super) fn drawer_target_px(shell: &HeadlessUiShell) -> f32 {
    responsive_min_target_px(shell)
}

/// Maximum byte length rendered in the read-only Action Log export preview.
pub(super) const MAX_EXPORT_PREVIEW_BYTES: usize = 8 * 1024;

/// Computes the uniform logical height for a two-line virtualized drawer row from active `egui`
/// typography, item spacing, and [`MIN_DRAWER_TARGET_PX`] so rows scale cleanly across 80%–200%
/// font scale without overlapping.
#[must_use]
pub(super) fn two_line_drawer_row_height(ui: &egui::Ui) -> f32 {
    let body_height = ui.text_style_height(&egui::TextStyle::Body);
    let spacing_y = ui.spacing().item_spacing.y;
    let top_line = body_height
        .max(ui.spacing().interact_size.y)
        .max(MIN_DRAWER_TARGET_PX);
    let separator_height = spacing_y.max(6.0);
    top_line + spacing_y + body_height + spacing_y + separator_height
}

/// Returns a UTF-8 character-boundary prefix of `text` capped at `max_bytes`, together with a
/// boolean indicating whether truncation occurred.
#[must_use]
pub(super) fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Persistent transient UI state for interactive inputs inside chrome drawers (e.g. rollback
/// rationale, step count, and migration import drafts) that is not stored inside
/// [`HeadlessUiShell`].
///
/// Implements a redacted [`std::fmt::Debug`] representation so passphrases and migration import
/// payloads are never printed in diagnostic logs.
#[derive(Clone)]
pub struct ChromeDrawerInputState {
    /// Whether the Settings right-hand drawer is currently open.
    pub settings_open: bool,
    /// Whether the Post-Capture Media Editor right-hand drawer is currently open.
    pub media_editor_open: bool,
    /// Whether the Universal File Metadata Inspector right-hand drawer is currently open.
    pub metadata_inspector_open: bool,
    /// Human rationale input for Live AI Inspector 1-step / N-step rollback and checkpoints.
    pub rollback_reason_draft: String,
    /// Step count for N-step rollback in the Live AI Inspector (`>= 1`).
    pub rollback_steps: usize,
    /// Optional JSON/NDJSON import payload draft for the Action Log viewer.
    pub action_log_import_draft: String,
    /// Selected serialization format (`Json` or `Ndjson`) for Action Log import.
    pub action_log_import_format: ActionLogFileFormat,
    /// Selected merge mode (`Append` or `Replace`) for Action Log import.
    pub action_log_import_mode: ImportMode,
    /// Transient HTML or CSV import payload draft for the Bookmarks drawer.
    pub bookmark_import_draft: String,
    /// Transient CSV import payload draft for the History drawer.
    pub history_import_draft: String,
    /// Transient encrypted profile bundle JSON envelope draft for the Settings drawer.
    pub migration_bundle_draft: String,
    /// Transient passphrase input for encrypted profile bundle export/import (cleared on submit).
    pub migration_passphrase_draft: String,
    /// Whether to include bookmarks in encrypted profile bundle export/import.
    pub migration_include_bookmarks: bool,
    /// Whether to include browsing history in encrypted profile bundle export/import.
    pub migration_include_history: bool,
    /// Whether to include browser settings in encrypted profile bundle export/import.
    pub migration_include_settings: bool,
    /// Selected browsing data categories for the Settings Clear Browsing Data controls.
    pub clear_data_scope: ClearBrowsingDataScope,
    /// Case-insensitive search filter query for active pre-authorization grants in Settings.
    pub pre_auth_search_query: String,
    /// Whether the inline two-step `Revoke All` confirmation bar is currently expanded in Settings.
    pub confirm_revoke_all_pre_auth: bool,
    /// Focus target captured before opening a host-owned right-hand drawer (Settings, Media
    /// Editor, or Metadata Inspector) so Escape dismissal restores prior focus.
    pub previous_focus: Option<ChromeFocusTarget>,
    /// First focusable `egui::Id` rendered inside the active right-hand drawer.
    pub first_focusable_id: Option<egui::Id>,
    /// Last focusable `egui::Id` rendered inside the active right-hand drawer.
    pub last_focusable_id: Option<egui::Id>,
    /// Ordered list of enabled focusable `egui::Id`s rendered inside the active right-hand drawer.
    pub focusable_ids: Vec<egui::Id>,
}

impl std::fmt::Debug for ChromeDrawerInputState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChromeDrawerInputState")
            .field("settings_open", &self.settings_open)
            .field("media_editor_open", &self.media_editor_open)
            .field("metadata_inspector_open", &self.metadata_inspector_open)
            .field("rollback_steps", &self.rollback_steps)
            .field("action_log_import_draft", &"[REDACTED]")
            .field("action_log_import_format", &self.action_log_import_format)
            .field("action_log_import_mode", &self.action_log_import_mode)
            .field("migration_passphrase_draft", &"[REDACTED]")
            .field("migration_bundle_draft", &"[REDACTED]")
            .field("bookmark_import_draft", &"[REDACTED]")
            .field("history_import_draft", &"[REDACTED]")
            .field(
                "migration_include_bookmarks",
                &self.migration_include_bookmarks,
            )
            .field("migration_include_history", &self.migration_include_history)
            .field(
                "migration_include_settings",
                &self.migration_include_settings,
            )
            .field("clear_data_scope", &self.clear_data_scope)
            .field("pre_auth_search_query", &self.pre_auth_search_query)
            .field(
                "confirm_revoke_all_pre_auth",
                &self.confirm_revoke_all_pre_auth,
            )
            .finish_non_exhaustive()
    }
}

impl Default for ChromeDrawerInputState {
    fn default() -> Self {
        Self {
            settings_open: false,
            media_editor_open: false,
            metadata_inspector_open: false,
            rollback_reason_draft: String::new(),
            rollback_steps: 2,
            action_log_import_draft: String::new(),
            action_log_import_format: ActionLogFileFormat::Ndjson,
            action_log_import_mode: ImportMode::Append,
            bookmark_import_draft: String::new(),
            history_import_draft: String::new(),
            migration_bundle_draft: String::new(),
            migration_passphrase_draft: String::new(),
            migration_include_bookmarks: true,
            migration_include_history: true,
            migration_include_settings: true,
            clear_data_scope: ClearBrowsingDataScope::session_only(),
            pre_auth_search_query: String::new(),
            confirm_revoke_all_pre_auth: false,
            previous_focus: None,
            first_focusable_id: None,
            last_focusable_id: None,
            focusable_ids: Vec::new(),
        }
    }
}

impl ChromeDrawerInputState {
    /// Resets per-frame inner drawer focus tracking before rendering an open right-hand drawer.
    pub(crate) fn begin_drawer_focus_frame(&mut self) {
        self.first_focusable_id = None;
        self.last_focusable_id = None;
        self.focusable_ids.clear();
    }

    /// Clears inner drawer focus tracking when no right-hand drawer is visible.
    pub(crate) fn clear_drawer_focus_frame(&mut self) {
        self.first_focusable_id = None;
        self.last_focusable_id = None;
        self.focusable_ids.clear();
    }

    /// Returns `true` if `id` is one of the focusable widgets rendered inside the active drawer.
    #[must_use]
    pub(crate) fn contains_focusable(&self, id: egui::Id) -> bool {
        self.focusable_ids.contains(&id)
    }

    /// Records an interactive drawer widget's `egui::Id` for boundary-aware `Tab` / `Shift+Tab`
    /// delegation and paints the high-contrast [`ChromePalette`] focus ring when it holds
    /// keyboard focus.
    pub(crate) fn record_focusable_response(
        &mut self,
        ui: &egui::Ui,
        shell: &HeadlessUiShell,
        palette: &ChromePalette,
        resp: &egui::Response,
    ) {
        if !resp.enabled() {
            return;
        }
        if self.first_focusable_id.is_none() {
            self.first_focusable_id = Some(resp.id);
        }
        self.last_focusable_id = Some(resp.id);
        self.focusable_ids.push(resp.id);
        if resp.has_focus() && shell.focus_state().focus_visible == FocusVisibleMode::Keyboard {
            paint_focus_ring(ui, palette, resp.rect);
        }
    }
}

/// Renders the Settings drawer (Font Scale, Reduced Motion, High Contrast, Agent Autonomy,
/// Adblock, Strict Taint Firewall, and Zero-Token Sleep) matching the approved desktop design.
pub(crate) fn render_settings_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let target_px = drawer_target_px(shell);
    let header_resp = ui.horizontal(|ui| {
        ui.heading("Settings");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let close_resp = ui
                .add_sized([target_px, target_px], egui::Button::new("×"))
                .on_hover_text("Close Settings");
            drawer_state.record_focusable_response(ui, shell, &palette, &close_resp);
            if close_resp.clicked() {
                drawer_state.settings_open = false;
            }
        });
    });
    paint_focus_ring_if_focused(
        ui,
        shell,
        &palette,
        ChromeFocusTarget::SettingsPanel,
        header_resp.response.rect,
    );
    ui.separator();

    let mut settings = shell.settings().clone();
    let mut changed = false;

    // Theme selector (System, Light, Dark)
    ui.label("Theme");
    ui.horizontal_wrapped(|ui| {
        for (pref, label) in [
            (ThemePreference::System, "System"),
            (ThemePreference::Light, "Light"),
            (ThemePreference::Dark, "Dark"),
        ] {
            let is_selected = settings.theme_preference == pref;
            let btn_resp = ui.add(
                egui::Button::new(selectable_button_text(label, is_selected, &palette))
                    .selected(is_selected)
                    .min_size(egui::vec2(target_px, target_px)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &btn_resp);
            if btn_resp.clicked() && !is_selected {
                settings.theme_preference = pref;
                changed = true;
            }
        }
    });
    ui.add_space(8.0);

    // Font Scale (80% - 200%, matching Stitch mockup & WCAG 2.2 200% zoom reflow)
    ui.horizontal(|ui| {
        ui.label("Font Scale");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let pct = (settings.sanitized_font_scale() * 100.0).round();
            ui.strong(format!("{pct:.0}%"));
        });
    });
    let mut font_scale_pct = (settings.sanitized_font_scale() * 100.0).clamp(80.0, 200.0);
    let slider_resp = ui.add(egui::Slider::new(&mut font_scale_pct, 80.0..=200.0).step_by(10.0));
    drawer_state.record_focusable_response(ui, shell, &palette, &slider_resp);
    if slider_resp.changed() {
        settings.font_scale = font_scale_pct / 100.0;
        changed = true;
    }

    ui.add_space(8.0);
    let motion_resp = ui.checkbox(&mut settings.prefers_reduced_motion, "Reduced Motion");
    drawer_state.record_focusable_response(ui, shell, &palette, &motion_resp);
    if motion_resp.changed() {
        changed = true;
    }
    let hc_resp = ui.checkbox(&mut settings.high_contrast_mode, "High Contrast Mode");
    drawer_state.record_focusable_response(ui, shell, &palette, &hc_resp);
    if hc_resp.changed() {
        changed = true;
    }

    ui.add_space(8.0);
    ui.label("Agent Autonomy");
    let autonomy_label = match settings.autonomy_level {
        AgentAutonomyLevel::ReadOnly => "Read-Only",
        AgentAutonomyLevel::Supervised => "Supervised (Confirm Actions)",
        AgentAutonomyLevel::Autonomous => "Autonomous",
    };
    let combo_resp = egui::ComboBox::from_id_salt("settings_agent_autonomy")
        .selected_text(autonomy_label)
        .width(ui.available_width())
        .show_ui(ui, |ui| {
            for (level, label) in [
                (
                    AgentAutonomyLevel::Supervised,
                    "Supervised (Confirm Actions)",
                ),
                (AgentAutonomyLevel::Autonomous, "Autonomous"),
                (AgentAutonomyLevel::ReadOnly, "Read-Only"),
            ] {
                if ui
                    .selectable_value(&mut settings.autonomy_level, level, label)
                    .changed()
                {
                    changed = true;
                }
            }
        });
    drawer_state.record_focusable_response(ui, shell, &palette, &combo_resp.response);

    ui.add_space(8.0);
    ui.separator();
    ui.label("Privacy & Safety");
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = ui.spacing().interact_size.y.max(target_px);
        let gpc_resp = ui
            .checkbox(
                &mut settings.global_privacy_control,
                "Global Privacy Control (Sec-GPC)",
            )
            .on_hover_text(
                "Send Sec-GPC: 1 and expose navigator.globalPrivacyControl to request sites not sell or share your data.",
            );
        drawer_state.record_focusable_response(ui, shell, &palette, &gpc_resp);
        if gpc_resp.changed() {
            changed = true;
        }
        let dnt_resp = ui
            .checkbox(&mut settings.send_do_not_track, "Send Do Not Track (DNT)")
            .on_hover_text(
                "Send DNT: 1 and expose navigator.doNotTrack = \"1\" on outbound requests.",
            );
        drawer_state.record_focusable_response(ui, shell, &palette, &dnt_resp);
        if dnt_resp.changed() {
            changed = true;
        }
    });
    if shell.adblock_available() {
        let adblock_resp = ui.checkbox(&mut settings.adblock_enabled, "Ad & Tracker Blocker");
        drawer_state.record_focusable_response(ui, shell, &palette, &adblock_resp);
        if adblock_resp.changed() {
            changed = true;
        }
    } else {
        let mut adblock_unavailable = false;
        ui.add_enabled(
            false,
            egui::Checkbox::new(&mut adblock_unavailable, "Ad & Tracker Blocker"),
        )
        .on_disabled_hover_text(
            "Ad & Tracker Blocker is unavailable in this build because the optional adblock engine is not included.",
        );
        ui.small("Ad & Tracker Blocker is unavailable in this build.");
    }
    let mut strict_taint_firewall = true;
    ui.add_enabled(
        false,
        egui::Checkbox::new(&mut strict_taint_firewall, "Strict Taint Firewall"),
    )
    .on_disabled_hover_text("Enforced by security policy and cannot be disabled.");
    let mut zero_token_sleep_enabled = true;
    ui.add_enabled(
        false,
        egui::Checkbox::new(&mut zero_token_sleep_enabled, "Zero-Token Sleep"),
    )
    .on_disabled_hover_text("Enforced by security policy and cannot be disabled.");
    ui.small("Security policy enforces Strict Taint Firewall and Zero-Token Sleep.");

    if changed {
        settings.strict_taint_firewall = true;
        settings.zero_token_sleep_enabled = true;
        shell.update_settings(settings.clone());
        result
            .actions
            .push(ChromeRenderAction::UpdateSettings(Box::new(settings)));
    }

    ui.add_space(8.0);
    ui.separator();
    render_translation_override_section(ui, shell, drawer_state, result);

    ui.add_space(8.0);
    ui.separator();
    render_settings_privacy_and_background_sections(ui, shell, drawer_state, result);
}

/// Renders the Agent Translation Override controls (`DefaultEnglish`, `OriginalLanguage`, or
/// validated BCP-47 `UserRequestedLanguage`) with >=24px WCAG 2.2 touch targets.
pub(crate) fn render_translation_override_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let target_px = drawer_target_px(shell);
    let section_resp = ui.vertical(|ui| {
        ui.strong("Agent Translation Override");
        let active_mode = shell.translation_override().active_mode.clone();
        ui.weak(format!(
            "Active: {}",
            shell.translation_override().active_mode_badge()
        ));

        ui.horizontal_wrapped(|ui| {
            let is_default = matches!(active_mode, AgentTranslationOverrideMode::DefaultEnglish);
            let default_resp = ui.add(
                egui::Button::new(selectable_button_text(
                    "Default English (en)",
                    is_default,
                    &palette,
                ))
                .selected(is_default)
                .min_size(egui::vec2(target_px, target_px)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &default_resp);
            if default_resp.clicked() {
                let _ = shell.set_agent_translation_override_default_english();
            }

            let is_original = matches!(active_mode, AgentTranslationOverrideMode::OriginalLanguage);
            let original_resp = ui.add(
                egui::Button::new(selectable_button_text(
                    "Original Language",
                    is_original,
                    &palette,
                ))
                .selected(is_original)
                .min_size(egui::vec2(target_px, target_px)),
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &original_resp);
            if original_resp.clicked() {
                let _ = shell.set_agent_translation_override_original_language();
            }
        });

        ui.horizontal(|ui| {
            let mut draft = shell.translation_override().custom_language_draft.clone();
            let edit_resp = ui.add_sized(
                [(ui.available_width() - 72.0).max(96.0), target_px],
                egui::TextEdit::singleline(&mut draft)
                    .id(translation_language_egui_id())
                    .hint_text("BCP-47 (e.g. fr, pt-BR, zh-Hans)"),
            );
            record_chrome_bounds(
                ui,
                shell,
                result,
                AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
                edit_resp.rect,
            );
            paint_focus_ring_if_focused(
                ui,
                shell,
                &palette,
                ChromeFocusTarget::TranslationOverrideLanguageInput,
                edit_resp.rect,
            );
            drawer_state.record_focusable_response(ui, shell, &palette, &edit_resp);
            if edit_resp.gained_focus() {
                shell.set_focus(ChromeFocusTarget::TranslationOverrideLanguageInput);
            }
            if edit_resp.changed() {
                shell
                    .translation_override_mut()
                    .set_custom_language_draft(draft);
            }
            let apply_resp =
                ui.add(egui::Button::new("Apply").min_size(egui::vec2(60.0, target_px)));
            drawer_state.record_focusable_response(ui, shell, &palette, &apply_resp);
            if apply_resp.clicked() {
                let tag = shell.translation_override().custom_language_draft.clone();
                let _ = shell.set_agent_translation_override_language(&tag);
            }
        });

        if let Some(err) = shell.translation_override().last_error.clone() {
            ui.colored_label(palette.error_text, err);
        }
    });
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
        section_resp.response.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        &palette,
        ChromeFocusTarget::TranslationOverrideSection,
        section_resp.response.rect,
    );
}

/// Renders the active utility drawer or inspector panel from [`HeadlessUiShell::active_drawer`].
pub(crate) fn render_utility_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer: BrowserDrawerKind,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let target_px = drawer_target_px(shell);
    let drawer_focus_target = match drawer {
        BrowserDrawerKind::Bookmarks => ChromeFocusTarget::BookmarksDrawer,
        BrowserDrawerKind::History => ChromeFocusTarget::HistoryDrawer,
        BrowserDrawerKind::Downloads => ChromeFocusTarget::DownloadsDrawer,
        BrowserDrawerKind::AiInspector => ChromeFocusTarget::AiInspectorPanel,
        BrowserDrawerKind::ActionLog => ChromeFocusTarget::ActionLogPanel,
    };
    let header_resp = ui.horizontal(|ui| {
        ui.heading(drawer.accessible_name());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let close_resp = ui
                .add_sized([target_px, target_px], egui::Button::new("×"))
                .on_hover_text("Close panel");
            drawer_state.record_focusable_response(ui, shell, &palette, &close_resp);
            if close_resp.clicked() {
                shell.close_drawer();
            }
        });
    });
    paint_focus_ring_if_focused(
        ui,
        shell,
        &palette,
        drawer_focus_target,
        header_resp.response.rect,
    );
    ui.separator();

    match drawer {
        BrowserDrawerKind::Bookmarks => {
            browsing::render_bookmarks_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::History => {
            browsing::render_history_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::Downloads => {
            browsing::render_downloads_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::AiInspector => {
            inspector::render_ai_inspector_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::ActionLog => {
            inspector::render_action_log_drawer(ui, shell, drawer_state, result);
        }
    }
}
