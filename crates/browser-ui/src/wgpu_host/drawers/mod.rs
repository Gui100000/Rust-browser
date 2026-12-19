//! Right-hand collapsible drawers and panels rendered in `egui 0.38` from [`HeadlessUiShell`]:
//! Settings, Bookmarks, History, Downloads, Live AI Inspector & Rollback, and Segmented Action Log.

mod browsing;
mod inspector;
#[cfg(test)]
mod tests;

use browser_core::{AgentAutonomyLevel, ClearBrowsingDataScope, ThemePreference};

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::browsing::BrowserDrawerKind;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::translation_ui::AgentTranslationOverrideMode;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::keyboard::{record_chrome_bounds, translation_language_egui_id};
use crate::wgpu_host::settings_privacy::render_settings_privacy_and_background_sections;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 interactive target size in logical pixels.
pub(super) const MIN_DRAWER_TARGET_PX: f32 = 24.0;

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
/// rationale and step count) that is not stored inside [`HeadlessUiShell`].
#[derive(Debug, Clone)]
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
    /// Selected browsing data categories for the Settings Clear Browsing Data controls.
    pub clear_data_scope: ClearBrowsingDataScope,
    /// Focus target captured before opening a host-owned right-hand drawer (Settings, Media
    /// Editor, or Metadata Inspector) so Escape dismissal restores prior focus.
    pub previous_focus: Option<ChromeFocusTarget>,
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
            clear_data_scope: ClearBrowsingDataScope::session_only(),
            previous_focus: None,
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
    ui.horizontal(|ui| {
        ui.heading("Settings");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_sized([24.0, 24.0], egui::Button::new("×"))
                .on_hover_text("Close Settings")
                .clicked()
            {
                drawer_state.settings_open = false;
            }
        });
    });
    ui.separator();

    let mut settings = shell.settings().clone();
    let palette = ChromePalette::for_shell(shell);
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
            if ui
                .add(
                    egui::Button::new(selectable_button_text(label, is_selected, &palette))
                        .selected(is_selected)
                        .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                )
                .clicked()
                && !is_selected
            {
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
    if ui
        .add(egui::Slider::new(&mut font_scale_pct, 80.0..=200.0).step_by(10.0))
        .changed()
    {
        settings.font_scale = font_scale_pct / 100.0;
        changed = true;
    }

    ui.add_space(8.0);
    if ui
        .checkbox(&mut settings.prefers_reduced_motion, "Reduced Motion")
        .changed()
    {
        changed = true;
    }
    if ui
        .checkbox(&mut settings.high_contrast_mode, "High Contrast Mode")
        .changed()
    {
        changed = true;
    }

    ui.add_space(8.0);
    ui.label("Agent Autonomy");
    let autonomy_label = match settings.autonomy_level {
        AgentAutonomyLevel::ReadOnly => "Read-Only",
        AgentAutonomyLevel::Supervised => "Supervised (Confirm Actions)",
        AgentAutonomyLevel::Autonomous => "Autonomous",
    };
    egui::ComboBox::from_id_salt("settings_agent_autonomy")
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

    ui.add_space(8.0);
    ui.separator();
    ui.label("Privacy & Safety");
    if shell.adblock_available() {
        if ui
            .checkbox(&mut settings.adblock_enabled, "Ad & Tracker Blocker")
            .changed()
        {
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
    render_translation_override_section(ui, shell, result);

    ui.add_space(8.0);
    ui.separator();
    render_settings_privacy_and_background_sections(ui, shell, drawer_state, result);
}

/// Renders the Agent Translation Override controls (`DefaultEnglish`, `OriginalLanguage`, or
/// validated BCP-47 `UserRequestedLanguage`) with >=24px WCAG 2.2 touch targets.
pub(crate) fn render_translation_override_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    result: &mut ChromeRenderResult,
) {
    let section_resp = ui.vertical(|ui| {
        ui.strong("Agent Translation Override");
        let active_mode = shell.translation_override().active_mode.clone();
        ui.weak(format!(
            "Active: {}",
            shell.translation_override().active_mode_badge()
        ));

        let palette = ChromePalette::for_shell(shell);
        ui.horizontal_wrapped(|ui| {
            let is_default = matches!(active_mode, AgentTranslationOverrideMode::DefaultEnglish);
            if ui
                .add(
                    egui::Button::new(selectable_button_text(
                        "Default English (en)",
                        is_default,
                        &palette,
                    ))
                    .selected(is_default)
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                )
                .clicked()
            {
                let _ = shell.set_agent_translation_override_default_english();
            }

            let is_original = matches!(active_mode, AgentTranslationOverrideMode::OriginalLanguage);
            if ui
                .add(
                    egui::Button::new(selectable_button_text(
                        "Original Language",
                        is_original,
                        &palette,
                    ))
                    .selected(is_original)
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                )
                .clicked()
            {
                let _ = shell.set_agent_translation_override_original_language();
            }
        });

        ui.horizontal(|ui| {
            let mut draft = shell.translation_override().custom_language_draft.clone();
            let edit_resp = ui.add_sized(
                [
                    (ui.available_width() - 72.0).max(96.0),
                    MIN_DRAWER_TARGET_PX,
                ],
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
            if edit_resp.gained_focus() {
                shell.set_focus(ChromeFocusTarget::TranslationOverrideLanguageInput);
            }
            if edit_resp.changed() {
                shell
                    .translation_override_mut()
                    .set_custom_language_draft(draft);
            }
            if ui
                .add(egui::Button::new("Apply").min_size(egui::vec2(60.0, MIN_DRAWER_TARGET_PX)))
                .clicked()
            {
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
}

/// Renders the active utility drawer or inspector panel from [`HeadlessUiShell::active_drawer`].
pub(crate) fn render_utility_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer: BrowserDrawerKind,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.horizontal(|ui| {
        ui.heading(drawer.accessible_name());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_sized([24.0, 24.0], egui::Button::new("×"))
                .on_hover_text("Close panel")
                .clicked()
            {
                shell.close_drawer();
            }
        });
    });
    ui.separator();

    match drawer {
        BrowserDrawerKind::Bookmarks => browsing::render_bookmarks_drawer(ui, shell, result),
        BrowserDrawerKind::History => browsing::render_history_drawer(ui, shell, result),
        BrowserDrawerKind::Downloads => browsing::render_downloads_drawer(ui, shell, result),
        BrowserDrawerKind::AiInspector => {
            inspector::render_ai_inspector_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::ActionLog => {
            inspector::render_action_log_drawer(ui, shell, drawer_state);
        }
    }
}
