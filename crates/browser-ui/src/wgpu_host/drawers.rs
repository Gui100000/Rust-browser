//! Right-hand collapsible drawers and panels rendered in `egui 0.38` from [`HeadlessUiShell`]:
//! Settings, Bookmarks, History, Downloads, Live AI Inspector & Rollback, and Segmented Action Log.

use browser_core::{
    ActionActorSegment, ActionLogFileFormat, AgentAutonomyLevel, ClearBrowsingDataScope,
    ImportMode, ThemePreference,
};

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget};
use crate::browsing::{BrowserDrawerKind, DownloadStatus};
use crate::shell::{HeadlessUiShell, UiShell};
use crate::translation_ui::AgentTranslationOverrideMode;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::keyboard::{record_chrome_bounds, translation_language_egui_id};
use crate::wgpu_host::settings_privacy::render_settings_privacy_and_background_sections;
use crate::wgpu_host::theme::ChromePalette;

/// Minimum WCAG 2.2 SC 2.5.8 interactive target size in logical pixels.
const MIN_DRAWER_TARGET_PX: f32 = 24.0;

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
        BrowserDrawerKind::Bookmarks => render_bookmarks_drawer(ui, shell, result),
        BrowserDrawerKind::History => render_history_drawer(ui, shell, result),
        BrowserDrawerKind::Downloads => render_downloads_drawer(ui, shell, result),
        BrowserDrawerKind::AiInspector => {
            render_ai_inspector_drawer(ui, shell, drawer_state, result);
        }
        BrowserDrawerKind::ActionLog => render_action_log_drawer(ui, shell, drawer_state),
    }
}

fn render_bookmarks_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    result: &mut ChromeRenderResult,
) {
    let is_bookmarked = shell
        .bookmarks()
        .entries
        .iter()
        .any(|b| b.url == shell.url_bar().value);
    let toggle_label = if is_bookmarked {
        "Remove Current Page Bookmark"
    } else {
        "Bookmark Current Page"
    };
    if ui
        .add(
            egui::Button::new(toggle_label)
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        )
        .clicked()
    {
        result
            .actions
            .push(ChromeRenderAction::ToggleActiveTabBookmark);
    }
    ui.add_space(6.0);

    let mut filter = shell.bookmarks().filter_query.clone();
    if ui
        .add(egui::TextEdit::singleline(&mut filter).hint_text("Filter bookmarks..."))
        .changed()
    {
        shell.bookmarks_mut().set_filter_query(filter);
    }
    ui.add_space(6.0);

    let entries: Vec<(u64, String, String, Option<String>)> = shell
        .bookmarks()
        .filtered_entries()
        .into_iter()
        .map(|b| (b.id, b.title.clone(), b.url.clone(), b.folder.clone()))
        .collect();

    if entries.is_empty() {
        ui.weak("No matching bookmarks.");
        return;
    }

    let mut navigate_url: Option<String> = None;
    let mut remove_id: Option<u64> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        for (id, title, url, folder) in entries {
            ui.horizontal(|ui| {
                if ui.selectable_label(false, &title).clicked() {
                    navigate_url = Some(url.clone());
                }
                if let Some(folder_name) = folder {
                    ui.weak(format!("[{folder_name}]"));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("×")
                        .on_hover_text("Remove bookmark")
                        .clicked()
                    {
                        remove_id = Some(id);
                    }
                });
            });
            ui.weak(url);
            ui.separator();
        }
    });

    if let Some(url) = navigate_url {
        let _ = shell.navigate_to_url(url);
    }
    if let Some(id) = remove_id {
        let _ = shell.bookmarks_mut().remove_bookmark(id);
        result.actions.push(ChromeRenderAction::RemoveBookmark(id));
    }
}

fn render_history_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    result: &mut ChromeRenderResult,
) {
    ui.horizontal(|ui| {
        let mut filter = shell.history().filter_query.clone();
        if ui
            .add(egui::TextEdit::singleline(&mut filter).hint_text("Filter history..."))
            .changed()
        {
            shell.history_mut().set_filter_query(filter);
        }
        if ui.button("Clear").clicked() {
            shell.history_mut().clear();
            result.actions.push(ChromeRenderAction::ClearHistory);
        }
    });
    ui.add_space(6.0);

    let entries: Vec<(u64, String, String, u32)> = shell
        .history()
        .filtered_entries()
        .into_iter()
        .map(|h| (h.id, h.title.clone(), h.url.clone(), h.visit_count))
        .collect();

    if entries.is_empty() {
        ui.weak("No history entries.");
        return;
    }

    let mut navigate_url: Option<String> = None;
    let mut remove_id: Option<u64> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        for (id, title, url, visits) in entries {
            ui.horizontal(|ui| {
                if ui.selectable_label(false, &title).clicked() {
                    navigate_url = Some(url.clone());
                }
                ui.weak(format!("({visits}x)"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("×").on_hover_text("Remove entry").clicked() {
                        remove_id = Some(id);
                    }
                });
            });
            ui.weak(url);
            ui.separator();
        }
    });

    if let Some(url) = navigate_url {
        let _ = shell.navigate_to_url(url);
    }
    if let Some(id) = remove_id {
        let _ = shell.history_mut().remove_entry(id);
        result
            .actions
            .push(ChromeRenderAction::RemoveHistoryEntry(id));
    }
}

fn render_downloads_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    result: &mut ChromeRenderResult,
) {
    let active = shell.downloads().active_count();
    ui.label(format!("Active downloads: {active}"));
    ui.add_space(6.0);

    let items = shell.downloads().items.clone();
    if items.is_empty() {
        ui.weak("No downloads yet.");
        return;
    }

    let mut cancel_id: Option<u64> = None;
    let mut remove_id: Option<u64> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        for item in items {
            let can_cancel = matches!(
                item.status,
                DownloadStatus::InProgress { .. } | DownloadStatus::Paused
            );
            ui.horizontal(|ui| {
                ui.strong(&item.filename);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new("×")
                                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                        )
                        .on_hover_text("Remove download")
                        .clicked()
                    {
                        remove_id = Some(item.id);
                    }
                    if can_cancel
                        && ui
                            .add(
                                egui::Button::new("Cancel").min_size(egui::vec2(
                                    MIN_DRAWER_TARGET_PX,
                                    MIN_DRAWER_TARGET_PX,
                                )),
                            )
                            .on_hover_text("Cancel download")
                            .clicked()
                    {
                        cancel_id = Some(item.id);
                    }
                });
            });
            let status_text = match &item.status {
                DownloadStatus::InProgress {
                    received_bytes,
                    total_bytes: Some(total),
                } => format!("In progress: {received_bytes} / {total} B"),
                DownloadStatus::InProgress {
                    received_bytes,
                    total_bytes: None,
                } => format!("In progress: {received_bytes} B"),
                DownloadStatus::Completed => "Completed".to_owned(),
                DownloadStatus::Paused => "Paused".to_owned(),
                DownloadStatus::Cancelled => "Cancelled".to_owned(),
                DownloadStatus::Failed { reason } => format!("Failed: {reason}"),
            };
            ui.weak(status_text);
            ui.separator();
        }
    });

    if let Some(id) = cancel_id {
        result.actions.push(ChromeRenderAction::CancelDownload(id));
    }
    if let Some(id) = remove_id {
        let _ = shell.downloads_mut().remove_download(id);
        result.actions.push(ChromeRenderAction::RemoveDownload(id));
    }
}

fn render_ai_inspector_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let is_paused = shell.ai_inspector().is_paused;
    let active_agent = shell
        .ai_inspector()
        .active_agent_id
        .clone()
        .unwrap_or_else(|| "None".to_owned());

    ui.horizontal(|ui| {
        ui.label(format!("Agent: {active_agent}"));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if is_paused {
                if ui.button("Resume").clicked() {
                    let cmd = shell.ai_inspector_mut().resume_agent();
                    shell.push_ai_inspector_command(cmd);
                }
            } else if ui.button("Pause").clicked() {
                let cmd = shell
                    .ai_inspector_mut()
                    .pause_agent("Paused from desktop AI Inspector");
                shell.push_ai_inspector_command(cmd);
            }
        });
    });

    let available_channels = shell.ai_inspector().available_bridge_channels();
    if !available_channels.is_empty() {
        let mut selected = shell
            .ai_inspector()
            .active_bridge_channel()
            .unwrap_or("")
            .to_owned();
        ui.horizontal(|ui| {
            ui.label("Bridge Channel:");
            egui::ComboBox::from_id_salt("ai_inspector_bridge_channel")
                .selected_text(if selected.is_empty() {
                    "None"
                } else {
                    selected.as_str()
                })
                .show_ui(ui, |ui| {
                    for channel in &available_channels {
                        if ui
                            .selectable_value(&mut selected, channel.clone(), channel)
                            .changed()
                        {
                            shell
                                .ai_inspector_mut()
                                .set_selected_bridge_channel(Some(selected.clone()));
                        }
                    }
                });
        });
    }

    ui.add_space(6.0);
    ui.label("Inject Human Steering Directive");
    let mut directive = shell.ai_inspector().directive_draft.clone();
    let directive_resp =
        ui.add(egui::TextEdit::singleline(&mut directive).hint_text("Type directive..."));
    if directive_resp.changed() {
        shell.ai_inspector_mut().set_directive_draft(directive);
    }
    if ui.button("Send Directive").clicked()
        && let Some(cmd) = shell.ai_inspector_mut().submit_directive()
    {
        shell.push_ai_inspector_command(cmd);
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label("Step-by-Step Rollback");
    ui.add(
        egui::TextEdit::singleline(&mut drawer_state.rollback_reason_draft)
            .hint_text("Human rationale for rollback (required)..."),
    );
    let reason_non_empty = !drawer_state.rollback_reason_draft.trim().is_empty();
    let has_steps = !shell.ai_inspector().activity_stream.is_empty();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                reason_non_empty && has_steps,
                egui::Button::new("Rollback 1 Step"),
            )
            .clicked()
            && let Some(cmd) = shell
                .ai_inspector()
                .rollback_one_step(drawer_state.rollback_reason_draft.clone())
        {
            shell.push_ai_inspector_command(cmd);
        }
        let mut steps_u32 = u32::try_from(drawer_state.rollback_steps.max(1)).unwrap_or(1);
        ui.add(egui::DragValue::new(&mut steps_u32).range(1..=20));
        drawer_state.rollback_steps = usize::try_from(steps_u32).unwrap_or(1).max(1);
        if ui
            .add_enabled(
                reason_non_empty && has_steps,
                egui::Button::new(format!("Rollback {} Steps", drawer_state.rollback_steps)),
            )
            .clicked()
            && let Some(cmd) = shell.ai_inspector().rollback_steps(
                drawer_state.rollback_steps,
                drawer_state.rollback_reason_draft.clone(),
            )
        {
            shell.push_ai_inspector_command(cmd);
        }
    });

    let checkpoints = shell.ai_inspector().checkpoints.clone();
    if !checkpoints.is_empty() {
        ui.add_space(6.0);
        ui.label("Checkpoints");
        for cp in checkpoints {
            ui.horizontal(|ui| {
                ui.label(format!("#{} {}", cp.step_index, cp.label));
                if ui
                    .add_enabled(reason_non_empty, egui::Button::new("Restore"))
                    .clicked()
                    && let Some(cmd) = shell.ai_inspector().restore_checkpoint(
                        cp.checkpoint_id,
                        drawer_state.rollback_reason_draft.clone(),
                    )
                {
                    shell.push_ai_inspector_command(cmd);
                }
            });
        }
    }

    ui.add_space(8.0);
    ui.separator();
    render_translation_override_section(ui, shell, result);

    ui.add_space(8.0);
    ui.separator();
    render_multi_agent_chat_controls_section(ui, shell);

    ui.add_space(8.0);
    ui.separator();
    ui.label("Live Activity Stream");
    let stream = shell.ai_inspector().activity_stream.clone();
    let mut redact_id: Option<u64> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        for entry in stream.iter().rev() {
            ui.horizontal(|ui| {
                ui.strong(format!("[S{}] {}", entry.step_index, entry.agent_id));
                if let Some(channel) = &entry.bridge_channel {
                    ui.weak(format!("({channel})"));
                }
                if !entry.redacted && ui.small_button("Redact").clicked() {
                    redact_id = Some(entry.entry_id);
                }
            });
            ui.label(&entry.summary);
            ui.separator();
        }
    });
    if let Some(entry_id) = redact_id
        && let Some(cmd) = shell.ai_inspector_mut().redact_entry(entry_id)
    {
        shell.push_ai_inspector_command(cmd);
    }
}

fn render_multi_agent_chat_controls_section(ui: &mut egui::Ui, shell: &mut HeadlessUiShell) {
    ui.strong("Multi-Agent Text Chat Controls");
    ui.weak(shell.ai_inspector().chat_policy_summary_label());

    let banned = shell.ai_inspector().banned_participants.clone();
    ui.add_space(4.0);
    if banned.is_empty() {
        ui.weak("Permanently banned participants: None");
    } else {
        ui.label(format!(
            "Permanently banned participants ({}):",
            banned.len()
        ));
        let mut unban_id: Option<String> = None;
        for record in &banned {
            ui.horizontal_wrapped(|ui| {
                ui.strong(&record.participant_id);
                ui.weak(format!("- {}", record.reason));
                if ui
                    .add(
                        egui::Button::new("Unban")
                            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
                    )
                    .clicked()
                {
                    unban_id = Some(record.participant_id.clone());
                }
            });
        }
        if let Some(id) = unban_id
            && let Ok(cmd) = shell
                .ai_inspector_mut()
                .unban_chat_participant(&id, "Unbanned from desktop AI Inspector")
        {
            shell.push_chat_moderation_command(cmd);
        }
    }

    let silenced = shell.ai_inspector().silenced_participants.clone();
    if !silenced.is_empty() {
        ui.weak(format!("Silenced participants: {}", silenced.join(", ")));
    }

    ui.add_space(4.0);
    let mut participant_draft = shell.ai_inspector().moderation_participant_draft.clone();
    if ui
        .add_sized(
            [ui.available_width(), MIN_DRAWER_TARGET_PX],
            egui::TextEdit::singleline(&mut participant_draft)
                .hint_text("Participant ID to moderate..."),
        )
        .changed()
    {
        shell.ai_inspector_mut().moderation_participant_draft = participant_draft;
    }

    let mut reason_draft = shell.ai_inspector().moderation_reason_draft.clone();
    if ui
        .add_sized(
            [ui.available_width(), MIN_DRAWER_TARGET_PX],
            egui::TextEdit::singleline(&mut reason_draft)
                .hint_text("Optional moderation rationale..."),
        )
        .changed()
    {
        shell.ai_inspector_mut().moderation_reason_draft = reason_draft;
    }

    ui.horizontal_wrapped(|ui| {
        let target = shell.ai_inspector().moderation_participant_draft.clone();
        let reason = shell.ai_inspector().moderation_reason_draft.clone();
        if ui
            .add(
                egui::Button::new("Inspect")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
            && let Ok(cmd) = shell.ai_inspector_mut().inspect_chat_participant(&target)
        {
            shell.push_chat_moderation_command(cmd);
        }
        if ui
            .add(
                egui::Button::new("Ban")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
            && let Ok(cmd) = shell
                .ai_inspector_mut()
                .ban_chat_participant(&target, reason.clone())
        {
            shell.push_chat_moderation_command(cmd);
        }
        if ui
            .add(
                egui::Button::new("Unban")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
            && let Ok(cmd) = shell
                .ai_inspector_mut()
                .unban_chat_participant(&target, reason.clone())
        {
            shell.push_chat_moderation_command(cmd);
        }
        if ui
            .add(
                egui::Button::new("Silence")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .clicked()
            && let Ok(cmd) = shell
                .ai_inspector_mut()
                .silence_chat_participant(&target, reason)
        {
            shell.push_chat_moderation_command(cmd);
        }
    });

    if let Some(err) = shell.ai_inspector().last_moderation_error.clone() {
        let palette = ChromePalette::for_shell(shell);
        ui.colored_label(palette.error_text, err);
    }
}

fn render_action_log_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
) {
    let badge = shell.action_log_viewer().error_analysis_badge();
    ui.strong(badge);

    ui.horizontal_wrapped(|ui| {
        let mut show_human = shell
            .action_log_viewer()
            .is_segment_enabled(ActionActorSegment::Human);
        let mut show_ai = shell
            .action_log_viewer()
            .is_segment_enabled(ActionActorSegment::AiAgent);
        let mut show_llm = shell
            .action_log_viewer()
            .is_segment_enabled(ActionActorSegment::NonAgenticLlm);

        if ui.checkbox(&mut show_human, "Human").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::Human, show_human);
        }
        if ui.checkbox(&mut show_ai, "AI Agent").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::AiAgent, show_ai);
        }
        if ui.checkbox(&mut show_llm, "Non-Agentic LLM").changed() {
            shell
                .action_log_viewer_mut()
                .set_segment_enabled(ActionActorSegment::NonAgenticLlm, show_llm);
        }
    });

    let mut query = shell.action_log_viewer().search_query.clone();
    if ui
        .add(egui::TextEdit::singleline(&mut query).hint_text("Search action log..."))
        .changed()
    {
        shell.action_log_viewer_mut().set_search_query(query);
    }

    ui.horizontal_wrapped(|ui| {
        if ui.button("Export JSON").clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Json);
            shell.push_action_log_command(cmd);
        }
        if ui.button("Export NDJSON").clicked() {
            let cmd = shell
                .action_log_viewer()
                .export_command(ActionLogFileFormat::Ndjson);
            shell.push_action_log_command(cmd);
        }
        if let Some(del_cmd) = shell.action_log_viewer().delete_selected_command()
            && ui.button("Delete Selected").clicked()
        {
            shell.push_action_log_command(del_cmd);
        }
        if ui.button("Clear All").clicked() {
            let cmd = shell.action_log_viewer().clear_all_command();
            shell.push_action_log_command(cmd);
        }
    });

    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut drawer_state.action_log_import_draft)
                .hint_text("Paste NDJSON to import..."),
        );
        if ui.button("Import").clicked() && !drawer_state.action_log_import_draft.trim().is_empty()
        {
            let payload = std::mem::take(&mut drawer_state.action_log_import_draft);
            let cmd = shell.action_log_viewer().import_command(
                ActionLogFileFormat::Ndjson,
                payload,
                ImportMode::Append,
            );
            shell.push_action_log_command(cmd);
        }
    });

    if let (Some(format), Some(payload)) = (
        shell.action_log_viewer().last_export_format,
        shell.action_log_viewer().last_export_payload.clone(),
    ) {
        let format_label = match format {
            ActionLogFileFormat::Json => "JSON",
            ActionLogFileFormat::Ndjson => "NDJSON",
        };
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong(format!(
                "Last Export ({format_label}, {} bytes)",
                payload.len()
            ));
            if ui.small_button("Clear").clicked() {
                shell.action_log_viewer_mut().clear_last_export();
            }
        });
        let mut preview = payload;
        ui.add(
            egui::TextEdit::multiline(&mut preview)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .interactive(false),
        );
    }

    ui.separator();
    let entries: Vec<(u64, ActionActorSegment, String, String, bool)> = shell
        .action_log_viewer()
        .visible_entries()
        .into_iter()
        .map(|e| {
            let selected = shell
                .action_log_viewer()
                .selected_entry_ids
                .contains(&e.entry_id);
            (
                e.entry_id,
                e.segment,
                e.action_kind.clone(),
                e.summary.clone(),
                selected,
            )
        })
        .collect();

    let mut toggle_select: Option<u64> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        for (id, segment, action_type, summary, mut selected) in entries {
            ui.horizontal(|ui| {
                if ui.checkbox(&mut selected, "").changed() {
                    toggle_select = Some(id);
                }
                ui.strong(format!("[{segment:?}] {action_type}"));
            });
            ui.label(summary);
            ui.separator();
        }
    });
    if let Some(id) = toggle_select {
        shell.action_log_viewer_mut().toggle_select_entry(id);
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{ControlMode, HandoffState, ViewportSize};

    use super::*;

    fn collect_texts(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<String>) {
        fn walk(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
            match shape {
                egui::epaint::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                egui::epaint::Shape::Vec(children) => {
                    for child in children {
                        walk(child, out);
                    }
                }
                _ => {}
            }
        }
        for clipped in shapes {
            walk(&clipped.shape, out);
        }
    }

    #[test]
    fn settings_drawer_locks_strict_taint_firewall_and_zero_token_sleep_with_policy_note() {
        let ctx = egui::Context::default();
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let mut drawer_state = ChromeDrawerInputState {
            settings_open: true,
            ..ChromeDrawerInputState::default()
        };
        let mut render_result = ChromeRenderResult::default();
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(400.0, 800.0),
            )),
            ..egui::RawInput::default()
        };

        let mut output = ctx.run_ui(raw_input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut render_result);
            });
        });
        output.textures_delta.clear();

        let mut texts = Vec::new();
        collect_texts(&output.shapes, &mut texts);
        assert!(texts.iter().any(|t| t.contains("Ad & Tracker Blocker")));
        assert!(texts.iter().any(|t| t.contains("Strict Taint Firewall")));
        assert!(texts.iter().any(|t| t.contains("Zero-Token Sleep")));
        assert!(texts.iter().any(|t| {
            t.contains("Security policy enforces Strict Taint Firewall and Zero-Token Sleep.")
        }));
        assert!(render_result.actions.is_empty());
        assert!(shell.settings().strict_taint_firewall);
        assert!(shell.settings().zero_token_sleep_enabled);
    }
}
