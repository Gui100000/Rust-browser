//! Virtualized Bookmarks, History, and Downloads utility drawers that borrow entries directly
//! from [`HeadlessUiShell`] and defer mutations until after each borrow scope exits.

use crate::browsing::DownloadStatus;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::theme::ChromePalette;

use super::{
    ChromeDrawerInputState, MAX_EXPORT_PREVIEW_BYTES, MIN_DRAWER_TARGET_PX, truncate_utf8_prefix,
    two_line_drawer_row_height,
};

pub(super) fn render_bookmarks_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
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
    let toggle_resp = ui.add(
        egui::Button::new(toggle_label)
            .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
    );
    drawer_state.record_focusable_response(ui, shell, &palette, &toggle_resp);
    if toggle_resp.clicked() {
        result
            .actions
            .push(ChromeRenderAction::ToggleActiveTabBookmark);
    }
    ui.add_space(6.0);

    render_bookmarks_migration_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(6.0);
    ui.separator();

    let mut filter = shell.bookmarks().filter_query.clone();
    let filter_resp =
        ui.add(egui::TextEdit::singleline(&mut filter).hint_text("Filter bookmarks..."));
    drawer_state.record_focusable_response(ui, shell, &palette, &filter_resp);
    if filter_resp.changed() {
        shell.bookmarks_mut().set_filter_query(filter);
    }
    ui.add_space(6.0);

    let mut navigate_url: Option<String> = None;
    let mut remove_id: Option<u64> = None;
    {
        let entries = shell.bookmarks().filtered_entries();
        if entries.is_empty() {
            ui.weak("No matching bookmarks.");
            return;
        }

        let row_height = two_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("bookmarks_drawer_scroll")
            .show_rows(ui, row_height, entries.len(), |ui, row_range| {
                for entry in entries.get(row_range).into_iter().flatten() {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let rm_resp = ui
                                            .add(egui::Button::new("×").min_size(egui::vec2(
                                                MIN_DRAWER_TARGET_PX,
                                                MIN_DRAWER_TARGET_PX,
                                            )))
                                            .on_hover_text("Remove bookmark");
                                        drawer_state.record_focusable_response(
                                            ui, shell, &palette, &rm_resp,
                                        );
                                        if rm_resp.clicked() {
                                            remove_id = Some(entry.id);
                                        }
                                        if let Some(folder_name) = entry.folder.as_deref() {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(format!("[{folder_name}]"))
                                                        .weak(),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(folder_name);
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let nav_resp = ui
                                                    .selectable_label(false, &entry.title)
                                                    .on_hover_text(&entry.title);
                                                drawer_state.record_focusable_response(
                                                    ui, shell, &palette, &nav_resp,
                                                );
                                                if nav_resp.clicked() {
                                                    navigate_url = Some(entry.url.clone());
                                                }
                                            },
                                        );
                                    },
                                );
                            });
                            ui.add(
                                egui::Label::new(egui::RichText::new(&entry.url).weak()).truncate(),
                            )
                            .on_hover_text(&entry.url);
                            ui.separator();
                        },
                    );
                }
            });
    }

    if let Some(url) = navigate_url {
        let _ = shell.navigate_to_url(url);
    }
    if let Some(id) = remove_id {
        let _ = shell.bookmarks_mut().remove_bookmark(id);
        result.actions.push(ChromeRenderAction::RemoveBookmark(id));
    }
}

pub(super) fn render_history_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    ui.horizontal(|ui| {
        let mut filter = shell.history().filter_query.clone();
        let filter_resp =
            ui.add(egui::TextEdit::singleline(&mut filter).hint_text("Filter history..."));
        drawer_state.record_focusable_response(ui, shell, &palette, &filter_resp);
        if filter_resp.changed() {
            shell.history_mut().set_filter_query(filter);
        }
        let clear_resp = ui.add(
            egui::Button::new("Clear")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, &palette, &clear_resp);
        if clear_resp.clicked() {
            shell.history_mut().clear();
            result.actions.push(ChromeRenderAction::ClearHistory);
        }
    });
    ui.add_space(6.0);

    render_history_migration_section(ui, shell, &palette, drawer_state, result);
    ui.add_space(6.0);
    ui.separator();

    let mut navigate_url: Option<String> = None;
    let mut remove_id: Option<u64> = None;
    {
        let entries = shell.history().filtered_entries();
        if entries.is_empty() {
            ui.weak("No history entries.");
            return;
        }

        let row_height = two_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("history_drawer_scroll")
            .show_rows(ui, row_height, entries.len(), |ui, row_range| {
                for entry in entries.get(row_range).into_iter().flatten() {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let rm_resp = ui
                                            .add(egui::Button::new("×").min_size(egui::vec2(
                                                MIN_DRAWER_TARGET_PX,
                                                MIN_DRAWER_TARGET_PX,
                                            )))
                                            .on_hover_text("Remove entry");
                                        drawer_state.record_focusable_response(
                                            ui, shell, &palette, &rm_resp,
                                        );
                                        if rm_resp.clicked() {
                                            remove_id = Some(entry.id);
                                        }
                                        ui.weak(format!("({}x)", entry.visit_count));
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let nav_resp = ui
                                                    .selectable_label(false, &entry.title)
                                                    .on_hover_text(&entry.title);
                                                drawer_state.record_focusable_response(
                                                    ui, shell, &palette, &nav_resp,
                                                );
                                                if nav_resp.clicked() {
                                                    navigate_url = Some(entry.url.clone());
                                                }
                                            },
                                        );
                                    },
                                );
                            });
                            ui.add(
                                egui::Label::new(egui::RichText::new(&entry.url).weak()).truncate(),
                            )
                            .on_hover_text(&entry.url);
                            ui.separator();
                        },
                    );
                }
            });
    }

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

/// Computes a clamped `0.0..=1.0` progress ratio for a download, returning `None` when
/// `total_bytes` is unknown (indeterminate transfer).
#[must_use]
pub(super) fn download_progress_fraction(
    received_bytes: u64,
    total_bytes: Option<u64>,
) -> Option<f32> {
    let total = total_bytes?;
    if total == 0 {
        return Some(0.0);
    }
    #[allow(clippy::cast_precision_loss)]
    let ratio = (received_bytes as f64 / total as f64).clamp(0.0, 1.0);
    #[allow(clippy::cast_possible_truncation)]
    Some(ratio as f32)
}

fn downloads_drawer_row_height(ui: &egui::Ui) -> f32 {
    let spacing_y = ui.spacing().item_spacing.y;
    let bar_height = ui.spacing().interact_size.y.max(16.0);
    two_line_drawer_row_height(ui) + bar_height + spacing_y
}

pub(super) fn render_downloads_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    let palette = ChromePalette::for_shell(shell);
    let active = shell.downloads().active_count();
    ui.label(format!("Active downloads: {active}"));
    ui.add_space(6.0);

    let mut pause_id: Option<u64> = None;
    let mut resume_id: Option<u64> = None;
    let mut retry_id: Option<u64> = None;
    let mut open_id: Option<u64> = None;
    let mut cancel_id: Option<u64> = None;
    let mut remove_id: Option<u64> = None;
    {
        let items = &shell.downloads().items;
        if items.is_empty() {
            ui.weak("No downloads yet.");
            return;
        }

        let row_height = downloads_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("downloads_drawer_scroll")
            .show_rows(ui, row_height, items.len(), |ui, row_range| {
                for item in items.get(row_range).into_iter().flatten() {
                    let is_in_progress = matches!(item.status, DownloadStatus::InProgress { .. });
                    let is_paused = matches!(item.status, DownloadStatus::Paused);
                    let is_completed = matches!(item.status, DownloadStatus::Completed);
                    let can_retry = matches!(
                        item.status,
                        DownloadStatus::Failed { .. } | DownloadStatus::Cancelled
                    );
                    let can_cancel = is_in_progress || is_paused;

                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let rm_resp = ui
                                            .add(egui::Button::new("×").min_size(egui::vec2(
                                                MIN_DRAWER_TARGET_PX,
                                                MIN_DRAWER_TARGET_PX,
                                            )))
                                            .on_hover_text("Remove download");
                                        drawer_state.record_focusable_response(
                                            ui, shell, &palette, &rm_resp,
                                        );
                                        if rm_resp.clicked() {
                                            remove_id = Some(item.id);
                                        }
                                        if can_cancel {
                                            let cancel_resp = ui
                                                .add(egui::Button::new("Cancel").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .on_hover_text("Cancel download");
                                            drawer_state.record_focusable_response(
                                                ui,
                                                shell,
                                                &palette,
                                                &cancel_resp,
                                            );
                                            if cancel_resp.clicked() {
                                                cancel_id = Some(item.id);
                                            }
                                        }
                                        if is_in_progress {
                                            let pause_resp = ui
                                                .add(egui::Button::new("Pause").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .on_hover_text("Pause download");
                                            drawer_state.record_focusable_response(
                                                ui,
                                                shell,
                                                &palette,
                                                &pause_resp,
                                            );
                                            if pause_resp.clicked() {
                                                pause_id = Some(item.id);
                                            }
                                        } else if is_paused {
                                            let resume_resp = ui
                                                .add(egui::Button::new("Resume").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .on_hover_text("Resume download");
                                            drawer_state.record_focusable_response(
                                                ui,
                                                shell,
                                                &palette,
                                                &resume_resp,
                                            );
                                            if resume_resp.clicked() {
                                                resume_id = Some(item.id);
                                            }
                                        } else if is_completed {
                                            let open_resp = ui
                                                .add(egui::Button::new("Open").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .on_hover_text("Open completed download");
                                            drawer_state.record_focusable_response(
                                                ui, shell, &palette, &open_resp,
                                            );
                                            if open_resp.clicked() {
                                                open_id = Some(item.id);
                                            }
                                        } else if can_retry {
                                            let retry_resp = ui
                                                .add(egui::Button::new("Retry").min_size(
                                                    egui::vec2(
                                                        MIN_DRAWER_TARGET_PX,
                                                        MIN_DRAWER_TARGET_PX,
                                                    ),
                                                ))
                                                .on_hover_text("Retry download");
                                            drawer_state.record_focusable_response(
                                                ui,
                                                shell,
                                                &palette,
                                                &retry_resp,
                                            );
                                            if retry_resp.clicked() {
                                                retry_id = Some(item.id);
                                            }
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&item.filename)
                                                            .strong(),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&item.filename);
                                            },
                                        );
                                    },
                                );
                            });

                            if let DownloadStatus::InProgress {
                                received_bytes,
                                total_bytes,
                            } = &item.status
                            {
                                let bar =
                                    match download_progress_fraction(*received_bytes, *total_bytes)
                                    {
                                        Some(fraction) => {
                                            egui::ProgressBar::new(fraction).show_percentage()
                                        }
                                        None => egui::ProgressBar::new(0.35)
                                            .animate(true)
                                            .text("Transferring..."),
                                    };
                                ui.add(bar);
                            }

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
                            ui.add(
                                egui::Label::new(egui::RichText::new(&status_text).weak())
                                    .truncate(),
                            )
                            .on_hover_text(status_text);
                            ui.separator();
                        },
                    );
                }
            });
    }

    if let Some(id) = pause_id {
        result.actions.push(ChromeRenderAction::PauseDownload(id));
    }
    if let Some(id) = resume_id {
        result.actions.push(ChromeRenderAction::ResumeDownload(id));
    }
    if let Some(id) = retry_id {
        result.actions.push(ChromeRenderAction::RetryDownload(id));
    }
    if let Some(id) = open_id {
        result.actions.push(ChromeRenderAction::OpenDownload(id));
    }
    if let Some(id) = cancel_id {
        result.actions.push(ChromeRenderAction::CancelDownload(id));
    }
    if let Some(id) = remove_id {
        let _ = shell.downloads_mut().remove_download(id);
        result.actions.push(ChromeRenderAction::RemoveDownload(id));
    }
}

fn render_bookmarks_migration_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Import / Export Bookmarks");
    ui.horizontal_wrapped(|ui| {
        let export_html_resp = ui
            .add(
                egui::Button::new("Export HTML")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_hover_text("Export bookmarks in Netscape Bookmark HTML format");
        drawer_state.record_focusable_response(ui, shell, palette, &export_html_resp);
        if export_html_resp.clicked() {
            result.actions.push(ChromeRenderAction::ExportBookmarksHtml);
        }

        let export_csv_resp = ui
            .add(
                egui::Button::new("Export CSV")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_hover_text("Export bookmarks in RFC 4180 CSV format");
        drawer_state.record_focusable_response(ui, shell, palette, &export_csv_resp);
        if export_csv_resp.clicked() {
            result.actions.push(ChromeRenderAction::ExportBookmarksCsv);
        }
    });

    let import_edit_resp = ui.add_sized(
        [ui.available_width().max(120.0), MIN_DRAWER_TARGET_PX],
        egui::TextEdit::singleline(&mut drawer_state.bookmark_import_draft)
            .hint_text("Paste Netscape HTML or CSV bookmarks..."),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &import_edit_resp);

    let has_draft = !drawer_state.bookmark_import_draft.trim().is_empty();
    ui.horizontal_wrapped(|ui| {
        let import_html_resp = ui
            .add_enabled(
                has_draft,
                egui::Button::new("Import HTML")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_hover_text("Import bookmarks from pasted Netscape HTML");
        drawer_state.record_focusable_response(ui, shell, palette, &import_html_resp);
        if import_html_resp.clicked() && has_draft {
            let payload = std::mem::take(&mut drawer_state.bookmark_import_draft);
            result
                .actions
                .push(ChromeRenderAction::ImportBookmarksHtml(payload));
        }

        let import_csv_resp = ui
            .add_enabled(
                has_draft,
                egui::Button::new("Import CSV")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_hover_text("Import bookmarks from pasted RFC 4180 CSV");
        drawer_state.record_focusable_response(ui, shell, palette, &import_csv_resp);
        if import_csv_resp.clicked() && has_draft {
            let payload = std::mem::take(&mut drawer_state.bookmark_import_draft);
            result
                .actions
                .push(ChromeRenderAction::ImportBookmarksCsv(payload));
        }
    });

    if let Some(status) = shell.migration_feedback().bookmarks_status.as_deref() {
        ui.small(status);
    }

    let mut clear_export = false;
    if let Some(payload) = shell.migration_feedback().bookmarks_export.as_deref() {
        clear_export = render_export_preview_box(
            ui,
            shell,
            palette,
            drawer_state,
            "bookmarks_export_preview_scroll",
            "Bookmarks Export",
            payload,
        );
    }
    if clear_export {
        shell.migration_feedback_mut().bookmarks_export = None;
    }
}

fn render_history_migration_section(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.strong("Import / Export History (CSV)");
    ui.horizontal_wrapped(|ui| {
        let export_csv_resp = ui
            .add(
                egui::Button::new("Export CSV")
                    .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
            )
            .on_hover_text("Export browsing history in RFC 4180 CSV format");
        drawer_state.record_focusable_response(ui, shell, palette, &export_csv_resp);
        if export_csv_resp.clicked() {
            result.actions.push(ChromeRenderAction::ExportHistoryCsv);
        }
    });

    let import_edit_resp = ui.add_sized(
        [ui.available_width().max(120.0), MIN_DRAWER_TARGET_PX],
        egui::TextEdit::singleline(&mut drawer_state.history_import_draft)
            .hint_text("Paste RFC 4180 CSV history (url,title,visit_count)..."),
    );
    drawer_state.record_focusable_response(ui, shell, palette, &import_edit_resp);

    let has_draft = !drawer_state.history_import_draft.trim().is_empty();
    let import_csv_resp = ui
        .add_enabled(
            has_draft,
            egui::Button::new("Import CSV")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        )
        .on_hover_text("Import browsing history entries from pasted CSV");
    drawer_state.record_focusable_response(ui, shell, palette, &import_csv_resp);
    if import_csv_resp.clicked() && has_draft {
        let payload = std::mem::take(&mut drawer_state.history_import_draft);
        result
            .actions
            .push(ChromeRenderAction::ImportHistoryCsv(payload));
    }

    if let Some(status) = shell.migration_feedback().history_status.as_deref() {
        ui.small(status);
    }

    let mut clear_export = false;
    if let Some(payload) = shell.migration_feedback().history_export.as_deref() {
        clear_export = render_export_preview_box(
            ui,
            shell,
            palette,
            drawer_state,
            "history_export_preview_scroll",
            "History Export",
            payload,
        );
    }
    if clear_export {
        shell.migration_feedback_mut().history_export = None;
    }
}

fn render_export_preview_box(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    scroll_id: &str,
    heading: &str,
    payload: &str,
) -> bool {
    let mut clear_clicked = false;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.strong(format!("{heading} ({} bytes)", payload.len()));
        let clear_resp = ui.add(
            egui::Button::new("Clear")
                .min_size(egui::vec2(MIN_DRAWER_TARGET_PX, MIN_DRAWER_TARGET_PX)),
        );
        drawer_state.record_focusable_response(ui, shell, palette, &clear_resp);
        if clear_resp.clicked() {
            clear_clicked = true;
        }
    });
    let (mut preview_slice, truncated) = truncate_utf8_prefix(payload, MAX_EXPORT_PREVIEW_BYTES);
    egui::ScrollArea::vertical()
        .id_salt(scroll_id)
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
    clear_clicked
}
