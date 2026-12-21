//! Virtualized Bookmarks, History, and Downloads utility drawers that borrow entries directly
//! from [`HeadlessUiShell`] and defer mutations until after each borrow scope exits.

use crate::browsing::DownloadStatus;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::theme::ChromePalette;

use super::{ChromeDrawerInputState, MIN_DRAWER_TARGET_PX, two_line_drawer_row_height};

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

    let mut cancel_id: Option<u64> = None;
    let mut remove_id: Option<u64> = None;
    {
        let items = &shell.downloads().items;
        if items.is_empty() {
            ui.weak("No downloads yet.");
            return;
        }

        let row_height = two_line_drawer_row_height(ui);
        egui::ScrollArea::vertical()
            .id_salt("downloads_drawer_scroll")
            .show_rows(ui, row_height, items.len(), |ui, row_range| {
                for item in items.get(row_range).into_iter().flatten() {
                    let can_cancel = matches!(
                        item.status,
                        DownloadStatus::InProgress { .. } | DownloadStatus::Paused
                    );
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

    if let Some(id) = cancel_id {
        result.actions.push(ChromeRenderAction::CancelDownload(id));
    }
    if let Some(id) = remove_id {
        let _ = shell.downloads_mut().remove_download(id);
        result.actions.push(ChromeRenderAction::RemoveDownload(id));
    }
}
