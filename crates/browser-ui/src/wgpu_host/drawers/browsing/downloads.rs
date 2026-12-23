//! Virtualized Downloads utility drawer with progress bars and lifecycle actions.

use crate::browsing::DownloadStatus;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::theme::ChromePalette;

use super::super::{ChromeDrawerInputState, two_line_drawer_row_height};
use super::shared::render_drawer_action_button;

/// Computes a clamped `0.0..=1.0` progress ratio for a download, returning `None` when
/// `total_bytes` is unknown (indeterminate transfer).
#[must_use]
pub(in super::super) fn download_progress_fraction(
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

pub(in super::super) fn render_downloads_drawer(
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
                                        if render_drawer_action_button(
                                            ui,
                                            shell,
                                            &palette,
                                            drawer_state,
                                            "×",
                                            "Remove download",
                                        ) {
                                            remove_id = Some(item.id);
                                        }
                                        if can_cancel
                                            && render_drawer_action_button(
                                                ui,
                                                shell,
                                                &palette,
                                                drawer_state,
                                                "Cancel",
                                                "Cancel download",
                                            )
                                        {
                                            cancel_id = Some(item.id);
                                        }
                                        if is_in_progress {
                                            if render_drawer_action_button(
                                                ui,
                                                shell,
                                                &palette,
                                                drawer_state,
                                                "Pause",
                                                "Pause download",
                                            ) {
                                                pause_id = Some(item.id);
                                            }
                                        } else if is_paused {
                                            if render_drawer_action_button(
                                                ui,
                                                shell,
                                                &palette,
                                                drawer_state,
                                                "Resume",
                                                "Resume download",
                                            ) {
                                                resume_id = Some(item.id);
                                            }
                                        } else if is_completed {
                                            if render_drawer_action_button(
                                                ui,
                                                shell,
                                                &palette,
                                                drawer_state,
                                                "Open",
                                                "Open completed download",
                                            ) {
                                                open_id = Some(item.id);
                                            }
                                        } else if can_retry
                                            && render_drawer_action_button(
                                                ui,
                                                shell,
                                                &palette,
                                                drawer_state,
                                                "Retry",
                                                "Retry download",
                                            )
                                        {
                                            retry_id = Some(item.id);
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
