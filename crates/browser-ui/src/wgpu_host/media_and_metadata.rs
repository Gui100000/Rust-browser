//! Right-hand collapsible `egui 0.38` drawers for the **Post-Capture Screenshot & Video Editor**
//! and the **Universal File Metadata & Properties Inspector**.
//!
//! All interactive controls enforce WCAG 2.2 SC 2.5.8 minimum `>= 24px` logical touch targets.

use crate::media_editor_ui::{
    MAX_MEDIA_DIMENSION, MAX_MEDIA_FPS, MAX_MEDIA_ZOOM_FACTOR, MIN_MEDIA_DIMENSION, MIN_MEDIA_FPS,
    MIN_MEDIA_ZOOM_FACTOR, MediaCaptureKind, MediaExportFormatOption, MediaFocalAnchorPreset,
    MediaResizeModeOption, MediaZoomPreset,
};
use crate::metadata_inspector_ui::EXTENSION_MISMATCH_WARNING_BADGE;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult, selectable_button_text};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

/// Minimum WCAG 2.2 SC 2.5.8 interactive target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;
/// Crimson alert color for spoofing warnings and validation errors.
const COLOR_ALERT_CRIMSON: egui::Color32 = egui::Color32::from_rgb(0xb4, 0x23, 0x18);
/// Success/status green accent.
const COLOR_STATUS_GREEN: egui::Color32 = egui::Color32::from_rgb(0x16, 0x65, 0x34);

/// Renders the Post-Capture Screenshot & Video Editor + Universal Export right-hand drawer.
pub(crate) fn render_media_editor_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    _result: &mut ChromeRenderResult,
) {
    ui.horizontal(|ui| {
        ui.heading("Post-Capture Media Editor");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_sized([MIN_TARGET_PX, MIN_TARGET_PX], egui::Button::new("×"))
                .on_hover_text("Close Post-Capture Media Editor")
                .clicked()
            {
                drawer_state.media_editor_open = false;
            }
        });
    });
    ui.separator();

    let loaded = shell.media_editor().loaded_capture.clone();
    let Some(capture) = loaded else {
        ui.weak("No screenshot or video capture loaded yet.");
        ui.weak("Capture a screenshot or record a viewport video to zoom, resize, retime FPS, and export.");
        return;
    };

    let high_contrast = shell.settings().high_contrast_mode;
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.strong(format!("{}: {}", capture.kind.label(), capture.capture_id));
        ui.weak(format!(
            "Source: {} | {}x{} px",
            capture.source_format, capture.source_width, capture.source_height
        ));
        if capture.kind == MediaCaptureKind::Video {
            let fps_txt = capture
                .source_fps
                .map_or_else(|| "n/a".to_owned(), |f| format!("{f} fps"));
            let frames_txt = capture
                .frame_count
                .map_or_else(|| "n/a".to_owned(), |n| format!("{n} frames"));
            ui.weak(format!("Video stream: {fps_txt} | {frames_txt}"));
        }
    });

    ui.add_space(6.0);
    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Zoom factor slider + quick presets (0.25x..=8.0x)
        ui.strong("Zoom Factor (0.25x - 8.0x)");
        let mut zoom = shell.media_editor().zoom_factor;
        if ui
            .add(
                egui::Slider::new(&mut zoom, MIN_MEDIA_ZOOM_FACTOR..=MAX_MEDIA_ZOOM_FACTOR)
                    .step_by(0.25)
                    .suffix("x"),
            )
            .changed()
        {
            shell.media_editor_mut().set_zoom_factor(zoom);
        }

        ui.horizontal_wrapped(|ui| {
            let current_zoom = shell.media_editor().zoom_factor;
            for preset in MediaZoomPreset::STANDARD_PRESETS {
                let is_selected = (current_zoom - preset.factor).abs() < 0.01;
                if ui
                    .add(
                        egui::Button::new(selectable_button_text(
                            preset.label(),
                            is_selected,
                            high_contrast,
                        ))
                        .selected(is_selected)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    )
                    .clicked()
                {
                    let anchor = shell.media_editor().focal_anchor;
                    shell
                        .media_editor_mut()
                        .apply_zoom_preset(MediaZoomPreset::new(preset.factor, anchor));
                }
            }
        });

        // 2. Focal anchor presets
        ui.add_space(6.0);
        ui.strong("Focal Anchor");
        ui.horizontal_wrapped(|ui| {
            let active_anchor = shell.media_editor().focal_anchor;
            for anchor in MediaFocalAnchorPreset::NAMED_PRESETS {
                let is_selected = active_anchor == anchor;
                if ui
                    .add(
                        egui::Button::new(selectable_button_text(
                            anchor.label(),
                            is_selected,
                            high_contrast,
                        ))
                        .selected(is_selected)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    )
                    .clicked()
                {
                    shell.media_editor_mut().set_focal_anchor(anchor);
                }
            }
        });

        // 3. Target dimensions & resize mode
        ui.add_space(6.0);
        ui.strong("Target Dimensions & Resize Mode");
        let mut width = shell.media_editor().target_width;
        let mut height = shell.media_editor().target_height;
        ui.horizontal(|ui| {
            ui.label("W:");
            let w_changed = ui
                .add_sized(
                    [72.0, MIN_TARGET_PX],
                    egui::DragValue::new(&mut width)
                        .range(MIN_MEDIA_DIMENSION..=MAX_MEDIA_DIMENSION),
                )
                .changed();
            ui.label("H:");
            let h_changed = ui
                .add_sized(
                    [72.0, MIN_TARGET_PX],
                    egui::DragValue::new(&mut height)
                        .range(MIN_MEDIA_DIMENSION..=MAX_MEDIA_DIMENSION),
                )
                .changed();
            if w_changed || h_changed {
                shell
                    .media_editor_mut()
                    .set_target_dimensions(width, height);
            }
        });

        ui.horizontal_wrapped(|ui| {
            let active_mode = shell.media_editor().resize_mode;
            for mode in MediaResizeModeOption::ALL {
                let is_selected = active_mode == mode;
                if ui
                    .add(
                        egui::Button::new(selectable_button_text(
                            mode.label(),
                            is_selected,
                            high_contrast,
                        ))
                        .selected(is_selected)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    )
                    .clicked()
                {
                    shell.media_editor_mut().set_resize_mode(mode);
                }
            }
        });

        // 4. Target FPS (for video captures)
        if capture.kind == MediaCaptureKind::Video {
            ui.add_space(6.0);
            ui.strong("Target Frame Rate (1 - 60 FPS)");
            let mut fps = shell
                .media_editor()
                .target_fps
                .unwrap_or_else(|| capture.source_fps.unwrap_or(15));
            if ui
                .add(egui::Slider::new(&mut fps, MIN_MEDIA_FPS..=MAX_MEDIA_FPS).suffix(" fps"))
                .changed()
            {
                shell.media_editor_mut().set_target_fps(Some(fps));
            }
        }

        // 5. Universal Export Format
        ui.add_space(6.0);
        ui.strong("Export Format");
        let mut selected_format = shell.media_editor().export_format;
        let formats = MediaExportFormatOption::options_for_kind(capture.kind);
        egui::ComboBox::from_id_salt("media_editor_export_format")
            .selected_text(selected_format.label())
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                for &fmt in formats {
                    if ui
                        .selectable_value(&mut selected_format, fmt, fmt.label())
                        .changed()
                    {
                        shell.media_editor_mut().set_export_format(selected_format);
                    }
                }
            });

        // 6. Primary action buttons (>= 24px targets)
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(egui::Button::new("Apply & Export").min_size(egui::vec2(MIN_TARGET_PX, 28.0)))
                .clicked()
            {
                let _ = shell.apply_and_export_media_edit();
            }
            if ui
                .add(egui::Button::new("Reset Edits").min_size(egui::vec2(MIN_TARGET_PX, 28.0)))
                .clicked()
            {
                let _ = shell.reset_media_edits();
            }
        });

        if let Some(err) = shell.media_editor().validation_error.clone() {
            ui.add_space(6.0);
            ui.colored_label(COLOR_ALERT_CRIMSON, err);
        }
        if let Some(status) = shell.media_editor().last_export_status.clone() {
            ui.add_space(6.0);
            ui.colored_label(COLOR_STATUS_GREEN, status);
        }
    });
}

/// Renders the Universal File Metadata & Properties Inspector right-hand drawer.
pub(crate) fn render_metadata_inspector_drawer(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) {
    ui.horizontal(|ui| {
        ui.heading("File Metadata Inspector");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_sized([MIN_TARGET_PX, MIN_TARGET_PX], egui::Button::new("×"))
                .on_hover_text("Close File Metadata Inspector")
                .clicked()
            {
                drawer_state.metadata_inspector_open = false;
            }
        });
    });
    ui.separator();

    // 1. File reference input + Inspect / Clear actions (>= 24px targets)
    let mut draft = shell.metadata_inspector().file_ref_draft.clone();
    if ui
        .add_sized(
            [ui.available_width(), MIN_TARGET_PX],
            egui::TextEdit::singleline(&mut draft).hint_text("File path or download ID..."),
        )
        .changed()
    {
        shell.metadata_inspector_mut().set_file_ref_draft(draft);
    }

    ui.horizontal_wrapped(|ui| {
        if ui
            .add(egui::Button::new("Inspect File").min_size(egui::vec2(MIN_TARGET_PX, 28.0)))
            .clicked()
        {
            let file_ref = shell.metadata_inspector().file_ref_draft.clone();
            let _ = shell.request_file_metadata_inspection(&file_ref);
        }
        if ui
            .add(egui::Button::new("Clear").min_size(egui::vec2(MIN_TARGET_PX, 28.0)))
            .clicked()
        {
            let _ = shell.clear_file_metadata_inspection();
        }
    });

    if let Some(err) = shell.metadata_inspector().last_error.clone() {
        ui.add_space(4.0);
        ui.colored_label(COLOR_ALERT_CRIMSON, err);
    }

    ui.add_space(6.0);
    egui::ScrollArea::vertical().show(ui, |ui| {
        if let Some(active) = shell.metadata_inspector().active_file.clone() {
            if active.extension_mismatch {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.colored_label(COLOR_ALERT_CRIMSON, EXTENSION_MISMATCH_WARNING_BADGE);
                });
                ui.add_space(4.0);
            }

            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.strong(&active.file_name);
                ui.label(format!(
                    "Format: {} (.{}) | {}",
                    active.detected_format, active.canonical_extension, active.mime_type
                ));
                ui.label(format!("Size: {} bytes", active.byte_size));
                ui.label(format!("Trust: {:?}", active.trust_level));
                ui.weak(format!("Provenance: {}", active.provenance_label));
                ui.weak(format!("SHA-256: {}", active.sha256_hex));
            });

            if !active.properties.is_empty() {
                ui.add_space(6.0);
                ui.strong("Properties");
                for prop in &active.properties {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{}:", prop.key));
                        ui.label(&prop.value);
                    });
                }
            }

            if !active.embedded_metadata.is_empty() {
                ui.add_space(6.0);
                ui.strong("Embedded Metadata");
                for entry in &active.embedded_metadata {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("[{}] {}:", entry.source, entry.key));
                        ui.label(&entry.value);
                        if entry.redacted {
                            ui.colored_label(COLOR_ALERT_CRIMSON, "(redacted)");
                        }
                    });
                }
            }
        } else {
            ui.weak("No file inspected yet.");
        }

        let recent: Vec<(usize, String, String, bool)> = shell
            .metadata_inspector()
            .recent_files
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                (
                    idx,
                    f.file_name.clone(),
                    f.detected_format.clone(),
                    f.extension_mismatch,
                )
            })
            .collect();
        if !recent.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.strong(format!("Recent Inspected Files ({})", recent.len()));
            let mut select_idx: Option<usize> = None;
            for (idx, name, fmt, mismatch) in recent {
                let label = if mismatch {
                    format!("[!] {name} ({fmt})")
                } else {
                    format!("{name} ({fmt})")
                };
                if ui
                    .add(
                        egui::Button::new(label).min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    )
                    .clicked()
                {
                    select_idx = Some(idx);
                }
            }
            if let Some(idx) = select_idx {
                let _ = shell.metadata_inspector_mut().select_recent_file(idx);
                result
                    .actions
                    .push(ChromeRenderAction::SelectRecentInspectedFile(idx));
            }
        }
    });
}
