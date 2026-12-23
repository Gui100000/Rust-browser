use browser_core::{TrustLevel, ViewportSize};

use crate::layout::{ResponsiveLayout, SafeAreaInsets};

use super::*;

#[test]
fn media_editor_load_validate_apply_and_reset_emit_user_direct_commands() {
    let mut model = PostCaptureMediaEditorModel::default();
    assert!(model.apply_and_export().is_err());
    assert!(model.validation_error.is_some());

    model.load_capture(LoadedMediaCaptureSummary {
        capture_id: "vid-001".to_owned(),
        kind: MediaCaptureKind::Video,
        source_format: "avi_png".to_owned(),
        source_width: 1920,
        source_height: 1080,
        source_fps: Some(30),
        frame_count: Some(90),
    });
    assert_eq!(model.export_format, MediaExportFormatOption::AviPng);
    assert_eq!(model.target_fps, Some(30));

    model.apply_zoom_preset(MediaZoomPreset::new(2.0, MediaFocalAnchorPreset::TopRight));
    model.set_target_dimensions(1280, 720);
    model.set_resize_mode(MediaResizeModeOption::Cover);
    model.set_target_fps(Some(24));
    model.set_export_format(MediaExportFormatOption::Webm);

    let cmd = model.apply_and_export().expect("valid video edit");
    assert_eq!(
        cmd,
        PostCaptureMediaEditCommand::ApplyAndExport {
            capture_id: "vid-001".to_owned(),
            zoom_factor: 2.0,
            focal_x: 1.0,
            focal_y: 0.0,
            target_width: 1280,
            target_height: 720,
            resize_mode: MediaResizeModeOption::Cover,
            target_fps: Some(24),
            export_format: MediaExportFormatOption::Webm,
            intended_trust: TrustLevel::UserDirect,
        }
    );

    let reset = model.reset_edits().expect("reset command");
    assert_eq!(
        reset,
        PostCaptureMediaEditCommand::ResetEdits {
            capture_id: "vid-001".to_owned(),
        }
    );
    assert!((model.zoom_factor - 1.0).abs() < f32::EPSILON);
    assert_eq!(model.target_width, 1920);
    assert_eq!(model.target_height, 1080);
}

#[test]
fn media_editor_rejects_invalid_zoom_dimensions_and_fps_fail_closed() {
    let mut model = PostCaptureMediaEditorModel::default();
    model.load_capture(LoadedMediaCaptureSummary {
        capture_id: "shot-1".to_owned(),
        kind: MediaCaptureKind::Screenshot,
        source_format: "png".to_owned(),
        source_width: 800,
        source_height: 600,
        source_fps: None,
        frame_count: None,
    });

    model.set_zoom_factor(f32::NAN);
    assert!(model.validation_error.is_some());
    assert!((model.zoom_factor - 1.0).abs() < f32::EPSILON);

    model.zoom_factor = 9.5;
    assert!(model.apply_and_export().is_err());

    model.zoom_factor = 1.0;
    model.target_width = 0;
    assert!(model.apply_and_export().is_err());

    model.target_width = 800;
    model.target_fps = Some(120);
    assert!(model.apply_and_export().is_err());
}

#[test]
fn media_editor_responsive_layout_enforces_24px_wcag_targets_across_matrix() {
    let model = PostCaptureMediaEditorModel::default();
    let matrix = [
        (ViewportSize::new(1440, 900, 1.0), 1.0_f32),
        (ViewportSize::new(1440, 900, 1.0), 2.0_f32),
        (ViewportSize::new(1024, 768, 2.0), 1.0_f32),
        (ViewportSize::new(1024, 768, 2.0), 2.0_f32),
        (ViewportSize::new(768, 1024, 2.0), 1.0_f32),
        (ViewportSize::new(768, 1024, 2.0), 2.0_f32),
        (ViewportSize::new(390, 844, 3.0), 1.0_f32),
        (ViewportSize::new(390, 844, 3.0), 2.0_f32),
        (ViewportSize::new(844, 390, 3.0), 1.0_f32),
        (ViewportSize::new(844, 390, 3.0), 2.0_f32),
    ];

    for (viewport, font_scale) in matrix {
        let responsive = ResponsiveLayout::from_viewport_and_font_scale(
            viewport,
            SafeAreaInsets::default(),
            None,
            font_scale,
        );
        let ml = model.compute_layout(&responsive);
        for rect in [
            ml.zoom_controls_rect,
            ml.focal_anchor_rect,
            ml.resize_controls_rect,
            ml.export_format_rect,
            ml.apply_export_button_rect,
            ml.reset_button_rect,
        ] {
            assert!(
                rect.width >= 24 && rect.height >= 24,
                "WCAG 2.2 SC 2.5.8 target < 24px for {viewport:?} @ {font_scale}x: {rect:?}"
            );
            assert!(
                rect.right() <= ml.panel_rect.right() && rect.bottom() <= ml.panel_rect.bottom(),
                "control overflows panel_rect for {viewport:?} @ {font_scale}x: {rect:?} vs {:?}",
                ml.panel_rect
            );
        }
    }
}
