//! End-to-end integration tests for Post-Capture Screenshot & Video Editing + Universal Export,
//! Universal File Metadata & Properties Inspector, bounded capture buffer registry, and
//! `ShellActionCommand` routing in `browser-app`.

use browser_app::{
    AppHostTarget, BrowserApp, ConversionRoute, FocalAnchor, FpsAdjustment, MediaEditRequest,
    MediaFormat, MediaProperties, ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};
use browser_core::{ActorIdentity, BrowserConfig, ExecutionMode, TrustLevel, ViewportSize};
use browser_ui::ai_inspector::{ChatModerationAction, ChatModerationCommand};
use browser_ui::media_editor_ui::{MediaExportFormatOption, MediaResizeModeOption};
use browser_ui::translation_ui::AgentTranslationOverrideMode;
use web_engine::capture::{GranularScreenshotRequest, GranularVideoRequest};
use web_engine::recorder::VideoContainerFormat;

fn desktop_app() -> BrowserApp {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 720, 1.0),
    );
    app.web_engine_mut().load_html(
        "https://example.org/demo",
        r#"<html><head><title>Media Test</title></head><body><h1>Hello Capture</h1><button>Go</button></body></html>"#,
    );
    app
}

#[test]
fn granular_capture_zoom_resize_export_ppm_and_metadata_inspection() {
    let mut app = desktop_app();
    let req = GranularScreenshotRequest::default().with_dimensions(64, 48);
    let (capture_id, shot) = app
        .capture_granular_screenshot_and_store(&req)
        .expect("granular screenshot capture should succeed");

    assert_eq!(app.last_capture_id(), Some(capture_id.as_str()));
    assert!(app.get_captured_media(&capture_id).is_some());
    assert_eq!(
        app.ui()
            .media_editor()
            .loaded_capture
            .as_ref()
            .map(|c| c.capture_id.as_str()),
        Some(capture_id.as_str())
    );
    assert!(shot.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let edit_result = app
        .export_captured_media(
            &capture_id,
            Some(ZoomAdjustment::zoom(2.0, FocalAnchor::Center)),
            Some(ResizeSpec::new(32, 24, ResizeMode::Exact).with_filter(ResampleFilter::Bilinear)),
            None,
            ResampleFilter::Bilinear,
            MediaFormat::Ppm,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("post-capture zoom + resize + PPM export should succeed");

    assert_eq!(edit_result.route, ConversionRoute::PureRustInProcess);
    assert_eq!(edit_result.target_format, MediaFormat::Ppm);
    assert_eq!(edit_result.final_width, 32);
    assert_eq!(edit_result.final_height, 24);
    assert!(edit_result.output_bytes.starts_with(b"P6\n"));
    assert_eq!(
        edit_result.metadata_report.detected_format,
        Some(MediaFormat::Ppm)
    );
    assert_eq!(edit_result.metadata_report.sha256_hex.len(), 64);

    // UI media editor and metadata inspector must be synchronized with the export.
    assert!(app.ui().media_editor().validation_error.is_none());
    assert!(
        app.ui()
            .media_editor()
            .last_export_status
            .as_deref()
            .is_some_and(|s| s.contains("32x24"))
    );
    let inspected = app
        .ui()
        .metadata_inspector()
        .active_file
        .as_ref()
        .expect("metadata inspector should be updated after export");
    assert_eq!(inspected.canonical_extension, "ppm");
    assert!(!inspected.extension_mismatch);
    assert_eq!(inspected.sha256_hex, edit_result.metadata_report.sha256_hex);

    // Action log viewer must reflect the edit entry once synchronized.
    app.sync_action_log_viewer();
    assert!(!app.ui().action_log_viewer().entries.is_empty());
}

#[test]
fn video_recording_pfs1_fps_retiming_to_avi_png_end_to_end() {
    let mut app = desktop_app();
    let video_req = GranularVideoRequest::default()
        .with_dimensions(48, 32)
        .with_fps(10)
        .with_format(VideoContainerFormat::PngFrameSequence);

    app.start_granular_video_recording(video_req)
        .expect("start granular video recording");
    app.record_granular_video_frame(0).expect("record frame 0");
    app.web_engine_mut().load_html(
        "https://example.org/demo-2",
        r#"<html><body><h1>Frame Two</h1></body></html>"#,
    );
    app.record_granular_video_frame(100)
        .expect("record frame 1");

    let recording = app
        .stop_granular_video_recording()
        .expect("stop granular video recording");
    assert!(recording.container_bytes.starts_with(b"PFS1"));

    let capture_id = app
        .last_capture_id()
        .expect("video recording should be registered in capture buffer")
        .to_owned();

    let edited = app
        .export_captured_media(
            &capture_id,
            None,
            Some(ResizeSpec::new(24, 16, ResizeMode::Exact)),
            Some(FpsAdjustment::new(20)),
            ResampleFilter::NearestNeighbor,
            MediaFormat::AviPng,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("PFS1 -> AviPng with FPS retiming should succeed");

    assert_eq!(edited.route, ConversionRoute::PureRustInProcess);
    assert_eq!(edited.target_format, MediaFormat::AviPng);
    assert_eq!(edited.final_width, 24);
    assert_eq!(edited.final_height, 16);
    assert_eq!(edited.final_fps, Some(20));
    assert!(edited.output_bytes.starts_with(b"RIFF"));
    assert!(matches!(
        edited.metadata_report.properties,
        MediaProperties::Video(_)
    ));
}

#[test]
fn extension_spoofing_surfaces_in_metadata_inspector_and_accessibility_snapshot() {
    let mut app = desktop_app();
    let shot = app
        .capture_granular_screenshot(&GranularScreenshotRequest::default().with_dimensions(32, 24))
        .expect("capture png");

    // Supply PNG magic bytes disguised with a `.jpg` filename extension.
    let report = app
        .inspect_file_metadata(
            &shot.png_bytes,
            Some("invoice_scan.jpg"),
            Some("download:https://untrusted.example/invoice_scan.jpg?token=secret_abc"),
            ActorIdentity::Human,
            TrustLevel::UntrustedWebContent,
        )
        .expect("metadata inspection should succeed");

    assert_eq!(report.detected_format, Some(MediaFormat::Png));
    assert_eq!(
        report.filename_extension_format,
        Some(MediaFormat::ExternalMedia("jpg".to_owned()))
    );
    assert!(report.extension_mismatch);

    let ui_summary = app
        .ui()
        .metadata_inspector()
        .active_file
        .as_ref()
        .expect("UI metadata inspector should have active file");
    assert!(ui_summary.extension_mismatch);
    assert!(ui_summary.spoofing_warning_badge().is_some());
    assert!(!ui_summary.provenance_label.contains("secret_abc"));

    let a11y = app.ui().accessibility_snapshot();
    let a11y_meta = a11y
        .metadata_inspector
        .as_ref()
        .expect("AccessibilitySnapshot must expose metadata_inspector summary");
    assert!(a11y_meta.has_active_inspection);
    assert!(a11y_meta.extension_mismatch_warning);
}

#[test]
fn mobile_host_fails_closed_on_external_codec_export() {
    let mut mobile_app = BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        // Even with a wide viewport, Android host must never resolve to Desktop fallback.
        ViewportSize::new(1440, 900, 3.0),
    );
    let shot = mobile_app
        .capture_granular_screenshot(&GranularScreenshotRequest::default().with_dimensions(32, 24))
        .expect("capture png on android");

    let req = MediaEditRequest::new(
        MediaFormat::Png,
        MediaFormat::ExternalMedia("jpg".to_owned()),
        shot.png_bytes,
    )
    .with_trust(TrustLevel::UserDirect);
    let err = mobile_app
        .edit_captured_media(req, ActorIdentity::Human, TrustLevel::UserDirect)
        .expect_err("external codec export must fail closed on Android");
    assert!(
        err.to_string().to_ascii_lowercase().contains("mobile")
            || err.to_string().to_ascii_lowercase().contains("denied")
            || err.to_string().to_ascii_lowercase().contains("fallback")
    );
    assert!(mobile_app.ui().media_editor().validation_error.is_some());
}

#[test]
fn shell_action_commands_route_media_edit_metadata_translation_and_moderation() {
    let mut app = desktop_app();
    let (capture_id, _shot) = app
        .capture_granular_screenshot_and_store(
            &GranularScreenshotRequest::default().with_dimensions(40, 30),
        )
        .expect("capture screenshot");

    // 1. Queue PostCaptureMediaEdit via HeadlessUiShell and drain through BrowserApp.
    app.ui_mut().media_editor_mut().set_zoom_factor(2.0);
    app.ui_mut()
        .media_editor_mut()
        .set_target_dimensions(20, 15);
    app.ui_mut()
        .media_editor_mut()
        .set_resize_mode(MediaResizeModeOption::Exact);
    app.ui_mut()
        .media_editor_mut()
        .set_export_format(MediaExportFormatOption::Ppm);
    app.ui_mut()
        .apply_and_export_media_edit()
        .expect("queue media edit command");
    app.drain_and_apply_shell_commands();
    assert_eq!(
        app.ui()
            .metadata_inspector()
            .active_file
            .as_ref()
            .map(|f| f.canonical_extension.as_str()),
        Some("ppm")
    );

    // 2. Queue FileMetadataInspect for the stored capture_id and drain through BrowserApp.
    app.ui_mut()
        .request_file_metadata_inspection(&capture_id)
        .expect("queue metadata inspect command");
    app.drain_and_apply_shell_commands();
    assert_eq!(
        app.ui()
            .metadata_inspector()
            .active_file
            .as_ref()
            .map(|f| f.canonical_extension.as_str()),
        Some("png")
    );

    // 3. Queue TranslationOverride (PR #182) and drain through BrowserApp.
    app.ui_mut()
        .set_agent_translation_override_language("pt-br")
        .expect("queue translation override");
    app.drain_and_apply_shell_commands();
    assert_eq!(
        app.ui().translation_override().active_mode,
        AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned())
    );

    // 4. Queue MultiAgentChatModeration (PR #182) and drain through BrowserApp.
    app.ui_mut()
        .push_chat_moderation_command(ChatModerationCommand {
            participant_id: "spam-bot-1".to_owned(),
            action: ChatModerationAction::BanParticipant,
            reason: Some("Exceeded rate limit".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        });
    app.drain_and_apply_shell_commands();
    assert!(
        app.ui()
            .ai_inspector()
            .banned_participants
            .iter()
            .any(|p| p.participant_id == "spam-bot-1")
    );
}
