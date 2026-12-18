//! End-to-end tests wiring PR #182, PR #185, and PR #189 capabilities inside `browser-app`:
//! - Post-Capture Media Editor (`PostCaptureMediaEditor` + `PostCaptureMediaEditorModel`)
//! - Universal File Metadata Inspector (`FileMetadataInspector` + `FileMetadataInspectorModel`)
//! - Agent Translation Override UI command dispatch (`TranslationOverrideCommand`)
//! - Multi-Agent Text Chat Moderation UI command dispatch (`ChatModerationCommand`)

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeMessageRequest, ParticipantDescriptor, ParticipantRole,
};
use browser_app::{
    AppHostTarget, BrowserApp, ChatModerationOutcome, MediaEditorCommandOutcome,
    MetadataInspectorCommandOutcome, TranslationOverrideOutcome,
};
use browser_core::{BrowserConfig, TrustLevel, ViewportSize};
use browser_ui::{
    AgentTranslationOverrideMode, ChatModerationAction, ChatModerationCommand,
    EXTENSION_MISMATCH_WARNING_BADGE, FileMetadataInspectorCommand, InputEvent, LivePoliteness,
    MediaCaptureKind, MediaExportFormatOption, MediaFocalAnchorPreset, MediaResizeModeOption,
    PostCaptureMediaEditCommand, TranslationOverrideCommand,
};
use file_normalizer::{
    ConversionRoute, FocalAnchor, FpsAdjustment, MediaEditRequest, MediaFormat, MediaMetadata,
    ResizeMode, ResizeSpec, ZoomAdjustment,
};
use web_engine::capture::GranularVideoRequest;
use web_engine::translation::AgentTranslationOverride;

fn desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
}

fn mobile_android_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    )
}

fn sample_rgba_4x4() -> Vec<u8> {
    [40, 120, 200, 255].repeat(16)
}

#[test]
fn post_capture_media_editor_screenshot_zoom_resize_export_and_reset_e2e() {
    let mut app = desktop_app();
    app.web_engine_mut()
        .load_html("https://example.org/demo", "<h1>Hello Media Editor</h1>");

    let screenshot = app
        .capture_viewport_screenshot()
        .expect("capture screenshot");
    let loaded = app.load_screenshot_into_media_editor(
        "shot-1",
        &screenshot,
        TrustLevel::UntrustedWebContent,
        "capture:https://example.org/demo?token=secret_cap_123",
    );
    assert_eq!(loaded.capture_id, "shot-1");
    assert_eq!(loaded.kind, MediaCaptureKind::Screenshot);
    assert!(app.ui().media_editor().loaded_capture.is_some());

    // Configure zoom, focal anchor, resize, and export format via browser-ui model.
    {
        let editor_ui = app.ui_mut().media_editor_mut();
        editor_ui.set_zoom_factor(2.0);
        editor_ui.set_focal_anchor(MediaFocalAnchorPreset::TopLeft);
        editor_ui.set_target_dimensions(64, 48);
        editor_ui.set_resize_mode(MediaResizeModeOption::Exact);
        editor_ui.set_export_format(MediaExportFormatOption::Ppm);
    }

    // Queue ApplyAndExport from UI shell and dispatch via BrowserApp::handle_input_command.
    let queued_cmd = app
        .ui_mut()
        .apply_and_export_media_edit()
        .expect("queue apply_and_export");
    assert!(matches!(
        queued_cmd,
        PostCaptureMediaEditCommand::ApplyAndExport {
            intended_trust: TrustLevel::UserDirect,
            ..
        }
    ));
    let _ = app.handle_input_command(InputEvent::FocusNext);

    let result = app
        .last_media_edit_result()
        .expect("media edit result stored after UI dispatch");
    assert_eq!((result.final_width, result.final_height), (64, 48));
    assert_eq!(result.target_format, MediaFormat::Ppm);
    assert_eq!(result.route, ConversionRoute::PureRustInProcess);
    // Monotonic taint preserved (never upgraded to UserDirect).
    assert_eq!(result.trust, TrustLevel::UntrustedWebContent);
    assert!(!result.output_bytes.is_empty());
    assert!(
        app.ui()
            .media_editor()
            .last_export_status
            .as_deref()
            .is_some_and(|s| s.contains("Exported png->ppm"))
    );

    // Verify redacted audit + action log entries (no raw secret token leaked).
    let audit_snapshot = app.audit_sink().snapshot();
    assert!(
        audit_snapshot
            .iter()
            .any(|rec| rec.summary.contains("media_editor edit png->ppm"))
    );
    assert!(
        audit_snapshot
            .iter()
            .all(|rec| !rec.summary.contains("secret_cap_123"))
    );
    let logs = app.action_log_store().snapshot();
    assert!(
        logs.iter()
            .any(|entry| entry.action_kind == "media_editor.edit")
    );
    assert!(
        logs.iter()
            .all(|entry| !entry.summary.contains("secret_cap_123"))
    );

    // Reset edits via UI shell and dispatch.
    let reset_cmd = app.ui_mut().reset_media_edits().expect("queue reset");
    assert!(matches!(
        reset_cmd,
        PostCaptureMediaEditCommand::ResetEdits { .. }
    ));
    let _ = app.handle_input_command(InputEvent::FocusNext);
    assert!((app.ui().media_editor().zoom_factor - 1.0).abs() < f32::EPSILON);
    assert_eq!(
        app.ui().media_editor().export_format,
        MediaExportFormatOption::Png
    );
}

#[test]
fn post_capture_media_editor_video_fps_retime_and_mobile_fail_closed() {
    let mut desktop = desktop_app();
    desktop
        .web_engine_mut()
        .load_html("https://example.org/video", "<p>Video Frame</p>");

    let video_req =
        GranularVideoRequest::for_device(web_engine::capture::CaptureDeviceProfile::Desktop)
            .with_dimensions(32, 24)
            .with_fps(10);
    desktop
        .start_granular_video_recording(video_req)
        .expect("start recording");
    desktop
        .record_granular_video_frame(0)
        .expect("record frame 0");
    desktop
        .record_granular_video_frame(100)
        .expect("record frame 1");
    let recording = desktop
        .stop_granular_video_recording()
        .expect("stop recording");

    let summary = desktop.load_video_into_media_editor(
        "vid-1",
        &recording,
        TrustLevel::UntrustedWebContent,
        "recording:example.org",
    );
    assert_eq!(summary.kind, MediaCaptureKind::Video);
    assert_eq!(summary.source_fps, Some(10));

    // Retime FPS 10 -> 20 and export as PFS1.
    let outcome = desktop
        .handle_media_editor_command(
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id: "vid-1".to_owned(),
                zoom_factor: 1.5,
                focal_x: 0.5,
                focal_y: 0.5,
                target_width: 32,
                target_height: 24,
                resize_mode: MediaResizeModeOption::Exact,
                target_fps: Some(20),
                export_format: MediaExportFormatOption::PngFrameSequence,
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UserDirect,
        )
        .expect("video edit and export succeeds");
    match outcome {
        MediaEditorCommandOutcome::Exported { result, .. } => {
            assert_eq!(result.target_format, MediaFormat::PngFrameSequence);
            assert_eq!(result.final_fps, Some(20));
            assert!(result.final_frame_count >= 2);
            assert_eq!(result.trust, TrustLevel::UntrustedWebContent);
        }
        MediaEditorCommandOutcome::Reset { .. } => panic!("expected Exported outcome"),
    }

    // Desktop external codec export returns shell-free RequiresDesktopConverterFallback descriptor.
    let desktop_mp4 = desktop
        .handle_media_editor_command(
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id: "vid-1".to_owned(),
                zoom_factor: 1.0,
                focal_x: 0.5,
                focal_y: 0.5,
                target_width: 32,
                target_height: 24,
                resize_mode: MediaResizeModeOption::Exact,
                target_fps: Some(10),
                export_format: MediaExportFormatOption::Mp4,
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UserDirect,
        )
        .expect("desktop external codec returns fallback descriptor");
    match desktop_mp4 {
        MediaEditorCommandOutcome::Exported { result, .. } => {
            assert!(matches!(
                result.route,
                ConversionRoute::RequiresDesktopConverterFallback { .. }
            ));
        }
        MediaEditorCommandOutcome::Reset { .. } => panic!("expected Exported outcome"),
    }

    // Mobile Android exports native JPEG in-process without external fallback...
    let mut mobile = mobile_android_app();
    let meta = MediaMetadata {
        width: Some(4),
        height: Some(4),
        ..Default::default()
    };
    mobile.load_media_bytes_into_editor(
        "mob-shot",
        MediaFormat::RawRgba,
        sample_rgba_4x4(),
        meta,
        TrustLevel::UntrustedWebContent,
        "mobile:capture",
    );
    let mobile_jpeg = mobile
        .handle_media_editor_command(
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id: "mob-shot".to_owned(),
                zoom_factor: 1.0,
                focal_x: 0.5,
                focal_y: 0.5,
                target_width: 4,
                target_height: 4,
                resize_mode: MediaResizeModeOption::Exact,
                target_fps: None,
                export_format: MediaExportFormatOption::Jpeg,
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UserDirect,
        )
        .expect("mobile native JPEG export should succeed in-process");
    match mobile_jpeg {
        MediaEditorCommandOutcome::Exported { result, .. } => {
            assert_eq!(result.route, ConversionRoute::PureRustInProcess);
            assert_eq!(
                result.metadata_report.detected_format,
                Some(MediaFormat::Jpeg)
            );
        }
        MediaEditorCommandOutcome::Reset { .. } => panic!("expected Exported outcome"),
    }

    // ...and must still fail closed on external codec export (MP4) even if UserDirect!
    let mobile_err = mobile
        .handle_media_editor_command(
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id: "mob-shot".to_owned(),
                zoom_factor: 1.0,
                focal_x: 0.5,
                focal_y: 0.5,
                target_width: 4,
                target_height: 4,
                resize_mode: MediaResizeModeOption::Exact,
                target_fps: None,
                export_format: MediaExportFormatOption::Mp4,
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UserDirect,
        )
        .expect_err("mobile must fail closed on external codec fallback");
    assert!(matches!(mobile_err, AgentError::TaintDenied(_)));
    assert!(mobile.ui().media_editor().validation_error.is_some());

    // Non-UserDirect operator must be denied fail-closed.
    let raw_meta = MediaMetadata {
        width: Some(4),
        height: Some(4),
        ..Default::default()
    };
    let req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::Png, sample_rgba_4x4())
        .with_metadata(raw_meta)
        .with_zoom(ZoomAdjustment::zoom(2.0, FocalAnchor::Center))
        .with_resize(ResizeSpec::new(4, 4, ResizeMode::Exact))
        .with_fps(FpsAdjustment::new(15));
    let denied = desktop
        .edit_captured_media_as_operator(req, TrustLevel::UntrustedWebContent)
        .expect_err("non-UserDirect edit must fail closed");
    assert!(matches!(denied, AgentError::TaintDenied(_)));
}

#[test]
fn file_metadata_inspector_spoofing_alert_redaction_and_recent_files_e2e() {
    let mut app = desktop_app();

    // 1. Inspect valid HTML with embedded metadata containing a sensitive token.
    let html = b"<!DOCTYPE html><html><head><title>Report</title><meta name=\"author\" content=\"alice token=top_secret_meta_99\"></head><body>Hello world</body></html>";
    let html_report = app
        .inspect_file_metadata_bytes(
            html,
            Some("report.html"),
            TrustLevel::UntrustedWebContent,
            "download:https://example.org/report.html?api_key=leak_me_not",
        )
        .expect("html inspection succeeds");
    assert_eq!(html_report.detected_format, Some(MediaFormat::Html));
    assert!(!html_report.extension_mismatch);
    assert_eq!(html_report.trust, TrustLevel::UntrustedWebContent);

    let active = app
        .ui()
        .metadata_inspector()
        .active_file
        .as_ref()
        .expect("active file synced to UI");
    assert_eq!(active.file_name, "report.html");
    assert_eq!(active.trust_level, TrustLevel::UntrustedWebContent);
    assert!(!active.extension_mismatch);
    assert!(!active.provenance_label.contains("leak_me_not"));
    assert!(
        active
            .embedded_metadata
            .iter()
            .all(|e| !e.value.contains("top_secret_meta_99"))
    );
    assert_eq!(
        app.ui()
            .accessibility_snapshot()
            .latest_announcement
            .politeness,
        LivePoliteness::Polite
    );

    // 2. Magic-byte extension spoofing: real PNG bytes disguised as "invoice.pdf".
    let screenshot = app
        .capture_viewport_screenshot()
        .expect("capture valid png bytes");
    app.register_inspectable_file(
        "invoice.pdf",
        screenshot.png_bytes.clone(),
        TrustLevel::UntrustedWebContent,
        "download:untrusted",
    );

    // Trigger inspection via UI shell command + handle_input_command.
    app.ui_mut()
        .request_file_metadata_inspection("invoice.pdf")
        .expect("queue inspect file");
    let _ = app.handle_input_command(InputEvent::FocusNext);

    let spoofed = app
        .ui()
        .metadata_inspector()
        .active_file
        .as_ref()
        .expect("spoofed file synced to UI");
    assert_eq!(spoofed.file_name, "invoice.pdf");
    assert_eq!(spoofed.detected_format, "png");
    assert!(spoofed.extension_mismatch);
    assert_eq!(
        app.ui().metadata_inspector().spoofing_warning_badge(),
        Some(EXTENSION_MISMATCH_WARNING_BADGE)
    );
    // AccessKit / live-region announcement must escalate to Assertive on extension spoofing.
    let a11y_snapshot = app.ui().accessibility_snapshot();
    assert_eq!(
        a11y_snapshot.latest_announcement.politeness,
        LivePoliteness::Assertive
    );
    assert!(
        a11y_snapshot
            .metadata_inspector
            .as_ref()
            .is_some_and(|meta| meta.extension_mismatch_warning)
    );
    assert_eq!(app.ui().metadata_inspector().recent_files.len(), 2);

    // 3. Manage recent files and clear inspection.
    assert!(app.select_recent_inspected_file(1));
    assert_eq!(
        app.ui()
            .metadata_inspector()
            .active_file
            .as_ref()
            .map(|f| f.file_name.as_str()),
        Some("report.html")
    );

    let clear_outcome = app
        .handle_metadata_inspector_command(
            FileMetadataInspectorCommand::ClearInspection,
            TrustLevel::UserDirect,
        )
        .expect("clear inspection");
    assert_eq!(clear_outcome, MetadataInspectorCommandOutcome::Cleared);
    assert!(app.ui().metadata_inspector().active_file.is_none());

    let cleared_recent = app.clear_recent_inspected_files();
    assert_eq!(cleared_recent, 2);
    assert!(app.ui().metadata_inspector().recent_files.is_empty());

    // 4. Reject non-UserDirect command and path traversal fail-closed.
    let denied = app
        .handle_metadata_inspector_command(
            FileMetadataInspectorCommand::InspectFile {
                file_ref: "invoice.pdf".to_owned(),
                intended_trust: TrustLevel::UntrustedWebContent,
            },
            TrustLevel::UserDirect,
        )
        .expect_err("untrusted intended_trust must fail closed");
    assert!(matches!(denied, AgentError::TaintDenied(_)));

    let traversal_err = app
        .handle_metadata_inspector_command(
            FileMetadataInspectorCommand::InspectFile {
                file_ref: "../secret.txt".to_owned(),
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UserDirect,
        )
        .expect_err("path traversal must be rejected");
    assert!(matches!(traversal_err, AgentError::Protocol(_)));
}

#[test]
fn translation_override_ui_command_dispatch_and_gating_e2e() {
    let mut app = desktop_app();
    app.web_engine_mut().load_html(
        "https://example.es",
        "<html lang=\"es\"><body><p>Hola mundo</p></body></html>",
    );

    assert_eq!(
        app.active_agent_translation_override(),
        AgentTranslationOverride::DefaultEnglish
    );

    // 1. Switch to OriginalLanguage via UI shell + handle_input_command.
    let _ = app
        .ui_mut()
        .set_agent_translation_override_original_language();
    let _ = app.handle_input_command(InputEvent::FocusNext);
    assert_eq!(
        app.active_agent_translation_override(),
        AgentTranslationOverride::OriginalLanguage
    );
    let passthrough = app
        .translate_active_tab_for_agent_with_active_override(Some("es"))
        .expect("translate with original language override");
    assert_eq!(passthrough.target_language, "es");

    // 2. Switch to validated custom BCP-47 language ("pt-br" -> "pt-BR") via UI shell + handle_input_command.
    app.ui_mut()
        .set_agent_translation_override_language("pt-br")
        .expect("valid BCP-47 tag");
    let _ = app.handle_input_command(InputEvent::FocusNext);
    assert_eq!(
        app.ui().translation_override().active_mode,
        AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned())
    );
    assert!(matches!(
        app.active_agent_translation_override(),
        AgentTranslationOverride::UserRequestedLanguage(tag) if tag.as_str() == "pt-BR"
    ));

    // 3. Reset to DefaultEnglish via UI shell + handle_input_command.
    let _ = app
        .ui_mut()
        .set_agent_translation_override_default_english();
    let _ = app.handle_input_command(InputEvent::FocusNext);
    assert_eq!(
        app.active_agent_translation_override(),
        AgentTranslationOverride::DefaultEnglish
    );

    // 4. Direct call with non-UserDirect trust fails closed.
    let denied = app
        .handle_translation_override_command(
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode: AgentTranslationOverrideMode::OriginalLanguage,
                intended_trust: TrustLevel::UserDirect,
            },
            TrustLevel::UntrustedWebContent,
        )
        .expect_err("non-UserDirect translation override must fail closed");
    assert!(matches!(denied, AgentError::TaintDenied(_)));
    assert_eq!(
        app.active_agent_translation_override(),
        AgentTranslationOverride::DefaultEnglish
    );

    // Verify direct ResetToDefaultEnglish outcome + audit log.
    let reset = app
        .handle_translation_override_command(
            TranslationOverrideCommand::ResetToDefaultEnglish,
            TrustLevel::UserDirect,
        )
        .expect("reset succeeds");
    assert_eq!(reset, TranslationOverrideOutcome::ResetToDefaultEnglish);
    assert!(
        app.action_log_store()
            .snapshot()
            .iter()
            .any(|e| e.action_kind == "translation_override.set")
    );
}

#[test]
fn multi_agent_chat_moderation_ui_command_dispatch_desktop_and_mobile_e2e() {
    for mut app in [desktop_app(), mobile_android_app()] {
        app.bridge_register_participant(ParticipantDescriptor::new(
            "human-1",
            ParticipantRole::Human,
            "Human Operator",
            TrustLevel::UserDirect,
            vec!["chat".to_owned()],
        ))
        .expect("register human");
        app.bridge_register_participant(ParticipantDescriptor::new(
            "agent-worker",
            ParticipantRole::AiAgent,
            "Worker Agent",
            TrustLevel::UntrustedWebContent,
            vec!["chat".to_owned()],
        ))
        .expect("register agent");

        let channel = BridgeChannelId::new("team-chat");
        app.multi_agent_send_text_message_at(
            BridgeMessageRequest::new(
                channel.clone(),
                "agent-worker",
                None,
                "hello team",
                "hello team",
                TrustLevel::UntrustedWebContent,
            ),
            1_000,
        )
        .expect("initial agent message allowed");

        // 1. InspectParticipant via direct handler.
        let inspected = app
            .handle_chat_moderation_command(
                ChatModerationCommand {
                    participant_id: "agent-worker".to_owned(),
                    action: ChatModerationAction::InspectParticipant,
                    reason: None,
                    intended_trust: TrustLevel::UserDirect,
                },
                TrustLevel::UserDirect,
            )
            .expect("inspect succeeds");
        assert_eq!(
            inspected,
            ChatModerationOutcome::Inspected {
                participant_id: "agent-worker".to_owned(),
                role: Some(ParticipantRole::AiAgent),
                is_banned: false,
                is_terminated: false,
                is_silenced: false,
                recent_message_count: 1,
            }
        );

        // 2. SilenceParticipant via UI shell + handle_input_command.
        let silence_cmd = app
            .ui_mut()
            .ai_inspector_mut()
            .silence_chat_participant("agent-worker", "quiet during review")
            .expect("build silence command");
        app.ui_mut().push_chat_moderation_command(silence_cmd);
        let _ = app.handle_input_command(InputEvent::FocusNext);

        assert!(app.is_multi_agent_participant_silenced("agent-worker"));
        assert!(
            !app.multi_agent_bridge()
                .is_participant_terminated("agent-worker")
        );
        let silenced_send = app
            .multi_agent_send_text_message_at(
                BridgeMessageRequest::new(
                    channel.clone(),
                    "agent-worker",
                    None,
                    "should be silenced",
                    "should be silenced",
                    TrustLevel::UntrustedWebContent,
                ),
                5_000,
            )
            .expect_err("silenced participant must be blocked from sending");
        assert!(matches!(silenced_send, AgentError::TaintDenied(_)));

        // 3. BanParticipant via UI shell + handle_input_command (with secret in reason -> redacted).
        let ban_cmd = app
            .ui_mut()
            .ai_inspector_mut()
            .ban_chat_participant("agent-worker", "spam with token=secret_ban_999")
            .expect("build ban command");
        app.ui_mut().push_chat_moderation_command(ban_cmd);
        let _ = app.handle_input_command(InputEvent::FocusNext);

        assert!(app.is_multi_agent_participant_effectively_banned("agent-worker"));
        assert!(
            app.multi_agent_bridge()
                .is_participant_terminated("agent-worker")
        );
        assert!(
            app.ui()
                .ai_inspector()
                .is_participant_banned("agent-worker")
        );
        assert!(
            app.audit_sink()
                .snapshot()
                .iter()
                .all(|rec| !rec.summary.contains("secret_ban_999"))
        );

        // 4. UnbanParticipant revokes manual human ban.
        let unban_outcome = app
            .handle_chat_moderation_command(
                ChatModerationCommand {
                    participant_id: "agent-worker".to_owned(),
                    action: ChatModerationAction::UnbanParticipant,
                    reason: Some("appeal granted".to_owned()),
                    intended_trust: TrustLevel::UserDirect,
                },
                TrustLevel::UserDirect,
            )
            .expect("unban succeeds");
        assert_eq!(
            unban_outcome,
            ChatModerationOutcome::Unbanned {
                participant_id: "agent-worker".to_owned(),
                bridge_permanent_ban_remains: false,
            }
        );
        assert!(
            !app.ui()
                .ai_inspector()
                .is_participant_banned("agent-worker")
        );

        // 5. Reject banning/silencing Human participant and non-UserDirect commands.
        let ban_human = app
            .handle_chat_moderation_command(
                ChatModerationCommand {
                    participant_id: "human-1".to_owned(),
                    action: ChatModerationAction::BanParticipant,
                    reason: None,
                    intended_trust: TrustLevel::UserDirect,
                },
                TrustLevel::UserDirect,
            )
            .expect_err("cannot ban human participant");
        assert!(matches!(ban_human, AgentError::Bridge(_)));

        let untrusted = app
            .handle_chat_moderation_command(
                ChatModerationCommand {
                    participant_id: "agent-worker".to_owned(),
                    action: ChatModerationAction::SilenceParticipant,
                    reason: None,
                    intended_trust: TrustLevel::UntrustedWebContent,
                },
                TrustLevel::UserDirect,
            )
            .expect_err("non-UserDirect intended_trust must fail closed");
        assert!(matches!(untrusted, AgentError::TaintDenied(_)));
    }
}
