#![forbid(unsafe_code)]

//! Black-box adversarial security, WCAG 2.2, AccessKit, and `gui-wgpu` regression integration
//! test suite for `browser-ui` covering PR #182 and PR #189:
//! - Post-Capture Screenshot & Video Editor (`PostCaptureMediaEditorModel`,
//!   `PostCaptureMediaEditCommand`, `PostCaptureMediaEditorLayout`)
//! - Universal File Metadata & Properties Inspector (`FileMetadataInspectorModel`,
//!   `FileMetadataInspectorCommand`, `FileMetadataInspectorLayout`)
//! - Agent Translation Override (`TranslationOverrideModel`, `validate_and_canonicalize_bcp47_tag`)
//! - Multi-Agent Text Chat Controls & Moderation (`AiInspectorModel`, `ChatModerationCommand`)
//! - Collision-free `AccessKitBridge` partitioning (`NodeId(24..=32)` + `VIEWPORT_NODE_ID_BASE`)
//! - Headless `egui::Context` / `WgpuEguiUiHost` drawer rendering under `--features gui-wgpu`.

use browser_core::{ControlMode, HandoffState, TrustLevel, ViewportSize};
use browser_ui::*;

fn insets(top: u32, bottom: u32, left: u32, right: u32) -> SafeAreaInsets {
    SafeAreaInsets {
        top,
        bottom,
        left,
        right,
    }
}

fn cross_device_viewport_matrix() -> [(&'static str, ViewportSize, SafeAreaInsets); 5] {
    [
        (
            "desktop-1280x720",
            ViewportSize::new(1280, 720, 1.0),
            insets(0, 0, 0, 0),
        ),
        (
            "tablet-portrait-820x1180",
            ViewportSize::new(820, 1180, 2.0),
            insets(24, 20, 0, 0),
        ),
        (
            "tablet-landscape-1180x820",
            ViewportSize::new(1180, 820, 2.0),
            insets(24, 20, 0, 0),
        ),
        (
            "phone-portrait-390x844",
            ViewportSize::new(390, 844, 3.0),
            insets(47, 34, 0, 0),
        ),
        (
            "phone-landscape-844x390",
            ViewportSize::new(844, 390, 3.0),
            insets(0, 21, 47, 47),
        ),
    ]
}

fn human_shell() -> HeadlessUiShell {
    HeadlessUiShell::new(
        ViewportSize::new(1280, 720, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    )
}

fn assert_all_wcag_targets(label: &str, zoom: f32, panel: Rect, rects: &[(&str, Rect)]) {
    for &(name, rect) in rects {
        assert!(
            rect.width >= 24 && rect.height >= 24,
            "WCAG 2.2 SC 2.5.8 violation for {name} on {label} @ {zoom}x: {rect:?}"
        );
        assert!(
            rect.x >= panel.x
                && rect.y >= panel.y
                && rect.right() <= panel.right()
                && rect.bottom() <= panel.bottom(),
            "{name} overflows panel_rect on {label} @ {zoom}x: {rect:?} vs {panel:?}"
        );
    }
}

fn sample_video_capture() -> LoadedMediaCaptureSummary {
    LoadedMediaCaptureSummary {
        capture_id: "vid-cap-001".to_owned(),
        kind: MediaCaptureKind::Video,
        source_format: "avi_png".to_owned(),
        source_width: 1920,
        source_height: 1080,
        source_fps: Some(30),
        frame_count: Some(120),
    }
}

fn sample_inspected_file(name: &str, mismatch: bool) -> InspectedFileSummary {
    InspectedFileSummary {
        file_name: name.to_owned(),
        detected_format: "png".to_owned(),
        canonical_extension: "png".to_owned(),
        mime_type: "image/png".to_owned(),
        extension_mismatch: mismatch,
        byte_size: 16_384,
        sha256_hex: "0123456789abcdef".repeat(4),
        trust_level: TrustLevel::UntrustedWebContent,
        provenance_label: "download:https://example.org/file.png".to_owned(),
        properties: vec![MetadataPropertyEntry::new("Resolution", "1280x720")],
        embedded_metadata: vec![SanitizedEmbeddedMetadataEntry::new(
            "Author", "Alice", "png:tEXt", false,
        )],
    }
}

// ============================================================================
// 1. Post-Capture Media Editor UI (PR #189)
// ============================================================================

#[test]
fn media_editor_clamps_extreme_adversarial_numeric_inputs_and_fails_closed() {
    let mut model = PostCaptureMediaEditorModel::default();

    // Fail-closed when no capture is loaded.
    assert!(model.validate().is_err());
    assert!(model.apply_and_export().is_err());
    assert!(model.reset_edits().is_none());

    // Load a video capture with out-of-range dimensions (0, u32::MAX) and FPS (0).
    model.load_capture(LoadedMediaCaptureSummary {
        capture_id: "extreme-video".to_owned(),
        kind: MediaCaptureKind::Video,
        source_format: "avi_png".to_owned(),
        source_width: 0,
        source_height: u32::MAX,
        source_fps: Some(0),
        frame_count: Some(10),
    });
    assert_eq!(model.target_width, MIN_MEDIA_DIMENSION);
    assert_eq!(model.target_height, MAX_MEDIA_DIMENSION);
    assert_eq!(model.target_fps, Some(MIN_MEDIA_FPS));

    // Non-finite zoom inputs (NaN, +Inf, -Inf) must be rejected without mutating zoom_factor.
    model.set_zoom_factor(2.0);
    for non_finite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        model.set_zoom_factor(non_finite);
        assert!(
            (model.zoom_factor - 2.0).abs() <= f32::EPSILON,
            "non-finite zoom {non_finite:?} mutated zoom_factor"
        );
        assert!(model.validation_error.is_some());

        let preset = MediaZoomPreset::new(non_finite, MediaFocalAnchorPreset::Center);
        assert!((preset.clamped_factor() - 1.0).abs() <= f32::EPSILON);
    }

    // Extreme finite zoom factors clamp strictly to 0.25x..=8.0x.
    for (raw, expected) in [
        (0.0_f32, MIN_MEDIA_ZOOM_FACTOR),
        (-0.0_f32, MIN_MEDIA_ZOOM_FACTOR),
        (-10_000.0_f32, MIN_MEDIA_ZOOM_FACTOR),
        (0.24_f32, MIN_MEDIA_ZOOM_FACTOR),
        (8.01_f32, MAX_MEDIA_ZOOM_FACTOR),
        (1e9_f32, MAX_MEDIA_ZOOM_FACTOR),
        (f32::MAX, MAX_MEDIA_ZOOM_FACTOR),
        (f32::MIN, MIN_MEDIA_ZOOM_FACTOR),
    ] {
        model.set_zoom_factor(raw);
        assert!(
            (model.zoom_factor - expected).abs() <= f32::EPSILON,
            "zoom {raw} expected {expected}, got {}",
            model.zoom_factor
        );
        assert!(model.validation_error.is_none());
    }

    // Extreme/non-finite focal coordinates clamp to 0.0..=1.0 (non-finite -> 0.5).
    for (fx, fy, exp_x, exp_y) in [
        (f32::NAN, f32::INFINITY, 0.5_f32, 0.5_f32),
        (f32::NEG_INFINITY, f32::NAN, 0.5_f32, 0.5_f32),
        (-999.0_f32, 999.0_f32, 0.0_f32, 1.0_f32),
        (1e20_f32, -1e20_f32, 1.0_f32, 0.0_f32),
    ] {
        model.set_focal_anchor(MediaFocalAnchorPreset::Normalized { fx, fy });
        let (rx, ry) = model.focal_anchor.normalized_coords();
        assert!((rx - exp_x).abs() <= f32::EPSILON && (ry - exp_y).abs() <= f32::EPSILON);
    }

    // Target dimensions clamp strictly to 1..=4096.
    model.set_target_dimensions(0, 0);
    assert_eq!(
        (model.target_width, model.target_height),
        (MIN_MEDIA_DIMENSION, MIN_MEDIA_DIMENSION)
    );
    model.set_target_dimensions(u32::MAX, u32::MAX);
    assert_eq!(
        (model.target_width, model.target_height),
        (MAX_MEDIA_DIMENSION, MAX_MEDIA_DIMENSION)
    );

    // Video FPS clamps strictly to 1..=60 (covering 0 and saturated u32::MAX -> u8::MAX).
    model.set_target_fps(Some(0));
    assert_eq!(model.target_fps, Some(MIN_MEDIA_FPS));
    let saturated_max_fps = u8::try_from(u32::MAX).unwrap_or(u8::MAX);
    model.set_target_fps(Some(saturated_max_fps));
    assert_eq!(model.target_fps, Some(MAX_MEDIA_FPS));

    // Direct struct-field tampering must still fail closed in validate() / apply_and_export().
    let mut tampered = model.clone();
    tampered.zoom_factor = f32::NAN;
    assert!(tampered.apply_and_export().is_err());

    let mut tampered_dim = model.clone();
    tampered_dim.target_width = 0;
    assert!(tampered_dim.apply_and_export().is_err());
    tampered_dim.target_width = MAX_MEDIA_DIMENSION + 1;
    assert!(tampered_dim.apply_and_export().is_err());

    let mut tampered_fps = model.clone();
    tampered_fps.target_fps = Some(0);
    assert!(tampered_fps.apply_and_export().is_err());
    tampered_fps.target_fps = Some(MAX_MEDIA_FPS + 1);
    assert!(tampered_fps.apply_and_export().is_err());

    // Bidi/control/oversized capture_id fails closed.
    for bad_id in [
        "".to_owned(),
        "   ".to_owned(),
        "cap\u{202E}png".to_owned(),
        "cap\u{2066}iso".to_owned(),
        "cap\x00nul".to_owned(),
        "x".repeat(MAX_MEDIA_CAPTURE_ID_LEN + 1),
    ] {
        let mut bad_model = PostCaptureMediaEditorModel::default();
        bad_model.load_capture(LoadedMediaCaptureSummary {
            capture_id: bad_id,
            kind: MediaCaptureKind::Screenshot,
            source_format: "png".to_owned(),
            source_width: 640,
            source_height: 480,
            source_fps: None,
            frame_count: None,
        });
        assert!(bad_model.validate().is_err());
        assert!(bad_model.apply_and_export().is_err());
    }
}

#[test]
fn media_editor_commands_always_carry_user_direct_trust_and_sanitize_status() {
    let mut shell = human_shell();
    shell.load_media_capture(sample_video_capture());
    let ed = shell.media_editor_mut();
    ed.apply_zoom_preset(MediaZoomPreset::new(4.0, MediaFocalAnchorPreset::TopRight));
    ed.set_target_dimensions(1280, 720);
    ed.set_resize_mode(MediaResizeModeOption::Cover);
    ed.set_target_fps(Some(60));
    ed.set_export_format(MediaExportFormatOption::Mp4);

    let cmd = shell.apply_and_export_media_edit().expect("valid export");
    match &cmd {
        PostCaptureMediaEditCommand::ApplyAndExport {
            capture_id,
            zoom_factor,
            focal_x,
            focal_y,
            target_width,
            target_height,
            resize_mode,
            target_fps,
            export_format,
            intended_trust,
        } => {
            assert_eq!(capture_id, "vid-cap-001");
            assert!((*zoom_factor - 4.0).abs() <= f32::EPSILON);
            assert!((*focal_x - 1.0).abs() <= f32::EPSILON && focal_y.abs() <= f32::EPSILON);
            assert_eq!((*target_width, *target_height), (1280, 720));
            assert_eq!(*resize_mode, MediaResizeModeOption::Cover);
            assert_eq!(*target_fps, Some(60));
            assert_eq!(*export_format, MediaExportFormatOption::Mp4);
            assert_eq!(*intended_trust, TrustLevel::UserDirect);
            assert_ne!(*intended_trust, TrustLevel::UntrustedWebContent);
            assert_ne!(*intended_trust, TrustLevel::ExternalToolOutput);
        }
        other => panic!("expected ApplyAndExport, got {other:?}"),
    }

    // Export status sanitization strips bidi/control characters and caps length.
    let raw_status = format!("ok\u{202E}\u{2066}\x07\u{FEFF}{}", "A".repeat(400));
    shell.media_editor_mut().set_last_export_status(raw_status);
    let status = shell.media_editor().last_export_status.as_deref().unwrap();
    assert!(!status.contains(['\u{202E}', '\u{2066}', '\x07', '\u{FEFF}']));
    assert!(status.chars().count() <= MAX_MEDIA_CAPTURE_ID_LEN);

    let reset_cmd = shell.reset_media_edits().expect("reset command");
    assert_eq!(
        reset_cmd,
        PostCaptureMediaEditCommand::ResetEdits {
            capture_id: "vid-cap-001".to_owned(),
        }
    );

    let queued = shell.drain_shell_commands();
    assert!(queued.contains(&ShellActionCommand::PostCaptureMediaEdit(cmd)));
    assert!(queued.contains(&ShellActionCommand::PostCaptureMediaEdit(reset_cmd)));
}

#[test]
fn media_metadata_and_translation_layouts_enforce_wcag_24px_targets_across_devices_and_zoom() {
    let media_model = PostCaptureMediaEditorModel::default();
    let meta_model = FileMetadataInspectorModel::default();
    let tr_model = TranslationOverrideModel::default();
    for (label, viewport, safe_area) in cross_device_viewport_matrix() {
        for zoom in [1.0_f32, 2.0_f32] {
            let r = ResponsiveLayout::from_viewport_and_font_scale(viewport, safe_area, None, zoom);

            let ml = media_model.compute_layout(&r);
            assert_all_wcag_targets(
                label,
                zoom,
                ml.panel_rect,
                &[
                    ("zoom", ml.zoom_controls_rect),
                    ("focal", ml.focal_anchor_rect),
                    ("resize", ml.resize_controls_rect),
                    ("export", ml.export_format_rect),
                    ("apply", ml.apply_export_button_rect),
                    ("reset", ml.reset_button_rect),
                ],
            );

            let il = meta_model.compute_layout(&r);
            assert_all_wcag_targets(
                label,
                zoom,
                il.panel_rect,
                &[
                    ("file_ref", il.file_ref_input_rect),
                    ("inspect", il.inspect_button_rect),
                    ("clear", il.clear_button_rect),
                    ("details", il.details_region_rect),
                ],
            );

            let tl = tr_model.compute_layout(&r);
            assert_all_wcag_targets(
                label,
                zoom,
                tl.panel_rect,
                &[
                    ("default_en", tl.default_english_rect),
                    ("original", tl.original_language_rect),
                    ("custom_input", tl.custom_language_input_rect),
                    ("apply_custom", tl.apply_custom_language_rect),
                ],
            );
        }
    }
}

// ============================================================================
// 2. Universal File Metadata Inspector UI (PR #189)
// ============================================================================

#[test]
fn metadata_inspector_sanitizes_adversarial_strings_enforces_bounds_and_flags_spoofing() {
    let mut shell = human_shell();

    for bad_ref in [
        "".to_owned(),
        "   \t  ".to_owned(),
        "invoice\u{202E}fdp.exe".to_owned(),
        "report\u{2066}hidden\u{2069}.pdf".to_owned(),
        "bom\u{FEFF}file.png".to_owned(),
        "ctrl\x00null.bin".to_owned(),
        "c1\u{0085}nel.txt".to_owned(),
        "c1\u{009B}csi.txt".to_owned(),
        "a".repeat(MAX_INSPECT_FILE_REF_CHARS + 1),
    ] {
        assert!(
            shell.request_file_metadata_inspection(&bad_ref).is_err(),
            "expected adversarial file ref to fail closed: {bad_ref:?}"
        );
        assert!(shell.metadata_inspector().last_error.is_some());
    }

    let inspect_cmd = shell
        .request_file_metadata_inspection("  /downloads/report.pdf  ")
        .expect("valid file ref");
    assert_eq!(
        inspect_cmd,
        FileMetadataInspectorCommand::InspectFile {
            file_ref: "/downloads/report.pdf".to_owned(),
            intended_trust: TrustLevel::UserDirect,
        }
    );

    let adversarial_properties: Vec<MetadataPropertyEntry> = (0..(MAX_UI_METADATA_PROPERTIES + 25))
        .map(|i| {
            MetadataPropertyEntry::new(
                format!("Key\u{202E}\u{2066}\x07\u{009B}_{i}"),
                format!(
                    "ghp_secretTokenValue\u{FEFF}\x1B\u{0085}_{i}_{}",
                    "Z".repeat(MAX_UI_METADATA_FIELD_CHARS + 50)
                ),
            )
        })
        .collect();
    let adversarial_embedded: Vec<SanitizedEmbeddedMetadataEntry> = (0
        ..(MAX_UI_EMBEDDED_METADATA_ENTRIES + 30))
        .map(|i| {
            SanitizedEmbeddedMetadataEntry::new(
                format!("Authorization\u{202E}_{i}"),
                format!("Bearer sk-live-secret-\u{2066}\x00\u{FEFF}_{i}"),
                format!("png:tEXt\u{200F}\x08_{i}"),
                true,
            )
        })
        .collect();

    let spoofed = InspectedFileSummary {
        file_name: "invoice\u{202E}\u{2066}\u{FEFF}\x00\u{0085}fdp.exe".to_owned(),
        detected_format: "pe\u{202E}\x1B".to_owned(),
        canonical_extension: "exe\u{2066}".to_owned(),
        mime_type: "application/octet-stream\u{FEFF}\n".to_owned(),
        extension_mismatch: true,
        byte_size: 98_765,
        sha256_hex: format!("{}\u{202E}\x00extra", "f".repeat(64)),
        trust_level: TrustLevel::UntrustedWebContent,
        provenance_label: format!(
            "download:https://evil.example/\u{202E}\u{2066}token=sk-12345\x07{}",
            "q".repeat(MAX_UI_METADATA_FIELD_CHARS + 32)
        ),
        properties: adversarial_properties,
        embedded_metadata: adversarial_embedded,
    };

    shell.sync_inspected_file_metadata(spoofed);

    let mi = shell.metadata_inspector();
    assert!(mi.is_extension_mismatch_warning_active());
    assert_eq!(
        mi.spoofing_warning_badge(),
        Some(EXTENSION_MISMATCH_WARNING_BADGE)
    );
    let snap = shell.accessibility_snapshot();
    assert_eq!(
        snap.latest_announcement.politeness,
        LivePoliteness::Assertive
    );
    assert!(
        snap.latest_announcement
            .message
            .contains(EXTENSION_MISMATCH_WARNING_BADGE)
    );

    let active = mi.active_file.as_ref().expect("active file present");
    assert_eq!(active.file_name, "invoicefdp.exe");
    assert_eq!(active.detected_format, "pe");
    assert_eq!(active.canonical_extension, "exe");
    assert_eq!(active.mime_type, "application/octet-stream");
    assert_eq!(active.sha256_hex.len(), 64);
    assert!(active.provenance_label.chars().count() <= MAX_UI_METADATA_FIELD_CHARS);
    assert!(!active.provenance_label.contains(['\u{202E}', '\u{2066}']));

    assert_eq!(active.properties.len(), MAX_UI_METADATA_PROPERTIES);
    assert_eq!(
        active.embedded_metadata.len(),
        MAX_UI_EMBEDDED_METADATA_ENTRIES
    );
    for prop in &active.properties {
        assert!(!prop.key.chars().any(char::is_control));
        assert!(!prop.key.contains(['\u{202E}', '\u{2066}']));
        assert!(!prop.value.contains(['\u{FEFF}', '\x1B']));
        assert!(prop.value.chars().count() <= MAX_UI_METADATA_FIELD_CHARS);
    }
    for entry in &active.embedded_metadata {
        assert!(entry.redacted);
        assert!(!entry.key.contains('\u{202E}'));
        assert!(!entry.value.contains(['\u{2066}', '\x00']));
        assert!(!entry.source.contains(['\u{200F}', '\x08']));
    }

    for idx in 0..(MAX_RECENT_INSPECTED_FILES + 10) {
        let mut s = sample_inspected_file(&format!("doc_{idx}.png"), false);
        s.sha256_hex = format!("{idx:064x}");
        shell.sync_inspected_file_metadata(s);
    }
    assert_eq!(
        shell.metadata_inspector().recent_files.len(),
        MAX_RECENT_INSPECTED_FILES
    );
    assert!(
        !shell
            .metadata_inspector()
            .is_extension_mismatch_warning_active()
    );
    assert_eq!(
        shell
            .accessibility_snapshot()
            .latest_announcement
            .politeness,
        LivePoliteness::Polite
    );
}

// ============================================================================
// 3. Agent Translation Override & Multi-Agent Chat Moderation UI (PR #182)
// ============================================================================

#[test]
fn translation_override_rejects_adversarial_bcp47_tags_and_preserves_fail_closed_defaults() {
    let mut model = TranslationOverrideModel::default();
    assert_eq!(
        model.active_mode,
        AgentTranslationOverrideMode::DefaultEnglish
    );
    assert_eq!(model.active_mode.target_language_tag(), Some("en"));
    assert_eq!(model.active_mode_badge(), DEFAULT_ENGLISH_BADGE_LABEL);

    for (raw, expected) in [
        (" EN ", "en"),
        ("pt-br", "pt-BR"),
        ("zh-hans-cn", "zh-Hans-CN"),
        ("sr-cyrl-rs", "sr-Cyrl-RS"),
        ("es-419", "es-419"),
        ("de-ch-1996", "de-CH-1996"),
        ("en-u-ca-gregory", "en-u-ca-gregory"),
        ("en-x-custom", "en-x-custom"),
    ] {
        assert_eq!(
            validate_and_canonicalize_bcp47_tag(raw).expect("valid BCP-47 tag"),
            expected
        );
    }

    let cmd = model
        .apply_user_requested_language("pt-br")
        .expect("valid custom language");
    assert_eq!(
        cmd,
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        }
    );

    // Adversarial BCP-47 tags: empty, overlong, bidi, control, non-ASCII, malformed subtags.
    let overlong = format!("en-{}", "a".repeat(MAX_BCP47_TAG_LEN));
    let invalid_tags = [
        "",
        "   ",
        "\t",
        overlong.as_str(),
        "\u{202E}en",
        "en\u{2066}-US",
        "\u{FEFF}en",
        "en\x00",
        "en\nUS",
        "en\u{0085}US",
        "en us",
        "-en",
        "en-",
        "en--US",
        "e",
        "engl",
        "123",
        "en-x",
        "en-u-a",
        "en-US-Latn",
        "en-toolongsubtag",
        "français",
        "en_US",
        "en;drop",
    ];
    for invalid in invalid_tags {
        assert!(
            validate_and_canonicalize_bcp47_tag(invalid).is_err(),
            "expected invalid BCP-47 tag to fail closed: {invalid:?}"
        );
        assert!(model.apply_user_requested_language(invalid).is_err());
        assert_eq!(
            model.active_mode,
            AgentTranslationOverrideMode::UserRequestedLanguage("pt-BR".to_owned())
        );
        assert!(model.last_error.is_some());
    }

    let orig = model.select_original_language();
    assert_eq!(
        orig,
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::OriginalLanguage,
            intended_trust: TrustLevel::UserDirect,
        }
    );
    assert_eq!(model.active_mode_badge(), ORIGINAL_LANGUAGE_BADGE_LABEL);
    assert_eq!(model.active_mode.target_language_tag(), None);

    let reset = model.select_default_english();
    assert_eq!(
        reset,
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::DefaultEnglish,
            intended_trust: TrustLevel::UserDirect,
        }
    );
    assert!(model.last_error.is_none());
}

#[test]
fn ai_inspector_chat_moderation_emits_user_direct_commands_and_exposes_policy_state() {
    let mut inspector = AiInspectorModel::default();

    assert_eq!(
        inspector.chat_policy,
        MultiAgentChatPolicySummary::default()
    );
    assert!(inspector.chat_policy.text_only_enforced);
    assert_eq!(
        inspector.chat_policy.max_message_chars,
        MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS
    );
    assert_eq!(
        inspector.chat_policy.min_message_interval_ms,
        MULTI_AGENT_CHAT_MIN_INTERVAL_MS
    );
    assert!(inspector.chat_policy.permanent_spam_ban_enforced);
    let policy_label = inspector.chat_policy_summary_label();
    assert!(policy_label.contains("Text-only chat"));
    assert!(policy_label.contains("10000-char cap"));
    assert!(policy_label.contains("1 msg/sec rate limit"));
    assert!(policy_label.contains("Permanent spam ban"));

    let overlong_id = "a".repeat(MAX_CHAT_PARTICIPANT_ID_LEN + 1);
    let bad_ids = [
        "",
        "   ",
        "bot\u{202E}1",
        "bot\u{2066}2",
        "bot\u{FEFF}3",
        "bot\x00nul",
        "bot\nnewline",
        overlong_id.as_str(),
    ];
    for bad_id in bad_ids {
        assert!(inspector.inspect_chat_participant(bad_id).is_err());
        assert!(inspector.ban_chat_participant(bad_id, "spam").is_err());
        assert!(inspector.unban_chat_participant(bad_id, "review").is_err());
        assert!(inspector.silence_chat_participant(bad_id, "quiet").is_err());
        assert!(inspector.last_moderation_error.is_some());
    }

    let inspect_cmd = inspector
        .inspect_chat_participant("  agent-alpha  ")
        .expect("inspect command");
    assert_eq!(
        inspect_cmd,
        ChatModerationCommand {
            participant_id: "agent-alpha".to_owned(),
            action: ChatModerationAction::InspectParticipant,
            reason: None,
            intended_trust: TrustLevel::UserDirect,
        }
    );

    let ban_cmd = inspector
        .ban_chat_participant("agent-spammer", "Exceeded 1 msg/sec limit")
        .expect("ban command");
    assert_eq!(ban_cmd.action, ChatModerationAction::BanParticipant);
    assert_eq!(ban_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(inspector.is_participant_banned("agent-spammer"));

    let silence_cmd = inspector
        .silence_chat_participant("agent-noisy", "Looping output")
        .expect("silence command");
    assert_eq!(silence_cmd.action, ChatModerationAction::SilenceParticipant);
    assert_eq!(silence_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(inspector.is_participant_silenced("agent-noisy"));

    let summary_before_unban = inspector.chat_controls_accessibility_summary();
    assert_eq!(
        summary_before_unban.banned_participant_ids,
        vec!["agent-spammer".to_owned()]
    );
    assert_eq!(
        summary_before_unban.silenced_participant_ids,
        vec!["agent-noisy".to_owned()]
    );
    assert!(summary_before_unban.text_only_enforced);
    assert_eq!(
        summary_before_unban.max_message_chars,
        MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS
    );

    let unban_cmd = inspector
        .unban_chat_participant("agent-spammer", "Human override")
        .expect("unban command");
    assert_eq!(unban_cmd.action, ChatModerationAction::UnbanParticipant);
    assert_eq!(unban_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(!inspector.is_participant_banned("agent-spammer"));
}

// ============================================================================
// 4. Collision-Free AccessKit Partitioning (NodeId 24..=32 + Viewport Base)
// ============================================================================

#[cfg(feature = "accesskit")]
mod accesskit_partitioning_tests {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use browser_core::{
        ActionRiskLevel, AuthorizationRiskAssessment, InMemoryTabManager, TabManager,
    };
    use browser_ui::{
        AccessKitBridge, BannedParticipantRecord, BrowserDrawerKind, SafetyPromptModel, UiShell,
        VIEWPORT_NODE_ID_BASE, ViewportAccessibilityNode, ViewportAccessibilitySubtree,
        ViewportNodeRole,
    };

    use super::*;

    #[test]
    fn accesskit_bridge_partitions_nodes_24_to_32_without_collision_and_emits_spoofing_alert() {
        let mut tabs = InMemoryTabManager::new("ak-session");
        let t1 = tabs
            .create_tab("https://example.org/workspace")
            .expect("tab 1");
        let _t2 = tabs.create_tab("https://example.org/docs").expect("tab 2");

        let mut shell = human_shell();
        shell.set_accessibility_bridge(Box::new(AccessKitBridge::new()));
        shell.sync_tabs(&tabs.list_tabs());

        let mut vp_nodes = BTreeMap::new();
        let mut main_node = ViewportAccessibilityNode::new(1, ViewportNodeRole::Main, "Main");
        main_node.children = vec![2];
        vp_nodes.insert(1, main_node);
        vp_nodes.insert(
            2,
            ViewportAccessibilityNode::new(2, ViewportNodeRole::Button, "Submit"),
        );
        shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
            title: "Example Page".to_owned(),
            lang: "en-US".to_owned(),
            viewport_rect: Some(shell.layout().web_viewport_rect),
            root_ids: vec![1],
            nodes: vp_nodes,
            ..ViewportAccessibilitySubtree::default()
        });

        shell.open_drawer(BrowserDrawerKind::AiInspector);
        shell.sync_multi_agent_banned_participants(vec![BannedParticipantRecord {
            participant_id: "spam-bot".to_owned(),
            reason: "Rate limit violation".to_owned(),
        }]);
        let _ = shell
            .ai_inspector_mut()
            .silence_chat_participant("noisy-bot", "Rate throttle");
        let _ = shell.set_agent_translation_override_language("zh-hans");

        shell.load_media_capture(sample_video_capture());
        shell.media_editor_mut().set_zoom_factor(f32::NAN);
        shell.sync_inspected_file_metadata(sample_inspected_file("invoice.pdf.exe", true));

        let assessment = AuthorizationRiskAssessment {
            level: ActionRiskLevel::High,
            score: 80,
            source_trust: TrustLevel::UntrustedWebContent,
            origin: "https://example.org".to_owned(),
            action_kind: "form.submit".to_owned(),
            reasons: vec!["Untrusted submit".to_owned()],
        };
        shell.open_safety_prompt(SafetyPromptModel::from_pre_authorization(
            &assessment,
            "Submit form",
            Some("dom:form#checkout".to_owned()),
            3,
        ));

        let update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());

        let mut seen = HashSet::new();
        let mut by_id = HashMap::new();
        for (id, node) in &update.nodes {
            assert!(seen.insert(*id), "duplicate AccessKit NodeId: {id:?}");
            by_id.insert(*id, node);
        }

        let expected_ids = [
            (AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID, 24),
            (AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID, 25),
            (
                AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
                26,
            ),
            (AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID, 27),
            (AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID, 28),
            (AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID, 29),
            (AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID, 30),
            (AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID, 31),
            (AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID, 32),
        ];
        for (node_id, raw) in expected_ids {
            assert_eq!(node_id, accesskit::NodeId(raw));
            assert!(
                by_id.contains_key(&node_id),
                "expected NodeId({raw}) in AccessKit TreeUpdate"
            );
        }

        assert!(by_id.contains_key(&AccessKitBridge::tab_node_id(t1)));
        let vp_root_id = AccessKitBridge::viewport_node_id(1);
        assert_eq!(vp_root_id.0, VIEWPORT_NODE_ID_BASE + 1);
        assert!(by_id.contains_key(&vp_root_id));
        assert!(AccessKitBridge::is_viewport_node_id(vp_root_id));
        assert!(!AccessKitBridge::is_viewport_node_id(accesskit::NodeId(32)));

        let meta_status = by_id[&AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID];
        let media_status = by_id[&AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID];
        for node in [meta_status, media_status] {
            assert_eq!(node.role(), accesskit::Role::Alert);
            assert_eq!(node.live(), Some(accesskit::Live::Assertive));
        }
        assert!(
            meta_status
                .value()
                .is_some_and(|v| v.contains(EXTENSION_MISMATCH_WARNING_BADGE))
        );

        shell.media_editor_mut().set_zoom_factor(1.5);
        shell.sync_inspected_file_metadata(sample_inspected_file("clean.png", false));
        let clean_update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());
        let clean_map: HashMap<_, _> = clean_update.nodes.iter().map(|(id, n)| (*id, n)).collect();
        for id in [
            AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
            AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID,
        ] {
            assert_eq!(clean_map[&id].role(), accesskit::Role::Status);
            assert_eq!(clean_map[&id].live(), Some(accesskit::Live::Polite));
        }
    }
}

// ============================================================================
// 5. gui-wgpu Headless egui::Context Rendering Regression Tests
// ============================================================================

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_headless_rendering_tests {
    use browser_core::{InMemoryTabManager, TabManager};
    use browser_ui::{
        AgentActivityEntry, AgentActivityKind, BannedParticipantRecord, BrowserDrawerKind,
        ChromeDrawerInputState, SurfaceAttachmentState, UiShell, WgpuEguiUiHost,
        render_desktop_chrome,
    };

    use super::*;

    fn raw_input_for(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        }
    }

    fn assert_drawer_renders(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        width: f32,
        height: f32,
        desc: &str,
    ) {
        let (mut out, res) = host.render_chrome_frame(shell, raw_input_for(width, height));
        out.textures_delta.clear();
        assert!(
            !out.shapes.is_empty() && res.right_drawer_visible,
            "{desc} drawer failed to render"
        );
    }

    #[test]
    fn headless_egui_renders_media_metadata_translation_and_ai_inspector_across_devices() {
        let mut tabs = InMemoryTabManager::new("egui-headless-session");
        tabs.create_tab("https://www.rust-lang.org")
            .expect("create tab");

        let mut shell = human_shell();
        shell.sync_tabs(&tabs.list_tabs());

        shell.load_media_capture(sample_video_capture());
        shell.media_editor_mut().set_zoom_factor(2.0);
        shell.media_editor_mut().set_zoom_factor(f32::NAN);

        shell.sync_inspected_file_metadata(sample_inspected_file("diagram.png", false));
        let mut spoofed = sample_inspected_file("invoice.pdf.exe", true);
        spoofed.sha256_hex = "b".repeat(64);
        spoofed
            .embedded_metadata
            .push(SanitizedEmbeddedMetadataEntry::new(
                "Token",
                "[REDACTED]",
                "pdf:Info",
                true,
            ));
        shell.sync_inspected_file_metadata(spoofed);

        let _ = shell.set_agent_translation_override_language("fr");
        let _ = shell.set_agent_translation_override_language("\u{202E}bad");

        shell
            .ai_inspector_mut()
            .record_activity(AgentActivityEntry {
                entry_id: 1,
                timestamp_ms: 1_700_000_000_000,
                agent_id: "planner-1".to_owned(),
                bridge_channel: Some("mcp-bridge".to_owned()),
                kind: AgentActivityKind::MultiAgentBridgeMessage,
                summary: "Shared normalized page summary".to_owned(),
                step_index: 1,
                redacted: false,
            });
        shell.sync_multi_agent_banned_participants(vec![BannedParticipantRecord {
            participant_id: "spammer-9".to_owned(),
            reason: "Rate limit exceeded".to_owned(),
        }]);
        let _ = shell
            .ai_inspector_mut()
            .silence_chat_participant("worker-3", "Operator pause");

        let mut host = WgpuEguiUiHost::default();
        host.egui_ctx().enable_accesskit();

        for (label, viewport, safe_area) in cross_device_viewport_matrix() {
            shell.update_viewport(viewport, safe_area);

            for zoom in [1.0_f32, 2.0_f32] {
                let mut settings = shell.settings().clone();
                settings.font_scale = zoom;
                shell.update_settings(settings);

                let (w, h) = (viewport.width as f32, viewport.height as f32);

                shell.close_drawer();
                let ds = host.drawer_state_mut();
                (
                    ds.settings_open,
                    ds.metadata_inspector_open,
                    ds.media_editor_open,
                ) = (false, false, true);
                assert_drawer_renders(&mut host, &mut shell, w, h, label);

                let ds = host.drawer_state_mut();
                (ds.media_editor_open, ds.metadata_inspector_open) = (false, true);
                assert_drawer_renders(&mut host, &mut shell, w, h, label);

                let ds = host.drawer_state_mut();
                (ds.metadata_inspector_open, ds.settings_open) = (false, true);
                assert_drawer_renders(&mut host, &mut shell, w, h, label);

                host.drawer_state_mut().settings_open = false;
                shell.open_drawer(BrowserDrawerKind::AiInspector);
                assert_drawer_renders(&mut host, &mut shell, w, h, label);
            }
        }

        // Exercise direct egui::Context::run_ui + render_desktop_chrome with unloaded Media Editor.
        shell.media_editor_mut().loaded_capture = None;
        let ctx = egui::Context::default();
        let mut drawer_state = ChromeDrawerInputState {
            media_editor_open: true,
            ..ChromeDrawerInputState::default()
        };
        let mut rendered_drawer = false;
        let mut out = ctx.run_ui(raw_input_for(1280.0, 720.0), |ui| {
            let res = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_state,
            );
            rendered_drawer = res.right_drawer_visible;
        });
        out.textures_delta.clear();
        assert!(rendered_drawer && !out.shapes.is_empty());
    }
}
