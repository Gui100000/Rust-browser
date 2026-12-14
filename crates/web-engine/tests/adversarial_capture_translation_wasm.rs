#![forbid(unsafe_code)]

use web_engine::{
    AriaRole, AspectRatioPreset, CaptureCropSpec, CaptureError, CaptureOutcome, CaptureQuality,
    CompatibilitySeverity, GranularScreenshotRequest, MAX_CAPTURE_DIMENSION,
    MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE, MIN_CAPTURE_ZOOM_SCALE, NodeId, PFS_MAGIC,
    PixelCropRect, PureRustWebEngine, RecordingError, RenderMode, RenderedFrame, SemanticGraph,
    SemanticNode, TranslationAudience, TranslationPolicy, TranslationTargetLanguage,
    ValidatingWasmRuntime, VideoContainerFormat, VideoRecordingConfig, ViewportOrientation,
    ViewportRecorder, WasmBinaryKind, WasmExecutionLimits, WasmRuntime, WasmRuntimeKind,
    WebFeatureCategory, WebPageTranslationEngine, crop_and_zoom_rgba, sanitize_untrusted_text,
};

// ---------------------------------------------------------------------------
// WasmRuntime / WasmiRuntime adversarial & regression tests
// ---------------------------------------------------------------------------

#[cfg(feature = "wasmi")]
mod wasm_adversarial_tests {
    use web_engine::{
        CompatibilitySeverity, EngineError, WasmBinaryKind, WasmExecutionLimits, WasmRuntime,
        WasmRuntimeKind, WasmiRuntime, WebFeatureCategory,
    };

    fn encode_leb_u32(mut value: u32, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    /// Valid Core Wasm module exporting `main() -> i32` returning `20 + 22 = 42`.
    fn build_add_42_module() -> Vec<u8> {
        vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // \0asm v1
            0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // Type: () -> i32
            0x03, 0x02, 0x01, 0x00, // Func: 1 func (type 0)
            0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, // Export "main"
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b, // Code
        ]
    }

    /// Valid Core Wasm module exporting `main()` with an infinite loop.
    fn build_infinite_loop_module() -> Vec<u8> {
        vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // \0asm v1
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type: () -> ()
            0x03, 0x02, 0x01, 0x00, // Func: 1 func (type 0)
            0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, // Export "main"
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b, // loop; br 0
        ]
    }

    /// Valid Core Wasm module requesting `initial_pages` linear memory pages (64 KiB each).
    fn build_memory_module(initial_pages: u8) -> Vec<u8> {
        vec![
            0x00,
            0x61,
            0x73,
            0x6d,
            0x01,
            0x00,
            0x00,
            0x00, // \0asm v1
            0x05,
            0x03,
            0x01,
            0x00,
            initial_pages, // Memory section
        ]
    }

    fn build_core_module_with_func_imports(imports: &[(&str, &str)]) -> Vec<u8> {
        let mut section = Vec::new();
        encode_leb_u32(imports.len() as u32, &mut section);
        for (module_name, field_name) in imports {
            encode_leb_u32(module_name.len() as u32, &mut section);
            section.extend_from_slice(module_name.as_bytes());
            encode_leb_u32(field_name.len() as u32, &mut section);
            section.extend_from_slice(field_name.as_bytes());
            section.push(0x00); // func import
            section.push(0x00); // typeidx 0
        }

        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        wasm.push(2); // Import section ID
        encode_leb_u32(section.len() as u32, &mut wasm);
        wasm.extend_from_slice(&section);
        wasm
    }

    #[test]
    fn wasmi_valid_core_module_returns_nonzero_deterministic_fuel_consumed() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default().with_max_fuel(10_000);
        let wasm = build_add_42_module();

        let first = runtime
            .execute_module(&wasm, &limits)
            .expect("valid Core Wasm module must execute");
        let second = runtime
            .execute_module(&wasm, &limits)
            .expect("repeated execution must succeed");

        assert_eq!(first.kind, WasmBinaryKind::CoreModule);
        assert_eq!(first.runtime_kind, WasmRuntimeKind::PureRustInterpreter);
        assert_eq!(first.module_bytes, wasm.len());
        assert_eq!(first.output.as_deref(), Some("42"));
        assert!(first.diagnostics.is_empty());
        assert!(
            first.fuel_consumed > 0,
            "executed Core Wasm module must report non-zero fuel_consumed"
        );
        assert!(first.fuel_consumed <= limits.max_fuel);
        assert_eq!(
            first.fuel_consumed, second.fuel_consumed,
            "fuel_consumed must be deterministic across identical executions"
        );
    }

    #[test]
    fn wasmi_infinite_loop_traps_deterministically_under_fuel_cap() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default().with_max_fuel(500);
        let wasm = build_infinite_loop_module();

        let err = runtime
            .execute_module(&wasm, &limits)
            .expect_err("infinite loop must trap under fuel cap");
        assert!(
            matches!(err, EngineError::WasmError(ref msg) if msg.to_ascii_lowercase().contains("fuel")),
            "expected fuel exhaustion error, got: {err:?}"
        );
    }

    #[test]
    fn wasmi_oversized_linear_memory_fails_closed() {
        let runtime = WasmiRuntime::new();
        // Limit to 1 page (64 KiB); module requests 8 pages (512 KiB).
        let limits = WasmExecutionLimits::default().with_max_memory_bytes(64 * 1024);
        let wasm = build_memory_module(8);

        let err = runtime
            .execute_module(&wasm, &limits)
            .expect_err("oversized linear memory request must fail closed");
        assert!(matches!(err, EngineError::WasmError(_)));
    }

    #[test]
    fn wasmi_component_model_and_wasi_imports_degrade_gracefully_with_diagnostics() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default();

        // Component Model preamble (\0asm + layer 0x0d 0x00 0x01 0x00).
        let component_report = runtime
            .execute_module(b"\0asm\x0d\x00\x01\x00", &limits)
            .expect("Component Model binary must degrade gracefully");
        assert_eq!(component_report.kind, WasmBinaryKind::ComponentModel);
        assert_eq!(component_report.fuel_consumed, 0);
        assert!(component_report.output.is_none());
        assert!(component_report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "WebAssembly.ComponentModel"
        }));

        // Core Wasm module importing wasi:* namespaces.
        let wasi_module = build_core_module_with_func_imports(&[
            ("wasi:cli/stdout", "get-stdout"),
            ("wasi:http/outgoing-handler", "handle"),
            ("wasi:filesystem/types", "stat"),
        ]);
        let wasi_report = runtime
            .execute_module(&wasi_module, &limits)
            .expect("Core module with wasi:* imports must degrade gracefully");
        assert_eq!(wasi_report.kind, WasmBinaryKind::CoreModule);
        assert_eq!(wasi_report.fuel_consumed, 0);
        assert!(wasi_report.output.is_none());
        assert!(wasi_report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "WebAssembly.WasiPreview2"
                && d.message.contains("wasi:cli/stdout")
                && d.message.contains("wasi:http/outgoing-handler")
                && d.message.contains("wasi:filesystem/types")
        }));
    }
}

#[test]
fn validating_wasm_runtime_reports_zero_fuel_consumed() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default();
    let report = runtime
        .execute_module(b"\0asm\x01\x00\x00\x00", &limits)
        .expect("validating stub should accept Core Wasm preamble");
    assert_eq!(report.kind, WasmBinaryKind::CoreModule);
    assert_eq!(report.runtime_kind, WasmRuntimeKind::ValidatingStub);
    assert_eq!(report.fuel_consumed, 0);
    assert!(report.diagnostics.iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly
            && d.severity == CompatibilitySeverity::Unsupported
    }));
}

// ---------------------------------------------------------------------------
// capture.rs adversarial & regression tests
// ---------------------------------------------------------------------------

#[test]
fn capture_enforces_oom_dimension_caps_and_rejects_invalid_aspect_ratios() {
    // Zero dimensions fail closed.
    let zero_dim = GranularScreenshotRequest::new()
        .with_dimensions(0, 720)
        .resolve_geometry();
    assert!(matches!(
        zero_dim,
        Err(CaptureError::InvalidDimensions {
            width: 0,
            height: 720
        })
    ));

    // Dimensions exceeding MAX_CAPTURE_DIMENSION fail closed.
    let oversized_edge = GranularScreenshotRequest::new()
        .with_dimensions(MAX_CAPTURE_DIMENSION + 1, 100)
        .resolve_geometry();
    assert!(matches!(
        oversized_edge,
        Err(CaptureError::DimensionsExceedLimit {
            max_dimension,
            max_pixels,
            ..
        }) if max_dimension == MAX_CAPTURE_DIMENSION && max_pixels == MAX_CAPTURE_TOTAL_PIXELS
    ));

    // Zooming a valid crop beyond MAX_CAPTURE_DIMENSION fails closed (OOM cap).
    let zoomed_oom = GranularScreenshotRequest::new()
        .with_dimensions(2048, 2048)
        .with_crop(CaptureCropSpec::ExactPixels(PixelCropRect::new(
            0, 0, 1025, 1025,
        )))
        .with_zoom_scale(4)
        .resolve_geometry();
    assert!(matches!(
        zoomed_oom,
        Err(CaptureError::DimensionsExceedLimit { .. })
    ));

    // Invalid custom aspect ratios with zero width or zero height are rejected.
    for invalid in [
        AspectRatioPreset::Custom {
            width: 0,
            height: 9,
        },
        AspectRatioPreset::Custom {
            width: 16,
            height: 0,
        },
        AspectRatioPreset::Custom {
            width: 0,
            height: 0,
        },
    ] {
        assert!(matches!(
            invalid.ratio_components(),
            Err(CaptureError::InvalidAspectRatio { .. })
        ));
        let req_res = GranularScreenshotRequest::new()
            .with_aspect_ratio(invalid)
            .with_orientation(ViewportOrientation::Landscape)
            .resolve_geometry();
        assert!(matches!(
            req_res,
            Err(CaptureError::InvalidAspectRatio { .. })
        ));
    }
}

#[test]
fn capture_rejects_zero_or_out_of_bounds_crop_rect_and_enforces_zoom_bounds() {
    // Zero width/height crop rects are rejected.
    for invalid_rect in [
        PixelCropRect::new(0, 0, 0, 10),
        PixelCropRect::new(0, 0, 10, 0),
        PixelCropRect::new(0, 0, 0, 0),
    ] {
        assert!(matches!(
            invalid_rect.validate_within(100, 100),
            Err(CaptureError::InvalidCropRect { .. })
        ));
    }

    // Out-of-bounds and u32::MAX overflow crop rects are rejected.
    for oob_rect in [
        PixelCropRect::new(90, 0, 11, 10),
        PixelCropRect::new(0, 95, 10, 6),
        PixelCropRect::new(100, 0, 1, 1),
        PixelCropRect::new(u32::MAX, 0, 1, 1),
        PixelCropRect::new(0, u32::MAX, 1, 1),
    ] {
        assert!(matches!(
            oob_rect.validate_within(100, 100),
            Err(CaptureError::CropOutOfBounds {
                viewport_width: 100,
                viewport_height: 100,
                ..
            })
        ));
    }

    // Builder clamps zoom scale into 1..=4x.
    assert_eq!(
        GranularScreenshotRequest::new()
            .with_zoom_scale(0)
            .zoom_scale,
        MIN_CAPTURE_ZOOM_SCALE
    );
    assert_eq!(
        GranularScreenshotRequest::new()
            .with_zoom_scale(99)
            .zoom_scale,
        MAX_CAPTURE_ZOOM_SCALE
    );

    // Direct struct construction or direct crop_and_zoom_rgba rejects out-of-range zoom scales.
    let src = vec![0xAAu8; 32 * 32 * 4];
    let rect = PixelCropRect::new(4, 4, 8, 8);
    for bad_zoom in [0u8, 5u8, u8::MAX] {
        let mut req = GranularScreenshotRequest::new()
            .with_dimensions(32, 32)
            .with_crop(CaptureCropSpec::ExactPixels(rect));
        req.zoom_scale = bad_zoom;
        assert!(matches!(
            req.resolve_geometry(),
            Err(CaptureError::InvalidZoomScale { requested, .. }) if requested == bad_zoom
        ));
        assert!(matches!(
            crop_and_zoom_rgba(&src, 32, 32, rect, bad_zoom, CaptureQuality::Lossless),
            Err(CaptureError::InvalidZoomScale { requested, .. }) if requested == bad_zoom
        ));
    }

    // Valid 1..=4x zoom scales produce exact expected output dimensions.
    for zoom in MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE {
        let (out_w, out_h, out_rgba) =
            crop_and_zoom_rgba(&src, 32, 32, rect, zoom, CaptureQuality::Lossless)
                .expect("valid 1..=4x zoom should succeed");
        assert_eq!(out_w, rect.width * u32::from(zoom));
        assert_eq!(out_h, rect.height * u32::from(zoom));
        assert_eq!(out_rgba.len(), (out_w * out_h * 4) as usize);
    }
}

// ---------------------------------------------------------------------------
// translation.rs adversarial & regression tests
// ---------------------------------------------------------------------------

#[test]
fn translation_policy_enforces_exact_english_for_ai_and_rejects_invalid_bcp47() {
    let italian = TranslationTargetLanguage::parse("it").expect("valid BCP-47 tag");
    let pt_br = TranslationTargetLanguage::parse("pt-br").expect("valid BCP-47 tag");
    assert_eq!(pt_br.as_str(), "pt-BR");

    // AiAgent is ALWAYS forced to exact English ("en"), even if force_english_for_ai is false.
    let permissive_policy = TranslationPolicy {
        force_english_for_ai: false,
        ..TranslationPolicy::default()
    };
    assert_eq!(
        permissive_policy
            .resolve_target_language(TranslationAudience::AiAgent, &italian)
            .as_str(),
        "en"
    );
    assert_eq!(
        TranslationPolicy::default()
            .resolve_target_language(TranslationAudience::NonAgenticLlm, &pt_br)
            .as_str(),
        "en"
    );
    // Human honors validated requested target language.
    assert_eq!(
        TranslationPolicy::default()
            .resolve_target_language(TranslationAudience::Human, &pt_br)
            .as_str(),
        "pt-BR"
    );

    // Invalid BCP-47 tags fail closed.
    let too_long = "a".repeat(65);
    for invalid in [
        "",
        " ",
        "en us",
        "en\n",
        "en\u{202E}",
        "e",
        "english",
        "-en",
        "en-",
        "en--US",
        "en-x",
        "en-u-a",
        "fr_FR",
        "日本語",
        too_long.as_str(),
    ] {
        assert!(
            TranslationTargetLanguage::parse(invalid).is_err(),
            "invalid BCP-47 tag {invalid:?} must be rejected"
        );
    }
}

#[test]
fn translation_sanitizes_bidi_control_preserves_code_and_urls_and_restores_losslessly() {
    // Trojan Source bidi override/isolate + control characters are stripped.
    let poisoned = "Benvenuto\u{202E}\u{2066}\u{0007}\x1b[31m\t\n";
    let clean_text = sanitize_untrusted_text(poisoned, false);
    assert_eq!(clean_text, "Benvenuto[31m");

    let clean_code = sanitize_untrusted_text("fn main() {\n\tlet x = 1;\u{202E}\u{0000}\n}", true);
    assert_eq!(clean_code, "fn main() {\n\tlet x = 1;\n}");

    // Build a semantic graph with translatable Italian text, <pre>/<code> blocks, and a URL.
    let mut graph = SemanticGraph::new("https://example.org/it", "Test");
    let mut heading = SemanticNode::new(NodeId(1), AriaRole::Heading, "Benvenuto");
    heading.children = vec![NodeId(2), NodeId(3), NodeId(4)];

    let mut pre_node =
        SemanticNode::new(NodeId(2), AriaRole::CodeBlock, "benvenuto();\n\tinvia();");
    pre_node
        .attributes
        .insert("tag".to_owned(), "pre".to_owned());

    let mut code_node = SemanticNode::new(NodeId(3), AriaRole::Generic, "accedi");
    code_node
        .attributes
        .insert("tag".to_owned(), "code".to_owned());

    let url_node = SemanticNode::new(NodeId(4), AriaRole::Link, "https://example.org/accedi");

    graph.upsert_node(heading);
    graph.upsert_node(pre_node);
    graph.upsert_node(code_node);
    graph.upsert_node(url_node);
    graph.root_id = Some(NodeId(1));
    graph.rebuild_hash_cache();
    let original_hash = graph.merkle_root_hash();

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let requested_fr = TranslationTargetLanguage::parse("fr").expect("valid BCP-47 tag");
    let translated = engine
        .translate_graph(
            &graph,
            TranslationAudience::AiAgent,
            &requested_fr,
            Some("it"),
        )
        .expect("translation should succeed");

    // AI agent policy forced exact English ("en") despite "fr" request.
    assert_eq!(translated.target_language, "en");
    assert_eq!(
        translated.translated_graph.nodes[&NodeId(1)].text,
        "Welcome"
    );
    // <pre>, <code>, and URL are preserved verbatim.
    assert_eq!(
        translated.translated_graph.nodes[&NodeId(2)].text,
        "benvenuto();\n\tinvia();"
    );
    assert_eq!(translated.translated_graph.nodes[&NodeId(3)].text, "accedi");
    assert_eq!(
        translated.translated_graph.nodes[&NodeId(4)].text,
        "https://example.org/accedi"
    );

    // Lossless restoration reproduces original text and exact Merkle root hash.
    let restored = translated.restore_original_graph();
    assert_eq!(restored.nodes[&NodeId(1)].text, "Benvenuto");
    assert_eq!(restored.nodes[&NodeId(2)].text, "benvenuto();\n\tinvia();");
    assert_eq!(restored.nodes[&NodeId(3)].text, "accedi");
    assert_eq!(
        restored.nodes[&NodeId(4)].text,
        "https://example.org/accedi"
    );
    assert_eq!(restored.merkle_root_hash(), original_hash);
}

// ---------------------------------------------------------------------------
// recorder.rs adversarial & regression tests
// ---------------------------------------------------------------------------

fn dummy_rendered_frame(width: u32, height: u32, payload: Vec<u8>) -> RenderedFrame {
    RenderedFrame {
        width,
        height,
        mode_used: RenderMode::CpuSoftware,
        png_bytes: payload,
        som_marker_count: 0,
    }
}

#[test]
fn recorder_deduplicates_static_frames_and_enforces_frame_duration_and_byte_caps() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(160, 90);
    engine.load_html(
        "https://example.org/static",
        r#"<html><body><button style="width: 80px; height: 24px;">Go</button></body></html>"#,
    );

    // Static frame deduplication extends duration without consuming additional frame slots.
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_max_frames(1)
                .with_max_duration_ms(500)
                .with_deduplicate_unchanged_frames(true),
        )
        .expect("start recorder");

    assert!(matches!(
        recorder.capture_frame(&mut engine, 0).expect("frame 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    assert!(matches!(
        recorder.capture_frame(&mut engine, 200).expect("frame 1"),
        CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 300
        }
    ));

    // Duration cap fails closed.
    assert!(matches!(
        recorder.capture_frame(&mut engine, 501),
        Err(RecordingError::DurationLimitExceeded {
            elapsed_ms: 501,
            max_duration_ms: 500
        })
    ));

    // Frame cap fails closed once a distinct frame arrives.
    engine.load_html(
        "https://example.org/changed",
        r#"<html><body><button style="width: 120px; height: 40px;">Changed</button></body></html>"#,
    );
    assert!(matches!(
        recorder.capture_frame(&mut engine, 300),
        Err(RecordingError::FrameLimitExceeded { max_frames: 1 })
    ));

    let recording = recorder.stop().expect("stop recorder");
    assert_eq!(recording.frame_count, 1);
    assert_eq!(recording.deduplicated_frame_count, 1);
    assert_eq!(recording.total_duration_ms, 300);

    // Byte budget cap fails closed.
    let mut byte_capped = ViewportRecorder::new();
    byte_capped
        .start(
            VideoRecordingConfig::default()
                .with_format(VideoContainerFormat::PngFrameSequence)
                .with_max_bytes(100),
        )
        .expect("start byte-capped recorder");
    let big_frame = dummy_rendered_frame(
        16,
        16,
        vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
        ],
    );
    assert!(matches!(
        byte_capped.capture_rendered_frame("https://example.org", 1, big_frame, 0),
        Err(RecordingError::ByteBudgetExceeded { max_bytes: 100, .. })
    ));
}

#[test]
fn recorder_emits_valid_avi_png_and_png_frame_sequence_headers() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(128, 64);
    engine.load_html(
        "https://example.org/video",
        r#"<html><body><div style="width: 60px; height: 20px;">Frame A</div></body></html>"#,
    );

    // 1) AviPng container header validation.
    let mut avi_rec = ViewportRecorder::new();
    avi_rec
        .start(
            VideoRecordingConfig::default()
                .with_fps(15)
                .with_format(VideoContainerFormat::AviPng),
        )
        .expect("start avi recorder");
    avi_rec
        .capture_frame(&mut engine, 0)
        .expect("capture avi frame");
    let avi = avi_rec.stop().expect("stop avi recorder");

    assert_eq!(avi.mime_type, "video/x-msvideo");
    assert!(avi.container_bytes.len() >= 232);
    assert_eq!(&avi.container_bytes[0..4], b"RIFF");
    let riff_size = u32::from_le_bytes(avi.container_bytes[4..8].try_into().unwrap()) as usize;
    assert_eq!(riff_size + 8, avi.container_bytes.len());
    assert_eq!(&avi.container_bytes[8..12], b"AVI ");
    assert_eq!(&avi.container_bytes[12..16], b"LIST");
    assert_eq!(&avi.container_bytes[20..24], b"hdrl");
    assert_eq!(&avi.container_bytes[24..28], b"avih");
    assert!(
        avi.container_bytes.windows(4).any(|w| w == b"MPNG"),
        "AVI container must declare MPNG codec"
    );
    assert!(
        avi.container_bytes.windows(4).any(|w| w == b"movi"),
        "AVI container must contain movi list"
    );
    assert!(
        avi.container_bytes.windows(4).any(|w| w == b"00dc"),
        "AVI container must contain 00dc video frame chunk"
    );
    assert!(
        avi.container_bytes.windows(4).any(|w| w == b"idx1"),
        "AVI container must contain idx1 index chunk"
    );

    // 2) PngFrameSequence (PFS1) container header validation.
    let mut pfs_rec = ViewportRecorder::new();
    pfs_rec
        .start(
            VideoRecordingConfig::default()
                .with_fps(20)
                .with_format(VideoContainerFormat::PngFrameSequence),
        )
        .expect("start pfs recorder");
    pfs_rec
        .capture_frame(&mut engine, 0)
        .expect("capture pfs frame 0");
    pfs_rec
        .capture_frame(&mut engine, 50)
        .expect("deduplicate pfs frame 1");
    let pfs = pfs_rec.stop().expect("stop pfs recorder");

    assert_eq!(pfs.mime_type, "application/x-png-frame-sequence");
    assert!(pfs.container_bytes.len() >= 24 + 48 + 8);
    assert_eq!(&pfs.container_bytes[0..4], PFS_MAGIC);
    assert_eq!(
        u16::from_le_bytes(pfs.container_bytes[4..6].try_into().unwrap()),
        1
    ); // version 1
    assert_eq!(
        u16::from_le_bytes(pfs.container_bytes[6..8].try_into().unwrap()),
        20
    ); // fps
    assert_eq!(
        u32::from_le_bytes(pfs.container_bytes[8..12].try_into().unwrap()),
        128
    ); // width
    assert_eq!(
        u32::from_le_bytes(pfs.container_bytes[12..16].try_into().unwrap()),
        64
    ); // height
    assert_eq!(
        u32::from_le_bytes(pfs.container_bytes[16..20].try_into().unwrap()),
        1
    ); // unique frame_count
    assert_eq!(
        u32::from_le_bytes(pfs.container_bytes[20..24].try_into().unwrap()),
        1
    ); // deduplicated_frame_count
    // Embedded frame payload starts immediately after 24-byte container header + 48-byte frame header.
    assert_eq!(
        &pfs.container_bytes[72..80],
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
    );
}
