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

    fn encode_leb_i32(mut value: i32, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
            if !done {
                byte |= 0x80;
            }
            out.push(byte);
            if done {
                break;
            }
        }
    }

    /// Valid Core Wasm multi-memory module declaring `count` linear memories of `initial_pages`
    /// (64 KiB each).
    fn build_multi_memory_module(count: u32, initial_pages: u32) -> Vec<u8> {
        let mut section = Vec::new();
        encode_leb_u32(count, &mut section);
        for _ in 0..count {
            section.push(0x00); // min-only limits
            encode_leb_u32(initial_pages, &mut section);
        }

        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        wasm.push(0x05); // Memory section ID
        encode_leb_u32(section.len() as u32, &mut wasm);
        wasm.extend_from_slice(&section);
        wasm
    }

    /// Valid Core Wasm module declaring `count` `funcref` tables with `initial_elements` each.
    fn build_funcref_tables_module(count: u32, initial_elements: u32) -> Vec<u8> {
        let mut section = Vec::new();
        encode_leb_u32(count, &mut section);
        for _ in 0..count {
            section.push(0x70); // funcref
            section.push(0x00); // min-only limits
            encode_leb_u32(initial_elements, &mut section);
        }

        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        wasm.push(0x04); // Table section ID
        encode_leb_u32(section.len() as u32, &mut wasm);
        wasm.extend_from_slice(&section);
        wasm
    }

    /// Valid Core Wasm module with 1 linear memory of `initial_pages` and an exported `main() -> i32`
    /// that executes `memory.grow(grow_pages)` and returns the result (`-1` on failure).
    fn build_dynamic_memory_grow_module(initial_pages: u32, grow_pages: i32) -> Vec<u8> {
        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        // Type section (1): () -> i32
        wasm.extend_from_slice(&[0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
        // Function section (3): 1 func (type 0)
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Memory section (5): 1 memory with initial_pages
        let mut mem_sec = vec![0x01, 0x00];
        encode_leb_u32(initial_pages, &mut mem_sec);
        wasm.push(0x05);
        encode_leb_u32(mem_sec.len() as u32, &mut wasm);
        wasm.extend_from_slice(&mem_sec);
        // Export section (7): export "main" -> func 0
        wasm.extend_from_slice(&[0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00]);
        // Code section (10): i32.const grow_pages; memory.grow 0; end
        let mut body = vec![0x00, 0x41];
        encode_leb_i32(grow_pages, &mut body);
        body.extend_from_slice(&[0x40, 0x00, 0x0b]);
        let mut code_sec = vec![0x01];
        encode_leb_u32(body.len() as u32, &mut code_sec);
        code_sec.extend_from_slice(&body);
        wasm.push(0x0a);
        encode_leb_u32(code_sec.len() as u32, &mut wasm);
        wasm.extend_from_slice(&code_sec);
        wasm
    }

    /// Valid Core Wasm module with 1 `funcref` table of `initial_elements` and an exported
    /// `main() -> i32` that executes `table.grow(ref.null func, grow_elements)` and returns the
    /// result (`-1` on failure).
    fn build_dynamic_table_grow_module(initial_elements: u32, grow_elements: i32) -> Vec<u8> {
        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        // Type section (1): () -> i32
        wasm.extend_from_slice(&[0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
        // Function section (3): 1 func (type 0)
        wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
        // Table section (4): 1 funcref table with initial_elements
        let mut tbl_sec = vec![0x01, 0x70, 0x00];
        encode_leb_u32(initial_elements, &mut tbl_sec);
        wasm.push(0x04);
        encode_leb_u32(tbl_sec.len() as u32, &mut wasm);
        wasm.extend_from_slice(&tbl_sec);
        // Export section (7): export "main" -> func 0
        wasm.extend_from_slice(&[0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00]);
        // Code section (10): ref.null funcref; i32.const grow_elements; table.grow 0; end
        let mut body = vec![0x00, 0xd0, 0x70, 0x41];
        encode_leb_i32(grow_elements, &mut body);
        body.extend_from_slice(&[0xfc, 0x0f, 0x00, 0x0b]);
        let mut code_sec = vec![0x01];
        encode_leb_u32(body.len() as u32, &mut code_sec);
        code_sec.extend_from_slice(&body);
        wasm.push(0x0a);
        encode_leb_u32(code_sec.len() as u32, &mut wasm);
        wasm.extend_from_slice(&code_sec);
        wasm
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

    #[test]
    fn wasmi_enforces_aggregate_memory_and_table_budgets_against_red_team_bypasses() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default()
            .with_max_fuel(10_000)
            .with_max_memory_bytes(131_072); // 128 KiB

        // 1. Control: 1 linear memory of 3 pages (192 KiB) fails instantiation.
        let control_3_pages = build_memory_module(3);
        let control_err = runtime
            .execute_module(&control_3_pages, &limits)
            .expect_err("control 192 KiB single-memory module must fail under 128 KiB limit");
        assert!(matches!(control_err, EngineError::WasmError(_)));

        // 2. Multi-memory bypass: 8 linear memories of 2 pages (128 KiB) each (1 MiB total)
        //    must fail instantiation under the 128 KiB aggregate budget.
        let multi_memory_bypass = build_multi_memory_module(8, 2);
        assert_eq!(multi_memory_bypass.len(), 27);
        let multi_mem_err = runtime
            .execute_module(&multi_memory_bypass, &limits)
            .expect_err("8x128 KiB multi-memory module must fail under 128 KiB aggregate budget");
        assert!(matches!(multi_mem_err, EngineError::WasmError(_)));

        // 3. Unbounded table bypass: 1 funcref table with 500,000 initial elements must fail
        //    instantiation under the 128 KiB aggregate budget.
        let huge_table_bypass = build_funcref_tables_module(1, 500_000);
        assert_eq!(huge_table_bypass.len(), 16);
        let table_err = runtime
            .execute_module(&huge_table_bypass, &limits)
            .expect_err("500,000-element funcref table must fail under 128 KiB aggregate budget");
        assert!(matches!(table_err, EngineError::WasmError(_)));

        // 4. Positive compatibility: 2 linear memories of 1 page (64 KiB) each (128 KiB total)
        //    must succeed under the 128 KiB aggregate budget.
        let compatible_multi_mem = build_multi_memory_module(2, 1);
        let report = runtime
            .execute_module(&compatible_multi_mem, &limits)
            .expect("2x64 KiB memories (128 KiB total) must succeed under 128 KiB budget");
        assert_eq!(report.kind, WasmBinaryKind::CoreModule);
        assert_eq!(report.runtime_kind, WasmRuntimeKind::PureRustInterpreter);
        assert!(report.diagnostics.is_empty());

        // 5. Hard entity count caps reject modules declaring more memories/tables than allowed
        //    even when initial sizes are 0.
        let too_many_memories = build_multi_memory_module(limits.max_memories as u32 + 1, 0);
        assert!(matches!(
            runtime.execute_module(&too_many_memories, &limits),
            Err(EngineError::WasmError(_))
        ));
        let too_many_tables = build_funcref_tables_module(limits.max_tables as u32 + 1, 0);
        assert!(matches!(
            runtime.execute_module(&too_many_tables, &limits),
            Err(EngineError::WasmError(_))
        ));
    }

    #[test]
    fn wasmi_dynamic_memory_grow_and_table_grow_respect_remaining_aggregate_budget() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default()
            .with_max_fuel(10_000)
            .with_max_memory_bytes(131_072); // 128 KiB (2 pages)

        // Start with 1 page (64 KiB), grow by 1 page -> 128 KiB total (within budget): returns 1.
        let mem_grow_ok = build_dynamic_memory_grow_module(1, 1);
        let ok_report = runtime
            .execute_module(&mem_grow_ok, &limits)
            .expect("in-budget memory.grow should execute cleanly");
        assert_eq!(ok_report.output.as_deref(), Some("1"));

        // Start with 1 page (64 KiB), grow by 2 pages -> 192 KiB total (exceeds 128 KiB): returns -1.
        let mem_grow_denied = build_dynamic_memory_grow_module(1, 2);
        let denied_report = runtime
            .execute_module(&mem_grow_denied, &limits)
            .expect("denied memory.grow should fail cleanly with -1");
        assert_eq!(denied_report.output.as_deref(), Some("-1"));

        // Start with 16 funcref elements, grow by 16 -> 32 elements (512 B, within budget): returns 16.
        let table_grow_ok = build_dynamic_table_grow_module(16, 16);
        let tbl_ok_report = runtime
            .execute_module(&table_grow_ok, &limits)
            .expect("in-budget table.grow should execute cleanly");
        assert_eq!(tbl_ok_report.output.as_deref(), Some("16"));

        // Start with 16 funcref elements, grow by 9,000 -> exceeds both 128 KiB byte budget
        // (9,016 * 16 = 144,256 > 131,072) and remaining aggregate budget: returns -1.
        let table_grow_denied = build_dynamic_table_grow_module(16, 9_000);
        let tbl_denied_report = runtime
            .execute_module(&table_grow_denied, &limits)
            .expect("denied table.grow should fail cleanly with -1");
        assert_eq!(tbl_denied_report.output.as_deref(), Some("-1"));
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
