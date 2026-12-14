use crate::diagnostics::{CompatibilitySeverity, WebFeatureCategory};

use super::binary::WASM_SECTION_IMPORT;
use super::*;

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
    wasm.push(WASM_SECTION_IMPORT);
    encode_leb_u32(section.len() as u32, &mut wasm);
    wasm.extend_from_slice(&section);
    wasm
}

#[test]
fn wasm_execution_limits_defaults_and_clamping() {
    let defaults = WasmExecutionLimits::default();
    assert_eq!(defaults.max_module_bytes, 4 * 1024 * 1024);
    assert_eq!(defaults.max_fuel, 1_000_000);
    assert_eq!(defaults.max_memory_bytes, 16 * 1024 * 1024);
    assert_eq!(
        defaults.max_table_elements,
        WasmExecutionLimits::DEFAULT_MAX_TABLE_ELEMENTS
    );
    assert_eq!(defaults.max_tables, WasmExecutionLimits::DEFAULT_MAX_TABLES);
    assert_eq!(
        defaults.max_memories,
        WasmExecutionLimits::DEFAULT_MAX_MEMORIES
    );

    let too_low = WasmExecutionLimits::new(0, 0, 0)
        .with_max_table_elements(0)
        .with_max_tables(0)
        .with_max_memories(0);
    assert_eq!(
        too_low.max_module_bytes,
        WasmExecutionLimits::MIN_MODULE_BYTES
    );
    assert_eq!(too_low.max_fuel, WasmExecutionLimits::MIN_FUEL);
    assert_eq!(
        too_low.max_memory_bytes,
        WasmExecutionLimits::MIN_MEMORY_BYTES
    );
    assert_eq!(
        too_low.max_table_elements,
        WasmExecutionLimits::MIN_TABLE_ELEMENTS
    );
    assert_eq!(too_low.max_tables, WasmExecutionLimits::MIN_TABLES);
    assert_eq!(too_low.max_memories, WasmExecutionLimits::MIN_MEMORIES);

    let too_high = WasmExecutionLimits::new(usize::MAX, u64::MAX, usize::MAX)
        .with_max_table_elements(usize::MAX)
        .with_max_tables(usize::MAX)
        .with_max_memories(usize::MAX);
    assert_eq!(
        too_high.max_module_bytes,
        WasmExecutionLimits::MAX_MODULE_BYTES_CAP
    );
    assert_eq!(too_high.max_fuel, WasmExecutionLimits::MAX_FUEL_CAP);
    assert_eq!(
        too_high.max_memory_bytes,
        WasmExecutionLimits::MAX_MEMORY_BYTES_CAP
    );
    assert_eq!(
        too_high.max_table_elements,
        WasmExecutionLimits::MAX_TABLE_ELEMENTS_CAP
    );
    assert_eq!(too_high.max_tables, WasmExecutionLimits::MAX_TABLES_CAP);
    assert_eq!(too_high.max_memories, WasmExecutionLimits::MAX_MEMORIES_CAP);

    let customized = WasmExecutionLimits::default()
        .with_max_module_bytes(1024)
        .with_max_fuel(50_000)
        .with_max_memory_bytes(128 * 1024)
        .with_max_table_elements(2_048)
        .with_max_tables(4)
        .with_max_memories(2);
    assert_eq!(customized.max_module_bytes, 1024);
    assert_eq!(customized.max_fuel, 50_000);
    assert_eq!(customized.max_memory_bytes, 128 * 1024);
    assert_eq!(customized.max_table_elements, 2_048);
    assert_eq!(customized.max_tables, 4);
    assert_eq!(customized.max_memories, 2);
}

#[test]
fn validating_runtime_accepts_core_wasm_and_rejects_invalid_or_truncated() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default();
    assert_eq!(runtime.runtime_kind(), WasmRuntimeKind::ValidatingStub);
    assert!(!runtime.supports_wasi_component_model());

    let report = runtime
        .execute_module(b"\0asm\x01\x00\x00\x00", &limits)
        .expect("valid Core Wasm header should succeed");
    assert_eq!(report.kind, WasmBinaryKind::CoreModule);
    assert_eq!(report.runtime_kind, WasmRuntimeKind::ValidatingStub);
    assert_eq!(report.module_bytes, 8);
    assert_eq!(report.fuel_consumed, 0);
    assert_eq!(report.output, None);
    assert!(report.diagnostics.iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly && d.feature == "WebAssembly.instantiate"
    }));

    for invalid in [
        &b""[..],
        &b"not-wasm"[..],
        &b"\0as"[..],
        &b"\0asm\x01\x00"[..],
    ] {
        assert!(
            matches!(
                runtime.execute_module(invalid, &limits),
                Err(EngineError::WasmError(_))
            ),
            "expected invalid/truncated bytes {invalid:?} to return EngineError::WasmError"
        );
    }
}

#[test]
fn validating_runtime_rejects_oversized_module_without_panicking() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default().with_max_module_bytes(16);
    let mut oversized = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
    oversized.resize(32, 0);

    let err = runtime
        .execute_module(&oversized, &limits)
        .expect_err("oversized module must be rejected");
    assert!(matches!(err, EngineError::WasmError(ref msg) if msg.contains("exceeds limit")));
}

#[test]
fn validating_runtime_detects_wasi_preview2_component_model_preamble() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default();

    for preamble in [&b"\0asm\x0d\x00\x01\x00"[..], &b"\0asm\x02\x00\x00\x00"[..]] {
        let report = runtime
            .execute_module(preamble, &limits)
            .expect("component model binary should degrade gracefully");
        assert_eq!(report.kind, WasmBinaryKind::ComponentModel);
        assert!(report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "WebAssembly.ComponentModel"
        }));
    }
}

#[test]
fn validating_runtime_detects_wasi_preview2_imports_in_core_module() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default();
    let module = build_core_module_with_func_imports(&[
        ("env", "log"),
        ("wasi:cli/stdout", "get-stdout"),
        ("wasi:http/outgoing-handler", "handle"),
        ("wasi:filesystem/types", "stat"),
    ]);

    let report = runtime
        .execute_module(&module, &limits)
        .expect("core module with WASI Preview 2 imports should degrade gracefully");
    assert_eq!(report.kind, WasmBinaryKind::CoreModule);
    let wasi_diag = report
        .diagnostics
        .iter()
        .find(|d| d.feature == "WebAssembly.WasiPreview2")
        .expect("expected WebAssembly.WasiPreview2 diagnostic");
    assert_eq!(wasi_diag.category, WebFeatureCategory::WebAssembly);
    assert_eq!(wasi_diag.severity, CompatibilitySeverity::Unsupported);
    assert!(wasi_diag.message.contains("wasi:cli/stdout"));
    assert!(wasi_diag.message.contains("wasi:http/outgoing-handler"));
    assert!(wasi_diag.message.contains("wasi:filesystem/types"));
}

#[test]
fn malformed_sections_never_panic() {
    let runtime = ValidatingWasmRuntime::new();
    let limits = WasmExecutionLimits::default();
    // Valid 8-byte preamble followed by truncated/malformed section headers and LEB128.
    let malformed_cases: &[&[u8]] = &[
        b"\0asm\x01\x00\x00\x00\x02\xff\xff\xff\xff\xff\xff",
        b"\0asm\x01\x00\x00\x00\x02\x05\x01\x99\x00",
        b"\0asm\x01\x00\x00\x00\x00\x80\x80\x80\x80\x08",
    ];
    for bytes in malformed_cases {
        let report = runtime
            .execute_module(bytes, &limits)
            .expect("malformed post-header sections must not panic");
        assert_eq!(report.kind, WasmBinaryKind::CoreModule);
    }
}

#[test]
fn wasm_runtime_trait_is_object_safe_and_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Box<dyn WasmRuntime>>();
    assert_send_sync::<ValidatingWasmRuntime>();
    #[cfg(feature = "wasmi")]
    assert_send_sync::<WasmiRuntime>();
}

#[cfg(feature = "wasmi")]
mod wasmi_tests {
    use super::*;

    /// Builds a valid Core Wasm module exporting `main() -> i32` that computes `20 + 22 = 42`.
    fn build_add_42_module() -> Vec<u8> {
        vec![
            // Magic + version 1
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            // Type section (1): 1 func type `() -> i32`
            0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
            // Function section (3): 1 func with typeidx 0
            0x03, 0x02, 0x01, 0x00, // Export section (7): export "main" -> func 0
            0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00,
            // Code section (10): body = i32.const 20, i32.const 22, i32.add, end
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
        ]
    }

    /// Builds a valid Core Wasm module exporting `main()` containing an infinite loop.
    fn build_infinite_loop_module() -> Vec<u8> {
        vec![
            // Magic + version 1
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            // Type section (1): 1 func type `() -> ()`
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            // Function section (3): 1 func with typeidx 0
            0x03, 0x02, 0x01, 0x00, // Export section (7): export "main" -> func 0
            0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00,
            // Code section (10): body = loop (empty), br 0, end, end
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ]
    }

    /// Builds a valid Core Wasm module requesting `initial_pages` of linear memory (64 KiB each).
    fn build_memory_module(initial_pages: u8) -> Vec<u8> {
        vec![
            // Magic + version 1
            0x00,
            0x61,
            0x73,
            0x6d,
            0x01,
            0x00,
            0x00,
            0x00,
            // Memory section (5): 1 memory with min=initial_pages, no max
            0x05,
            0x03,
            0x01,
            0x00,
            initial_pages,
        ]
    }

    #[test]
    fn wasmi_runtime_executes_core_wasm_add_module() {
        let runtime = WasmiRuntime::new();
        assert_eq!(runtime.runtime_kind(), WasmRuntimeKind::PureRustInterpreter);
        assert!(!runtime.supports_wasi_component_model());

        let wasm = build_add_42_module();
        let limits = WasmExecutionLimits::default();
        let report = runtime
            .execute_module(&wasm, &limits)
            .expect("valid Core Wasm module should execute in wasmi");
        assert_eq!(report.kind, WasmBinaryKind::CoreModule);
        assert_eq!(report.runtime_kind, WasmRuntimeKind::PureRustInterpreter);
        assert_eq!(report.module_bytes, wasm.len());
        assert!(report.fuel_consumed > 0);
        assert!(report.fuel_consumed <= limits.max_fuel);
        assert_eq!(report.output.as_deref(), Some("42"));
        assert!(report.diagnostics.is_empty());

        let repeat = runtime
            .execute_module(&wasm, &limits)
            .expect("repeated execution should succeed deterministically");
        assert_eq!(repeat.fuel_consumed, report.fuel_consumed);
    }

    #[test]
    fn wasmi_runtime_enforces_fuel_exhaustion_on_infinite_loop() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default().with_max_fuel(1_000);
        let wasm = build_infinite_loop_module();

        let err = runtime
            .execute_module(&wasm, &limits)
            .expect_err("infinite loop must trap on fuel exhaustion");
        assert!(
            matches!(err, EngineError::WasmError(ref msg) if msg.to_ascii_lowercase().contains("fuel")),
            "expected fuel exhaustion error, got: {err:?}"
        );
    }

    #[test]
    fn wasmi_runtime_enforces_linear_memory_cap() {
        let runtime = WasmiRuntime::new();
        // Cap memory to 1 page (64 KiB) while module requests 4 pages (256 KiB).
        let limits = WasmExecutionLimits::default().with_max_memory_bytes(64 * 1024);
        let wasm = build_memory_module(4);

        let err = runtime
            .execute_module(&wasm, &limits)
            .expect_err("memory allocation exceeding max_memory_bytes must be rejected");
        assert!(matches!(err, EngineError::WasmError(_)));
    }

    #[test]
    fn wasmi_runtime_enforces_max_module_bytes() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default().with_max_module_bytes(16);
        let wasm = build_add_42_module();
        assert!(wasm.len() > 16);

        let err = runtime
            .execute_module(&wasm, &limits)
            .expect_err("oversized module must be rejected");
        assert!(matches!(err, EngineError::WasmError(ref msg) if msg.contains("exceeds limit")));
    }

    #[test]
    fn wasmi_runtime_degrades_gracefully_on_component_model_and_wasi_imports() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default();

        let comp_report = runtime
            .execute_module(b"\0asm\x0d\x00\x01\x00", &limits)
            .expect("component model binary should degrade gracefully");
        assert_eq!(comp_report.kind, WasmBinaryKind::ComponentModel);
        assert_eq!(
            comp_report.runtime_kind,
            WasmRuntimeKind::PureRustInterpreter
        );
        assert_eq!(comp_report.fuel_consumed, 0);
        assert!(comp_report.output.is_none());
        assert!(comp_report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "WebAssembly.ComponentModel"
        }));

        let wasi_module = build_core_module_with_func_imports(&[
            ("wasi:cli/stdout", "get-stdout"),
            ("wasi:io/streams", "write"),
        ]);
        let wasi_report = runtime
            .execute_module(&wasi_module, &limits)
            .expect("core module with wasi:* imports should degrade gracefully");
        assert_eq!(wasi_report.kind, WasmBinaryKind::CoreModule);
        assert_eq!(wasi_report.fuel_consumed, 0);
        assert!(wasi_report.output.is_none());
        assert!(wasi_report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "WebAssembly.WasiPreview2"
                && d.message.contains("wasi:cli/stdout")
                && d.message.contains("wasi:io/streams")
        }));
    }

    #[test]
    fn aggregate_store_limiter_rolls_back_failed_grows_and_prevents_overflow() {
        use wasmi::ResourceLimiter as _;

        use super::runtime::{
            AggregateStoreLimiter, DEFAULT_MAX_INSTANCES, TABLE_ELEMENT_HOST_BYTES,
        };

        let limits = WasmExecutionLimits::default()
            .with_max_memory_bytes(128 * 1024)
            .with_max_table_elements(1_000)
            .with_max_tables(3)
            .with_max_memories(4);
        let mut limiter = AggregateStoreLimiter::from_limits(&limits);

        // Hard entity caps instead of wasmi's 10_000 defaults.
        assert_eq!(limiter.instances(), DEFAULT_MAX_INSTANCES);
        assert_eq!(limiter.tables(), 3);
        assert_eq!(limiter.memories(), 4);

        // Approved memory grow is accounted, then rolled back on memory_grow_failed.
        assert!(
            limiter
                .memory_growing(0, 64 * 1024, None)
                .expect("valid memory grow should not error")
        );
        assert_eq!(limiter.allocated_bytes(), 64 * 1024);
        limiter
            .memory_grow_failed(&wasmi::errors::MemoryError::OutOfSystemMemory)
            .expect("rollback must succeed");
        assert_eq!(limiter.allocated_bytes(), 0);

        // Approved table grow is accounted, then rolled back on table_grow_failed.
        assert!(
            limiter
                .table_growing(0, 500, None)
                .expect("valid table grow should not error")
        );
        assert_eq!(limiter.allocated_table_elements(), 500);
        assert_eq!(limiter.allocated_bytes(), 500 * TABLE_ELEMENT_HOST_BYTES);
        limiter
            .table_grow_failed(&wasmi::errors::TableError::GrowOutOfBounds)
            .expect("table rollback must succeed");
        assert_eq!(limiter.allocated_table_elements(), 0);
        assert_eq!(limiter.allocated_bytes(), 0);

        // Checked arithmetic rejects usize::MAX without wrapping or panicking.
        assert!(
            !limiter
                .memory_growing(0, usize::MAX, None)
                .expect("overflowing memory grow must return Ok(false)")
        );
        assert!(
            !limiter
                .table_growing(0, usize::MAX, None)
                .expect("overflowing table grow must return Ok(false)")
        );
        assert_eq!(limiter.allocated_bytes(), 0);
        assert_eq!(limiter.allocated_table_elements(), 0);
    }
}
