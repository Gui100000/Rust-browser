#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use crate::backend::EngineError;
use crate::wasm::{WasiHostConfig, WasmExecutionLimits, WasmRuntime, WasmiRuntime};

use super::extract_start_section_as_export;

fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// Builds a Core Wasm module with a `(start 0)` section containing an infinite loop
/// `(loop (br 0))` and no exports.
fn build_start_infinite_loop_module() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: 1 type `() -> ()`
    push_section(&mut wasm, 1, &[1, 0x60, 0, 0]);
    // Function section: 1 func of type 0
    push_section(&mut wasm, 3, &[1, 0]);
    // Start section (8): func 0
    push_section(&mut wasm, 8, &[0]);
    // Code section: 0 locals, loop (void), br 0, end, end
    let body = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b];
    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    wasm
}

/// Builds a Core Wasm module with a mutable global initialized to `0`, a `(start 0)` function
/// that adds `10` to the global, and an exported `main() -> i32` (func 1) that adds `32` and
/// returns the global (`42` iff `(start)` ran exactly once before `main`).
fn build_start_plus_main_module(extra_export_name: Option<&str>) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = () -> (), type 1 = () -> i32
    push_section(&mut wasm, 1, &[2, 0x60, 0, 0, 0x60, 0, 1, 0x7f]);
    // Function section: func 0 (type 0), func 1 (type 1)
    push_section(&mut wasm, 3, &[2, 0, 1]);
    // Global section (6): 1 mutable i32 initialized to 0
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x00, 0x0b]);
    // Export section (7): "main" -> func 1 (and optional extra export for collision tests)
    let mut exports = vec![if extra_export_name.is_some() { 2 } else { 1 }];
    if let Some(extra) = extra_export_name {
        push_str(&mut exports, extra);
        exports.extend_from_slice(&[0x00, 0x01]);
    }
    push_str(&mut exports, "main");
    exports.extend_from_slice(&[0x00, 0x01]);
    push_section(&mut wasm, 7, &exports);
    // Start section (8): func 0
    push_section(&mut wasm, 8, &[0]);
    // Code section:
    // func 0: global.get 0, i32.const 10, i32.add, global.set 0, end
    let start_body = [0x00, 0x23, 0x00, 0x41, 10, 0x6a, 0x24, 0x00, 0x0b];
    // func 1: global.get 0, i32.const 32, i32.add, global.set 0, global.get 0, end
    let main_body = [
        0x00, 0x23, 0x00, 0x41, 32, 0x6a, 0x24, 0x00, 0x23, 0x00, 0x0b,
    ];
    let mut code = vec![2];
    push_uleb(&mut code, start_body.len() as u32);
    code.extend_from_slice(&start_body);
    push_uleb(&mut code, main_body.len() as u32);
    code.extend_from_slice(&main_body);
    push_section(&mut wasm, 10, &code);
    wasm
}

/// Builds a WASI module where `(start)` writes `"boot"` to stdout and optionally calls
/// `proc_exit(42)`, while `_start` (if present) writes `"after"` to stdout.
fn build_wasi_start_section_module(call_proc_exit_in_start: bool, export_entry: bool) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section:
    // 0: (i32, i32, i32, i32) -> i32 (fd_write)
    // 1: (i32) -> () (proc_exit)
    // 2: () -> () (start / _start)
    push_section(
        &mut wasm,
        1,
        &[
            3, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 0, 0x60, 0, 0,
        ],
    );
    // Import section: func 0 = fd_write, func 1 = proc_exit
    let mut imports = vec![2];
    push_str(&mut imports, "wasi_snapshot_preview1");
    push_str(&mut imports, "fd_write");
    imports.extend_from_slice(&[0x00, 0x00]);
    push_str(&mut imports, "wasi_snapshot_preview1");
    push_str(&mut imports, "proc_exit");
    imports.extend_from_slice(&[0x00, 0x01]);
    push_section(&mut wasm, 2, &imports);
    // Function section: func 2 = start_fn, func 3 = _start (when export_entry)
    if export_entry {
        push_section(&mut wasm, 3, &[2, 2, 2]);
    } else {
        push_section(&mut wasm, 3, &[1, 2]);
    }
    // Memory section: 1 page
    push_section(&mut wasm, 5, &[1, 0x00, 1]);
    // Export section: "memory" (+ "_start" if export_entry)
    let mut exports = vec![if export_entry { 2 } else { 1 }];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0x00]);
    if export_entry {
        push_str(&mut exports, "_start");
        exports.extend_from_slice(&[0x00, 0x03]);
    }
    push_section(&mut wasm, 7, &exports);
    // Start section (8): func 2
    push_section(&mut wasm, 8, &[2]);

    // Memory layout:
    //   0..8:   iovec { ptr: 32, len: 4 } ("boot")
    //   8..16:  iovec { ptr: 36, len: 5 } ("after")
    //   16..20: nwritten
    //   32..41: "bootafter"
    let mut start_body = vec![0x00];
    // fd_write(1, 0, 1, 16) -> drop
    start_body.extend_from_slice(&[0x41, 1, 0x41, 0, 0x41, 1, 0x41, 16, 0x10, 0, 0x1a]);
    if call_proc_exit_in_start {
        // proc_exit(42)
        start_body.extend_from_slice(&[0x41, 42, 0x10, 1]);
    }
    start_body.push(0x0b);

    let mut code = vec![if export_entry { 2 } else { 1 }];
    push_uleb(&mut code, start_body.len() as u32);
    code.extend_from_slice(&start_body);
    if export_entry {
        let mut entry_body = vec![0x00];
        // fd_write(1, 8, 1, 16) -> drop
        entry_body.extend_from_slice(&[0x41, 1, 0x41, 8, 0x41, 1, 0x41, 16, 0x10, 0, 0x1a, 0x0b]);
        push_uleb(&mut code, entry_body.len() as u32);
        code.extend_from_slice(&entry_body);
    }
    push_section(&mut wasm, 10, &code);

    // Data section at offset 0: iov0 + iov1 + padding + "bootafter"
    let mut mem = vec![0u8; 41];
    mem[0..4].copy_from_slice(&32u32.to_le_bytes());
    mem[4..8].copy_from_slice(&4u32.to_le_bytes());
    mem[8..12].copy_from_slice(&36u32.to_le_bytes());
    mem[12..16].copy_from_slice(&5u32.to_le_bytes());
    mem[32..41].copy_from_slice(b"bootafter");
    let mut data = vec![1, 0x00, 0x41, 0x00, 0x0b];
    push_uleb(&mut data, mem.len() as u32);
    data.extend_from_slice(&mem);
    push_section(&mut wasm, 11, &data);

    wasm
}

#[test]
fn core_start_section_infinite_loop_terminates_near_timeout_ms() {
    let wasm = build_start_infinite_loop_module();
    let limits =
        WasmExecutionLimits::new(1024 * 1024, 100_000_000, 1024 * 1024).with_timeout_ms(25);
    let started = Instant::now();
    let err = WasmiRuntime::new()
        .execute_module(&wasm, &limits)
        .expect_err("(start) infinite loop must be interrupted by timeout_ms");
    let elapsed = started.elapsed();

    assert!(
        matches!(err, EngineError::WasmError(ref msg) if msg.contains("timed out")),
        "expected timeout error, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "(start) timeout should fire promptly near 25ms, took {elapsed:?}"
    );
}

#[test]
fn wasi_start_section_infinite_loop_terminates_near_timeout_ms() {
    let wasm = build_start_infinite_loop_module();
    let limits =
        WasmExecutionLimits::new(1024 * 1024, 100_000_000, 1024 * 1024).with_timeout_ms(25);
    let started = Instant::now();
    let err = WasmiRuntime::new()
        .execute_wasi_module(&wasm, &limits, &WasiHostConfig::default())
        .expect_err("WASI (start) infinite loop must be interrupted by timeout_ms");
    let elapsed = started.elapsed();

    assert!(
        matches!(err, EngineError::WasmError(ref msg) if msg.contains("timed out")),
        "expected timeout error, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "WASI (start) timeout should fire promptly near 25ms, took {elapsed:?}"
    );
}

#[test]
fn valid_start_section_runs_once_and_handles_synthetic_name_collision() {
    let runtime = WasmiRuntime::new();
    let limits = WasmExecutionLimits::default();

    for extra_export in [None, Some("__rust_browser_internal_start__")] {
        let wasm = build_start_plus_main_module(extra_export);
        let report = runtime
            .execute_module(&wasm, &limits)
            .expect("valid (start) + main module should execute cleanly");
        assert_eq!(
            report.output.as_deref(),
            Some("42"),
            "(start) must run exactly once before main (extra_export={extra_export:?})"
        );
        assert!(report.fuel_consumed > 0);
    }
}

#[test]
fn wasi_start_section_without_entrypoint_runs_once_and_proc_exit_short_circuits() {
    let runtime = WasmiRuntime::new();
    let limits = WasmExecutionLimits::default();
    let host = WasiHostConfig::default();

    // (start) only, no _start export: must run once ("boot", not "bootboot").
    let start_only = build_wasi_start_section_module(false, false);
    let r1 = runtime
        .execute_wasi_module(&start_only, &limits, &host)
        .expect("WASI (start)-only module should succeed");
    assert_eq!(r1.stdout, "boot");
    assert_eq!(r1.exit_code, 0);

    // (start) + _start both run in order when (start) does not call proc_exit.
    let start_and_entry = build_wasi_start_section_module(false, true);
    let r2 = runtime
        .execute_wasi_module(&start_and_entry, &limits, &host)
        .expect("WASI (start) + _start module should succeed");
    assert_eq!(r2.stdout, "bootafter");
    assert_eq!(r2.exit_code, 0);

    // (start) calling proc_exit(42) must short-circuit before _start.
    let start_exits = build_wasi_start_section_module(true, true);
    let r3 = runtime
        .execute_wasi_module(&start_exits, &limits, &host)
        .expect("WASI (start) calling proc_exit should return exit code cleanly");
    assert_eq!(r3.stdout, "boot");
    assert_eq!(r3.exit_code, 42);
}

#[test]
fn module_without_start_section_skips_rewrite() {
    let minimal_core = b"\0asm\x01\x00\x00\x00";
    assert!(extract_start_section_as_export(minimal_core).is_none());

    let report = WasmiRuntime::new()
        .execute_module(minimal_core, &WasmExecutionLimits::default())
        .expect("module without (start) section should execute cleanly");
    assert_eq!(report.output, None);
    assert_eq!(report.fuel_consumed, 0);
}
