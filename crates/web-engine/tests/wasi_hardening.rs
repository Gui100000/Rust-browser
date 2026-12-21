#![forbid(unsafe_code)]

use web_engine::WasmExecutionLimits;

#[cfg(feature = "wasmi")]
use std::collections::BTreeMap;
#[cfg(feature = "wasmi")]
use web_engine::{WasiHostConfig, WasmBinaryKind, WasmiRuntime};

#[test]
fn wasm_execution_limits_clamps_timeout_ms_within_bounds() {
    let default_limits = WasmExecutionLimits::default();
    assert_eq!(
        default_limits.timeout_ms,
        WasmExecutionLimits::DEFAULT_TIMEOUT_MS
    );

    let clamped_low = default_limits.with_timeout_ms(0);
    assert_eq!(clamped_low.timeout_ms, WasmExecutionLimits::MIN_TIMEOUT_MS);

    let clamped_high = default_limits.with_timeout_ms(u64::MAX);
    assert_eq!(
        clamped_high.timeout_ms,
        WasmExecutionLimits::MAX_TIMEOUT_MS_CAP
    );

    let exact = default_limits.with_timeout_ms(250);
    assert_eq!(exact.timeout_ms, 250);
}

#[cfg(feature = "wasmi")]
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

#[cfg(feature = "wasmi")]
fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

#[cfg(feature = "wasmi")]
fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// Builds a Core Wasm module exporting `_start() -> ()` with an infinite loop `(loop (br 0))`.
#[cfg(feature = "wasmi")]
fn infinite_loop_wasm_module() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: 1 type: () -> ()
    push_section(&mut wasm, 1, &[1, 0x60, 0, 0]);
    // Function section: 1 func of type 0
    push_section(&mut wasm, 3, &[1, 0]);
    // Export section: "_start" -> func 0
    let mut exports = vec![1];
    push_str(&mut exports, "_start");
    exports.push(0x00);
    exports.push(0x00);
    push_section(&mut wasm, 7, &exports);
    // Code section: 0 locals, loop (void), br 0, end, end
    let body = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b];
    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    wasm
}

/// Builds a Core Wasm module declaring an initial memory of `pages` 64 KiB pages.
#[cfg(feature = "wasmi")]
fn oversized_initial_memory_wasm_module(pages: u32) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let mut mem = vec![1, 0x00]; // 1 memory, flags=0 (min only)
    push_uleb(&mut mem, pages);
    push_section(&mut wasm, 5, &mem);
    wasm
}

/// Builds a WASI Preview 1 module importing:
/// - `args_sizes_get(i32, i32) -> i32`
/// - `environ_sizes_get(i32, i32) -> i32`
/// - `fd_prestat_get(i32, i32) -> i32`
/// - `fd_prestat_dir_name(i32, i32, i32) -> i32`
/// - `fd_write(i32, i32, i32, i32) -> i32`
/// - `proc_exit(i32) -> ()`
///
/// `_start` checks `args_sizes_get`, `environ_sizes_get`, `fd_prestat_get(3, ..)`,
/// `fd_prestat_dir_name(3, ..)`, writes the preopened dir name to stdout (`fd=1`) via `fd_write`,
/// writes `"err"` to stderr (`fd=2`), and exits with `proc_exit(7)`.
#[cfg(feature = "wasmi")]
fn wasi_p1_preopen_and_io_module() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section:
    // 0: (i32, i32) -> i32          (args_sizes_get, environ_sizes_get, fd_prestat_get)
    // 1: (i32, i32, i32) -> i32     (fd_prestat_dir_name)
    // 2: (i32, i32, i32, i32) -> i32 (fd_write)
    // 3: (i32) -> ()                (proc_exit)
    // 4: () -> ()                   (_start)
    let types = [
        5, // count
        0x60, 2, 0x7f, 0x7f, 1, 0x7f, // type 0
        0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 1
        0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 2
        0x60, 1, 0x7f, 0, // type 3
        0x60, 0, 0, // type 4
    ];
    push_section(&mut wasm, 1, &types);

    // Import section (6 functions from wasi_snapshot_preview1):
    // func 0: args_sizes_get (type 0)
    // func 1: environ_sizes_get (type 0)
    // func 2: fd_prestat_get (type 0)
    // func 3: fd_prestat_dir_name (type 1)
    // func 4: fd_write (type 2)
    // func 5: proc_exit (type 3)
    let mut imports = vec![6];
    for (name, ty) in [
        ("args_sizes_get", 0u8),
        ("environ_sizes_get", 0),
        ("fd_prestat_get", 0),
        ("fd_prestat_dir_name", 1),
        ("fd_write", 2),
        ("proc_exit", 3),
    ] {
        push_str(&mut imports, "wasi_snapshot_preview1");
        push_str(&mut imports, name);
        imports.push(0x00); // func import
        imports.push(ty);
    }
    push_section(&mut wasm, 2, &imports);

    // Function section: func 6 = _start (type 4)
    push_section(&mut wasm, 3, &[1, 4]);

    // Memory section: 1 memory, min 1 page
    push_section(&mut wasm, 5, &[1, 0x00, 1]);

    // Export section: "memory" -> mem 0, "_start" -> func 6
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.push(0x02);
    exports.push(0x00);
    push_str(&mut exports, "_start");
    exports.push(0x00);
    exports.push(6);
    push_section(&mut wasm, 7, &exports);

    // Code section for _start (func 6):
    // Memory layout:
    //   0..8:   args_sizes_get output (argc, argv_buf_size)
    //   16..24: environ_sizes_get output (envc, env_buf_size)
    //   32..40: fd_prestat_get output (tag=0, pr_name_len at 36)
    //   64..128: preopen dir name buffer
    //   128..136: iovec { ptr: 64, len: [36] }
    //   140..144: nwritten
    //   160..163: "err"
    //   168..176: iovec { ptr: 160, len: 3 }
    let mut body = vec![0x00]; // 0 locals
    // args_sizes_get(0, 4) -> drop
    body.extend_from_slice(&[0x41, 0, 0x41, 4, 0x10, 0, 0x1a]);
    // environ_sizes_get(16, 20) -> drop
    body.extend_from_slice(&[0x41, 16, 0x41, 20, 0x10, 1, 0x1a]);
    // fd_prestat_get(3, 32) -> drop
    body.extend_from_slice(&[0x41, 3, 0x41, 32, 0x10, 2, 0x1a]);
    // fd_prestat_dir_name(3, 64, i32.load(36)) -> drop
    body.extend_from_slice(&[0x41, 3, 0x41, 64, 0x41, 36, 0x28, 2, 0, 0x10, 3, 0x1a]);
    // Store iovec at 128: ptr = 64, len = i32.load(36)
    body.extend_from_slice(&[0x41, 128, 0x01, 0x41, 64, 0x36, 2, 0]);
    // Wait: 128 in signed LEB128 is [0x80, 0x01], let's use offset 96 instead (< 64? no, 63 is 1-byte LEB!)
    body.clear();
    body.push(0x00); // 0 locals
    // Use compact offsets <= 60 (all single-byte signed LEB128):
    //   0..8: args_sizes_get(0, 4)
    //   8..16: environ_sizes_get(8, 12)
    //   16..24: fd_prestat_get(3, 16) -> pr_name_len at 20
    //   24..40: dir name buffer
    //   40..48: iovec stdout { ptr: 24, len: [20] }
    //   48..52: nwritten
    //   52..55: "err" (data segment)
    //   56..64: iovec stderr { ptr: 52, len: 3 }
    // args_sizes_get(0, 4)
    body.extend_from_slice(&[0x41, 0, 0x41, 4, 0x10, 0, 0x1a]);
    // environ_sizes_get(8, 12)
    body.extend_from_slice(&[0x41, 8, 0x41, 12, 0x10, 1, 0x1a]);
    // fd_prestat_get(3, 16)
    body.extend_from_slice(&[0x41, 3, 0x41, 16, 0x10, 2, 0x1a]);
    // fd_prestat_dir_name(3, 24, i32.load(20))
    body.extend_from_slice(&[0x41, 3, 0x41, 24, 0x41, 20, 0x28, 2, 0, 0x10, 3, 0x1a]);
    // i32.store(40, 24)
    body.extend_from_slice(&[0x41, 40, 0x41, 24, 0x36, 2, 0]);
    // i32.store(44, i32.load(20))
    body.extend_from_slice(&[0x41, 44, 0x41, 20, 0x28, 2, 0, 0x36, 2, 0]);
    // fd_write(1, 40, 1, 48)
    body.extend_from_slice(&[0x41, 1, 0x41, 40, 0x41, 1, 0x41, 48, 0x10, 4, 0x1a]);
    // i32.store(56, 52), i32.store(60, 3)
    body.extend_from_slice(&[0x41, 56, 0x41, 52, 0x36, 2, 0]);
    body.extend_from_slice(&[0x41, 60, 0x41, 3, 0x36, 2, 0]);
    // fd_write(2, 56, 1, 48)
    body.extend_from_slice(&[0x41, 2, 0x41, 56, 0x41, 1, 0x41, 48, 0x10, 4, 0x1a]);
    // proc_exit(7)
    body.extend_from_slice(&[0x41, 7, 0x10, 5]);
    // end
    body.push(0x0b);

    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);

    // Data section: active segment at offset 52 with bytes "err"
    let data = [1, 0x00, 0x41, 52, 0x0b, 3, b'e', b'r', b'r'];
    push_section(&mut wasm, 11, &data);

    wasm
}

#[cfg(feature = "wasmi")]
#[test]
fn wasmi_runtime_rejects_oversized_initial_memory_before_compilation() {
    // 1024 pages = 64 MiB > 1 MiB limit
    let wasm = oversized_initial_memory_wasm_module(1024);
    let limits = WasmExecutionLimits::new(1024 * 1024, 1_000_000, 1024 * 1024);
    let err = WasmiRuntime::new()
        .execute_wasi_module(&wasm, &limits, &WasiHostConfig::default())
        .expect_err("module exceeding memory ceiling must be rejected pre-compilation");
    let msg = err.to_string();
    assert!(
        msg.contains("initial linear memory"),
        "expected plain-language memory limit error, got: {msg}"
    );
}

#[cfg(feature = "wasmi")]
#[test]
fn wasmi_runtime_interrupts_infinite_loop_on_timeout_ms_expiration() {
    let wasm = infinite_loop_wasm_module();
    // Large fuel budget (100M) so wall-clock timeout_ms (30ms) fires well before fuel runs out.
    let limits =
        WasmExecutionLimits::new(1024 * 1024, 100_000_000, 1024 * 1024).with_timeout_ms(30);
    let start = std::time::Instant::now();
    let err = WasmiRuntime::new()
        .execute_wasi_module(&wasm, &limits, &WasiHostConfig::default())
        .expect_err("infinite loop must be interrupted on timeout_ms");
    let elapsed = start.elapsed();
    assert!(
        err.to_string().contains("timed out"),
        "expected plain-language timeout error, got: {err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "timeout interruption should complete promptly, took {elapsed:?}"
    );
}

#[cfg(feature = "wasmi")]
#[test]
fn wasmi_runtime_executes_wasi_preview1_args_env_preopens_io_and_proc_exit() {
    let wasm = wasi_p1_preopen_and_io_module();
    let limits = WasmExecutionLimits::default().with_timeout_ms(2_000);
    let mut env = BTreeMap::new();
    env.insert("MODE".to_owned(), "strict".to_owned());
    let host_config = WasiHostConfig {
        args: vec!["tool.wasm".to_owned(), "--check".to_owned()],
        env,
        allowed_virtual_dirs: vec!["/workspace".to_owned()],
        max_output_bytes: 1024,
    };

    let report = WasmiRuntime::new()
        .execute_wasi_module(&wasm, &limits, &host_config)
        .expect("WASI Preview 1 module should execute cleanly");

    assert_eq!(report.kind, WasmBinaryKind::CoreModule);
    assert_eq!(report.stdout, "/workspace");
    assert_eq!(report.stderr, "err");
    assert_eq!(report.exit_code, 7);
    assert!(!report.truncated);
    assert!(report.fuel_consumed > 0);
}
