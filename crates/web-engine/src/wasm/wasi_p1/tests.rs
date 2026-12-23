use super::types::{MAX_WASI_IOVS, WASI_FD_WRITE_IOV_FUEL_COST};
use crate::wasm::{WasiHostConfig, WasmExecutionLimits, WasmiRuntime};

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

fn push_sleb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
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

/// Builds a 1-page (64 KiB) WASI module whose `main() -> i32` initializes optional data
/// bytes at offset `0` and invokes `fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)`,
/// returning the WASI errno.
fn build_fd_write_probe_module(
    fd: i32,
    iovs_ptr: u32,
    iovs_len: i32,
    nwritten_ptr: u32,
    initial_mem_at_0: &[u8],
) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: 0 = (i32, i32, i32, i32) -> i32, 1 = () -> i32
    push_section(
        &mut wasm,
        1,
        &[
            2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f,
        ],
    );
    // Import section: func 0 = wasi_snapshot_preview1::fd_write (type 0)
    let mut imports = vec![1];
    push_str(&mut imports, "wasi_snapshot_preview1");
    push_str(&mut imports, "fd_write");
    imports.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut wasm, 2, &imports);
    // Function section: func 1 = main (type 1)
    push_section(&mut wasm, 3, &[1, 1]);
    // Memory section: 1 memory, min 1 page (65536 bytes)
    push_section(&mut wasm, 5, &[1, 0x00, 1]);
    // Export section: "memory" -> mem 0, "main" -> func 1
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0x00]);
    push_str(&mut exports, "main");
    exports.extend_from_slice(&[0x00, 0x01]);
    push_section(&mut wasm, 7, &exports);
    // Code section: call fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)
    let mut body = vec![0x00]; // 0 locals
    body.push(0x41);
    push_sleb_i32(&mut body, fd);
    body.push(0x41);
    push_sleb_i32(&mut body, iovs_ptr as i32);
    body.push(0x41);
    push_sleb_i32(&mut body, iovs_len);
    body.push(0x41);
    push_sleb_i32(&mut body, nwritten_ptr as i32);
    body.extend_from_slice(&[0x10, 0x00, 0x0b]); // call 0, end
    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    // Data section: active segment at offset 0
    if !initial_mem_at_0.is_empty() {
        let mut data = vec![1, 0x00, 0x41, 0x00, 0x0b];
        push_uleb(&mut data, initial_mem_at_0.len() as u32);
        data.extend_from_slice(initial_mem_at_0);
        push_section(&mut wasm, 11, &data);
    }
    wasm
}

fn iovec_bytes(buf_ptr: u32, buf_len: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&buf_ptr.to_le_bytes());
    out[4..8].copy_from_slice(&buf_len.to_le_bytes());
    out
}

#[test]
fn fd_write_rejects_huge_buf_len_with_efault_without_allocating() {
    // 1-page module passing buf_len = 0x7FFF_FFFF (2 GiB - 1) must return WASI_EFAULT
    // with zero host heap allocation.
    let iov = iovec_bytes(0, 0x7FFF_FFFF);
    let wasm = build_fd_write_probe_module(1, 0, 1, 16, &iov);
    let report = WasmiRuntime::new()
        .execute_wasi_module(
            &wasm,
            &WasmExecutionLimits::default(),
            &WasiHostConfig::default(),
        )
        .expect("host call should return WASI errno cleanly");
    assert_eq!(report.output.as_deref(), Some("21")); // WASI_EFAULT
    assert!(report.stdout.is_empty());
}

#[test]
fn fd_write_rejects_excessive_and_negative_iov_count_with_einval() {
    let runtime = WasmiRuntime::new();
    let limits = WasmExecutionLimits::default();
    let host = WasiHostConfig::default();

    for bad_iovs_len in [1_000_000i32, (MAX_WASI_IOVS as i32) + 1, -1, i32::MIN] {
        let wasm = build_fd_write_probe_module(1, 0, bad_iovs_len, 16, &[]);
        let report = runtime
            .execute_wasi_module(&wasm, &limits, &host)
            .expect("excessive iov_count must return WASI_EINVAL cleanly");
        assert_eq!(
            report.output.as_deref(),
            Some("28"), // WASI_EINVAL
            "expected WASI_EINVAL for iovs_len={bad_iovs_len}"
        );
    }
}

#[test]
fn fd_write_handles_zero_length_iovecs_at_valid_and_boundary_offsets() {
    let runtime = WasmiRuntime::new();
    let limits = WasmExecutionLimits::default();
    let host = WasiHostConfig::default();

    // buf_len == 0 at offset 0 -> WASI_ESUCCESS
    let iov_zero = iovec_bytes(0, 0);
    let report_zero = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0, 1, 16, &iov_zero),
            &limits,
            &host,
        )
        .expect("zero-length iovec at offset 0 should succeed");
    assert_eq!(report_zero.output.as_deref(), Some("0"));
    assert!(report_zero.stdout.is_empty());

    // buf_len == 0 at exact end of 1-page memory (65536) -> WASI_ESUCCESS
    let iov_end = iovec_bytes(65_536, 0);
    let report_end = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0, 1, 16, &iov_end),
            &limits,
            &host,
        )
        .expect("zero-length iovec at exact end-of-memory should succeed");
    assert_eq!(report_end.output.as_deref(), Some("0"));

    // buf_len == 0 past end of 1-page memory (65537) -> WASI_EFAULT
    let iov_past = iovec_bytes(65_537, 0);
    let report_past = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0, 1, 16, &iov_past),
            &limits,
            &host,
        )
        .expect("zero-length iovec past end-of-memory should return EFAULT");
    assert_eq!(report_past.output.as_deref(), Some("21"));

    // iov_count == 0 at exact end-of-memory (65536) -> WASI_ESUCCESS
    let report_empty_end = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 65_536, 0, 16, &[]),
            &limits,
            &host,
        )
        .expect("empty iov array at end-of-memory should succeed");
    assert_eq!(report_empty_end.output.as_deref(), Some("0"));
}

#[test]
fn fd_write_rejects_u32_overflow_in_buf_iovs_and_nwritten_pointers() {
    let runtime = WasmiRuntime::new();
    let limits = WasmExecutionLimits::default();
    let host = WasiHostConfig::default();

    // buf_ptr + buf_len wraps u32 (0xFFFF_FFF0 + 0x20)
    let iov_wrap = iovec_bytes(0xFFFF_FFF0, 0x20);
    let r1 = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0, 1, 16, &iov_wrap),
            &limits,
            &host,
        )
        .expect("u32 overflow on buf_ptr + buf_len must return EFAULT");
    assert_eq!(r1.output.as_deref(), Some("21"));

    // iovs_ptr + i * 8 wraps u32 (0xFFFF_FFFC + 8)
    let r2 = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0xFFFF_FFFC, 1, 16, &[]),
            &limits,
            &host,
        )
        .expect("u32 overflow on iovs_ptr + 8 must return EFAULT");
    assert_eq!(r2.output.as_deref(), Some("21"));

    // nwritten_ptr + 4 wraps u32 (0xFFFF_FFFE + 4)
    let r3 = runtime
        .execute_wasi_module(
            &build_fd_write_probe_module(1, 0, 0, 0xFFFF_FFFE, &[]),
            &limits,
            &host,
        )
        .expect("u32 overflow on nwritten_ptr + 4 must return EFAULT");
    assert_eq!(r3.output.as_deref(), Some("21"));
}

#[test]
fn fd_write_preserves_valid_multi_iovec_writes_and_charges_per_iovec_fuel() {
    let runtime = WasmiRuntime::new();
    // Memory layout: [0..8] iov0 -> (32, 5) "hello", [8..16] iov1 -> (37, 6) " world",
    // [16..20] nwritten, [32..43] "hello world".
    let mut mem = vec![0u8; 43];
    mem[0..8].copy_from_slice(&iovec_bytes(32, 5));
    mem[8..16].copy_from_slice(&iovec_bytes(37, 6));
    mem[32..43].copy_from_slice(b"hello world");

    let wasm = build_fd_write_probe_module(1, 0, 2, 16, &mem);
    let report = runtime
        .execute_wasi_module(
            &wasm,
            &WasmExecutionLimits::default(),
            &WasiHostConfig {
                max_output_bytes: 8,
                ..WasiHostConfig::default()
            },
        )
        .expect("valid multi-iovec write should succeed");
    assert_eq!(report.output.as_deref(), Some("0"));
    assert_eq!(report.stdout, "hello wo");
    assert!(report.truncated);

    // Verify per-iovec fuel charging: 1024 zero-length iovecs must consume at least
    // 1024 * WASI_FD_WRITE_IOV_FUEL_COST fuel in a single call.
    let zero_iovs_wasm = build_fd_write_probe_module(1, 0, MAX_WASI_IOVS as i32, 16, &[]);
    let fuel_report = runtime
        .execute_wasi_module(
            &zero_iovs_wasm,
            &WasmExecutionLimits::default(),
            &WasiHostConfig::default(),
        )
        .expect("1024 zero-length iovecs within budget should succeed");
    assert_eq!(fuel_report.output.as_deref(), Some("0"));
    assert!(
        fuel_report.fuel_consumed >= (MAX_WASI_IOVS as u64) * WASI_FD_WRITE_IOV_FUEL_COST,
        "expected per-iovec fuel >= {}, got {}",
        (MAX_WASI_IOVS as u64) * WASI_FD_WRITE_IOV_FUEL_COST,
        fuel_report.fuel_consumed
    );
}
