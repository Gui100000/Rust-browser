#![forbid(unsafe_code)]
//! Pure-Rust WebAssembly/WASI sandbox adapters and bounded RFC 4648 base64 decoding.
//!
//! This module bridges `web_engine::WasmiRuntime` (when the optional `wasmi` feature is enabled)
//! to the [`browser_core::WasiSandbox`] trait, provides an explicit fail-closed
//! [`UnavailableWasiSandbox`] when `wasmi` is disabled, and exposes a zero-dependency bounded
//! standard base64 decoder ([`decode_base64_bounded`]) for MCP `run_wasi_tool` payloads.

use browser_core::{
    CoreError, WasiExecutionRequest, WasiExecutionResult, WasiResourceLimits, WasiSandbox,
};
#[cfg(feature = "wasmi")]
use web_engine::{
    CompatibilityDiagnostic, CompatibilitySeverity, WasiHostConfig, WasmBinaryKind,
    WasmExecutionLimits, WasmiRuntime,
};

/// Default maximum accepted WebAssembly binary size (`4 MiB`).
pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum combined `stdout`/`stderr` output size (`64 KiB`) captured by a WASI sandbox.
pub const DEFAULT_MAX_WASI_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper ceiling (`1 MiB`) on captured `stdout`/`stderr` output per WASI execution.
#[cfg(feature = "wasmi")]
const MAX_WASI_OUTPUT_BYTES_CAP: usize = 1024 * 1024;

/// Decodes a standard RFC 4648 base64 string (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=` padding)
/// into raw bytes while enforcing a strict upper bound on the decoded length **before**
/// allocating the output buffer.
///
/// Rejects whitespace, non-alphabet characters, non-multiple-of-4 lengths, misplaced or
/// excessive padding, non-canonical trailing pad bits, and payloads whose decoded size
/// exceeds `max_decoded_bytes`.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if the input is not valid canonical RFC 4648 base64
/// or if the decoded payload would exceed `max_decoded_bytes`.
pub fn decode_base64_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::ConfigError(format!(
            "invalid base64 payload length ({}): must be a multiple of 4",
            bytes.len()
        )));
    }

    let padding = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };

    let decoded_len = (bytes.len() / 4) * 3 - padding;
    if decoded_len > max_decoded_bytes {
        return Err(CoreError::ConfigError(format!(
            "base64 payload decodes to {decoded_len} bytes, exceeding limit of {max_decoded_bytes} bytes"
        )));
    }

    let mut out = Vec::with_capacity(decoded_len);
    let (chunks, _) = bytes.as_chunks::<4>();
    let num_chunks = chunks.len();

    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = chunk_idx + 1 == num_chunks;
        let b0 = decode_base64_sextet(chunk[0]).ok_or_else(|| {
            CoreError::ConfigError(format!(
                "invalid base64 character at byte offset {}",
                chunk_idx * 4
            ))
        })?;
        let b1 = decode_base64_sextet(chunk[1]).ok_or_else(|| {
            CoreError::ConfigError(format!(
                "invalid base64 character at byte offset {}",
                chunk_idx * 4 + 1
            ))
        })?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(CoreError::ConfigError(format!(
                    "invalid base64 padding at byte offset {}",
                    chunk_idx * 4 + 2
                )));
            }
            if (b1 & 0x0f) != 0 {
                return Err(CoreError::ConfigError(
                    "invalid base64 payload: non-zero trailing pad bits".to_owned(),
                ));
            }
            out.push((b0 << 2) | (b1 >> 4));
            continue;
        }

        let b2 = decode_base64_sextet(chunk[2]).ok_or_else(|| {
            CoreError::ConfigError(format!(
                "invalid base64 character at byte offset {}",
                chunk_idx * 4 + 2
            ))
        })?;

        if chunk[3] == b'=' {
            if !is_last {
                return Err(CoreError::ConfigError(format!(
                    "invalid base64 padding at byte offset {}",
                    chunk_idx * 4 + 3
                )));
            }
            if (b2 & 0x03) != 0 {
                return Err(CoreError::ConfigError(
                    "invalid base64 payload: non-zero trailing pad bits".to_owned(),
                ));
            }
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
            continue;
        }

        let b3 = decode_base64_sextet(chunk[3]).ok_or_else(|| {
            CoreError::ConfigError(format!(
                "invalid base64 character at byte offset {}",
                chunk_idx * 4 + 3
            ))
        })?;

        out.push((b0 << 2) | (b1 >> 4));
        out.push((b1 << 4) | (b2 >> 2));
        out.push((b2 << 6) | b3);
    }

    Ok(out)
}

const fn decode_base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes raw bytes into standard RFC 4648 base64 with `=` padding using zero external
/// dependencies.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(out_len);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(BASE64_ALPHABET[(n & 0x3f) as usize]));
    }
    match remainder {
        [b0] => {
            let n = u32::from(*b0) << 16;
            out.push(char::from(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]));
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(char::from(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Fail-closed [`WasiSandbox`] implementation used when the `wasmi` feature is disabled.
///
/// Validates both [`WasiResourceLimits`] and [`WasiExecutionRequest`], then returns an
/// explicit [`CoreError::ConfigError`] instead of silently succeeding with empty output.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableWasiSandbox;

impl UnavailableWasiSandbox {
    /// Creates a new [`UnavailableWasiSandbox`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl WasiSandbox for UnavailableWasiSandbox {
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        limits.validate()?;
        request.validate()?;
        crate::wasi_sha256::verify_optional_module_sha256(
            &request.module_bytes,
            request.module_sha256.as_deref(),
        )?;
        Err(CoreError::ConfigError(
            "WASI sandbox execution is unavailable because the `wasmi` feature is disabled in `agent-mcp`"
                .to_owned(),
        ))
    }
}

/// Pure-Rust [`WasiSandbox`] backed by [`web_engine::WasmiRuntime`].
///
/// Enforces bounded module size, instruction fuel metering, linear memory ceilings, and
/// bounded `stdout`/`stderr` output while degrading gracefully on WASI Preview 2 Component
/// Model binaries and Core modules importing `wasi:*` namespaces.
#[cfg(feature = "wasmi")]
#[derive(Debug, Clone, Copy)]
pub struct WasmiWasiSandbox {
    max_module_bytes: usize,
    max_output_bytes: usize,
}

#[cfg(feature = "wasmi")]
impl Default for WasmiWasiSandbox {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "wasmi")]
impl WasmiWasiSandbox {
    /// Creates a new [`WasmiWasiSandbox`] with [`DEFAULT_MAX_WASM_MODULE_BYTES`] (`4 MiB`)
    /// and [`DEFAULT_MAX_WASI_OUTPUT_BYTES`] (`64 KiB`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_module_bytes: DEFAULT_MAX_WASM_MODULE_BYTES,
            max_output_bytes: DEFAULT_MAX_WASI_OUTPUT_BYTES,
        }
    }

    /// Configures the maximum accepted WebAssembly binary size in bytes, clamped to
    /// `[WasmExecutionLimits::MIN_MODULE_BYTES, WasmExecutionLimits::MAX_MODULE_BYTES_CAP]`.
    #[must_use]
    pub const fn with_max_module_bytes(mut self, max_module_bytes: usize) -> Self {
        self.max_module_bytes = clamp_usize(
            max_module_bytes,
            WasmExecutionLimits::MIN_MODULE_BYTES,
            WasmExecutionLimits::MAX_MODULE_BYTES_CAP,
        );
        self
    }

    /// Configures the maximum combined `stdout`/`stderr` byte budget, clamped to
    /// `[1, 1 MiB]`.
    #[must_use]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = clamp_usize(max_output_bytes, 1, MAX_WASI_OUTPUT_BYTES_CAP);
        self
    }

    /// Returns the configured maximum accepted WebAssembly binary size in bytes.
    #[must_use]
    pub const fn max_module_bytes(&self) -> usize {
        self.max_module_bytes
    }

    /// Returns the configured maximum combined `stdout`/`stderr` byte budget.
    #[must_use]
    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }
}

#[cfg(feature = "wasmi")]
impl WasiSandbox for WasmiWasiSandbox {
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        limits.validate()?;
        request.validate()?;

        if request.module_bytes.is_empty() {
            return Err(CoreError::ConfigError(
                "WASI sandbox execution requires non-empty `module_bytes`".to_owned(),
            ));
        }

        if request.module_bytes.len() > self.max_module_bytes {
            return Err(CoreError::ConfigError(format!(
                "WASI module size ({} bytes) exceeds sandbox limit ({} bytes)",
                request.module_bytes.len(),
                self.max_module_bytes
            )));
        }

        crate::wasi_sha256::verify_optional_module_sha256(
            &request.module_bytes,
            request.module_sha256.as_deref(),
        )?;

        let wasm_limits = WasmExecutionLimits::new(
            self.max_module_bytes,
            limits.fuel_budget,
            limits.max_memory_bytes,
        )
        .with_timeout_ms(limits.timeout_ms);

        let host_config = WasiHostConfig {
            args: request.args.clone(),
            env: request.env.clone(),
            allowed_virtual_dirs: limits.allowed_virtual_dirs.clone(),
            max_output_bytes: self.max_output_bytes,
        };

        let report = WasmiRuntime::new()
            .execute_wasi_module(&request.module_bytes, &wasm_limits, &host_config)
            .map_err(|err| CoreError::ConfigError(format!("WASI execution failed: {err}")))?;

        let degraded = report.kind == WasmBinaryKind::ComponentModel
            || report
                .diagnostics
                .iter()
                .any(|diag| diag.severity == CompatibilitySeverity::Unsupported);

        if degraded {
            let raw_stderr = format_diagnostics_stderr(&report.diagnostics);
            let (stderr, truncated) = truncate_utf8_bytes(raw_stderr, self.max_output_bytes);
            return Ok(WasiExecutionResult {
                stdout: String::new(),
                stderr,
                exit_code: 1,
                fuel_consumed: report.fuel_consumed,
                truncated,
            });
        }

        let raw_stdout = if report.stdout.is_empty() {
            report.output.unwrap_or_default()
        } else {
            report.stdout
        };
        let (stdout, stdout_truncated) = truncate_utf8_bytes(raw_stdout, self.max_output_bytes);
        let remaining_budget = self.max_output_bytes.saturating_sub(stdout.len());
        let raw_stderr = if report.stderr.is_empty() && !report.diagnostics.is_empty() {
            format_diagnostics_stderr(&report.diagnostics)
        } else {
            report.stderr
        };
        let (stderr, stderr_truncated) = if raw_stderr.is_empty() {
            (String::new(), false)
        } else {
            truncate_utf8_bytes(raw_stderr, remaining_budget)
        };

        Ok(WasiExecutionResult {
            stdout,
            stderr,
            exit_code: report.exit_code,
            fuel_consumed: report.fuel_consumed,
            truncated: report.truncated || stdout_truncated || stderr_truncated,
        })
    }
}

/// Returns the default boxed [`WasiSandbox`] for the active feature set:
/// `WasmiWasiSandbox` when the `wasmi` feature is enabled, or [`UnavailableWasiSandbox`]
/// when `wasmi` is disabled.
#[must_use]
pub fn default_wasi_sandbox() -> Box<dyn WasiSandbox> {
    #[cfg(feature = "wasmi")]
    {
        Box::new(WasmiWasiSandbox::new())
    }
    #[cfg(not(feature = "wasmi"))]
    {
        Box::new(UnavailableWasiSandbox::new())
    }
}

#[cfg(feature = "wasmi")]
const fn clamp_usize(value: usize, min: usize, max: usize) -> usize {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

#[cfg(feature = "wasmi")]
fn format_diagnostics_stderr(diagnostics: &[CompatibilityDiagnostic]) -> String {
    serde_json::to_string(diagnostics).unwrap_or_else(|_| {
        diagnostics
            .iter()
            .map(|d| format!("[{:?}] {}: {}", d.severity, d.feature, d.message))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

#[cfg(feature = "wasmi")]
fn truncate_utf8_bytes(mut text: String, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    (text, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::TrustLevel;

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn decode_base64_bounded_handles_rfc4648_vectors_and_padding() {
        // RFC 4648 Section 10 test vectors.
        let vectors: &[(&str, &[u8])] = &[
            ("", b""),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
            ("Zm9vYmE=", b"fooba"),
            ("Zm9vYmFy", b"foobar"),
            ("AGFzbQEAAAA=", b"\0asm\x01\x00\x00\x00"),
        ];
        for &(encoded, expected) in vectors {
            let decoded =
                decode_base64_bounded(encoded, expected.len()).expect("valid vector should decode");
            assert_eq!(decoded, expected);
        }

        // Round-trip all 256 byte values.
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let encoded = encode_base64(&all_bytes);
        let decoded = decode_base64_bounded(&encoded, 256).expect("all-bytes should round-trip");
        assert_eq!(decoded, all_bytes);
    }

    #[test]
    fn decode_base64_bounded_rejects_invalid_inputs_and_oversized_payloads() {
        // Non-multiple-of-4 length.
        assert!(matches!(
            decode_base64_bounded("Zm9", 16),
            Err(CoreError::ConfigError(_))
        ));
        // Invalid characters (whitespace, URL-safe '-', '_', symbols).
        for bad in ["Zm 9v", "Zm9\n", "Zm-v", "Zm_v", "Zm$v", "===="] {
            assert!(
                matches!(
                    decode_base64_bounded(bad, 16),
                    Err(CoreError::ConfigError(_))
                ),
                "expected invalid base64 {bad:?} to fail"
            );
        }
        // Misplaced padding.
        for bad in ["AA=A", "Zm==Zm9v", "Zm9=Zm9v"] {
            assert!(
                matches!(
                    decode_base64_bounded(bad, 16),
                    Err(CoreError::ConfigError(_))
                ),
                "expected misplaced padding {bad:?} to fail"
            );
        }
        // Non-canonical non-zero trailing pad bits.
        assert!(matches!(
            decode_base64_bounded("Zh==", 16),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            decode_base64_bounded("Zm9=", 16),
            Err(CoreError::ConfigError(_))
        ));
        // Oversized payload rejected before allocation.
        let err = decode_base64_bounded("Zm9vYmFy", 5)
            .expect_err("6-byte payload must fail when cap is 5");
        assert!(matches!(err, CoreError::ConfigError(ref msg) if msg.contains("exceeding limit")));
    }

    #[test]
    fn unavailable_wasi_sandbox_returns_explicit_config_error() {
        let sandbox = UnavailableWasiSandbox::new();
        let req = WasiExecutionRequest::new("calc", TrustLevel::UserDirect);
        let limits = WasiResourceLimits::default();

        let err = sandbox
            .execute_wasi(&req, &limits)
            .expect_err("UnavailableWasiSandbox must fail explicitly");
        assert!(
            matches!(err, CoreError::ConfigError(ref msg) if msg.contains("wasmi")),
            "expected ConfigError mentioning wasmi, got: {err:?}"
        );
    }

    #[test]
    fn default_wasi_sandbox_matches_feature_gate() {
        let sandbox = default_wasi_sandbox();
        let req = WasiExecutionRequest::new("calc", TrustLevel::UserDirect);
        let limits = WasiResourceLimits::default();
        // With empty module_bytes, both WasmiWasiSandbox and UnavailableWasiSandbox return ConfigError.
        let err = sandbox
            .execute_wasi(&req, &limits)
            .expect_err("default sandbox must reject empty/unavailable request");
        assert!(matches!(err, CoreError::ConfigError(_)));
    }

    #[cfg(feature = "wasmi")]
    mod wasmi_sandbox_tests {
        use super::*;

        /// Core Wasm module exporting `main() -> i32` computing `20 + 22 = 42`.
        fn build_add_42_module() -> Vec<u8> {
            vec![
                0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01,
                0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00,
                0x00, 0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
            ]
        }

        /// Core Wasm module exporting `main()` with an infinite loop.
        fn build_infinite_loop_module() -> Vec<u8> {
            vec![
                0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
                0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00,
                0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
            ]
        }

        /// Core Wasm module requesting `initial_pages` (64 KiB each) of linear memory.
        fn build_memory_module(initial_pages: u8) -> Vec<u8> {
            vec![
                0x00,
                0x61,
                0x73,
                0x6d,
                0x01,
                0x00,
                0x00,
                0x00,
                0x05,
                0x03,
                0x01,
                0x00,
                initial_pages,
            ]
        }

        fn build_wasi_import_module() -> Vec<u8> {
            let mut section = Vec::new();
            section.push(1); // 1 import
            let module_name = b"wasi:cli/stdout";
            section.push(module_name.len() as u8);
            section.extend_from_slice(module_name);
            let field_name = b"get-stdout";
            section.push(field_name.len() as u8);
            section.extend_from_slice(field_name);
            section.push(0x00); // func import
            section.push(0x00); // typeidx 0

            let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
            wasm.push(0x02); // import section
            wasm.push(section.len() as u8);
            wasm.extend_from_slice(&section);
            wasm
        }

        #[test]
        fn wasmi_wasi_sandbox_executes_valid_core_wasm_module() {
            let sandbox = WasmiWasiSandbox::new();
            let mut req = WasiExecutionRequest::new("add-42", TrustLevel::UserDirect);
            req.module_bytes = build_add_42_module();
            let limits = WasiResourceLimits::default();

            let result = sandbox
                .execute_wasi(&req, &limits)
                .expect("valid Core Wasm module should execute");
            assert_eq!(result.exit_code, 0);
            assert_eq!(result.stdout, "42");
            assert!(result.stderr.is_empty());
            assert!(result.fuel_consumed > 0);
            assert!(result.fuel_consumed <= limits.fuel_budget);
            assert!(!result.truncated);
        }

        #[test]
        fn wasmi_wasi_sandbox_rejects_empty_and_oversized_module_bytes() {
            let sandbox = WasmiWasiSandbox::new().with_max_module_bytes(16);
            let limits = WasiResourceLimits::default();

            let empty_req = WasiExecutionRequest::new("empty", TrustLevel::UserDirect);
            let err = sandbox
                .execute_wasi(&empty_req, &limits)
                .expect_err("empty module_bytes must be rejected");
            assert!(matches!(err, CoreError::ConfigError(ref msg) if msg.contains("non-empty")));

            let mut oversized_req = WasiExecutionRequest::new("big", TrustLevel::UserDirect);
            oversized_req.module_bytes = build_add_42_module();
            let err = sandbox
                .execute_wasi(&oversized_req, &limits)
                .expect_err("oversized module_bytes must be rejected");
            assert!(
                matches!(err, CoreError::ConfigError(ref msg) if msg.contains("exceeds sandbox limit"))
            );
        }

        #[test]
        fn wasmi_wasi_sandbox_traps_on_fuel_and_memory_limits() {
            let sandbox = WasmiWasiSandbox::new();

            let mut loop_req = WasiExecutionRequest::new("loop", TrustLevel::UserDirect);
            loop_req.module_bytes = build_infinite_loop_module();
            let fuel_limits =
                WasiResourceLimits::new(500, 64 * 1024, 1_000, vec![]).expect("valid limits");
            let err = sandbox
                .execute_wasi(&loop_req, &fuel_limits)
                .expect_err("infinite loop must trap on fuel exhaustion");
            assert!(
                matches!(err, CoreError::ConfigError(ref msg) if msg.to_ascii_lowercase().contains("fuel"))
            );

            let mut mem_req = WasiExecutionRequest::new("mem", TrustLevel::UserDirect);
            mem_req.module_bytes = build_memory_module(4);
            let mem_limits =
                WasiResourceLimits::new(100_000, 64 * 1024, 1_000, vec![]).expect("valid limits");
            let err = sandbox
                .execute_wasi(&mem_req, &mem_limits)
                .expect_err("excessive memory request must trap");
            assert!(matches!(err, CoreError::ConfigError(_)));
        }

        #[test]
        fn wasmi_wasi_sandbox_degrades_gracefully_on_component_model_and_wasi_imports() {
            let sandbox = WasmiWasiSandbox::new();
            let limits = WasiResourceLimits::default();

            let mut comp_req = WasiExecutionRequest::new("component", TrustLevel::UserDirect);
            comp_req.module_bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
            let comp_res = sandbox
                .execute_wasi(&comp_req, &limits)
                .expect("component model should degrade gracefully");
            assert_ne!(comp_res.exit_code, 0);
            assert!(comp_res.stdout.is_empty());
            assert_eq!(comp_res.fuel_consumed, 0);
            assert!(comp_res.stderr.contains("WebAssembly.ComponentModel"));

            let mut wasi_req = WasiExecutionRequest::new("wasi-cli", TrustLevel::UserDirect);
            wasi_req.module_bytes = build_wasi_import_module();
            let wasi_res = sandbox
                .execute_wasi(&wasi_req, &limits)
                .expect("wasi:* import module should degrade gracefully");
            assert_ne!(wasi_res.exit_code, 0);
            assert!(wasi_res.stdout.is_empty());
            assert_eq!(wasi_res.fuel_consumed, 0);
            assert!(wasi_res.stderr.contains("WebAssembly.WasiPreview2"));
            assert!(wasi_res.stderr.contains("wasi:cli/stdout"));
        }

        #[test]
        fn wasmi_wasi_sandbox_truncates_output_to_bounded_cap() {
            let sandbox = WasmiWasiSandbox::new().with_max_output_bytes(1);
            let mut req = WasiExecutionRequest::new("add-42", TrustLevel::UserDirect);
            req.module_bytes = build_add_42_module();
            let limits = WasiResourceLimits::default();

            let result = sandbox
                .execute_wasi(&req, &limits)
                .expect("execution should succeed with truncated stdout");
            assert_eq!(result.exit_code, 0);
            assert_eq!(result.stdout, "4");
            assert!(result.truncated);
        }
    }
}
