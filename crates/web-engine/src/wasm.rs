#![forbid(unsafe_code)]
//! Pluggable 100% Pure-Rust WebAssembly runtime abstraction ([`WasmRuntime`]) and
//! iOS W^X-safe binary validation foundation ([`ValidatingWasmRuntime`]).
//!
//! This module defines the engine-level WebAssembly execution boundary designed for
//! drop-in integration with a Pure-Rust MIT/Apache-2.0 interpreter (`wasmi`, zero JIT,
//! zero C/C++ build dependencies) while keeping `web-engine` free of `wasmtime` and
//! `dep:cc`.
//!
//! # Examples
//!
//! ```rust
//! use web_engine::{
//!     CompatibilitySeverity, ValidatingWasmRuntime, WasmBinaryKind, WasmExecutionLimits,
//!     WasmRuntime, WasmRuntimeKind, WebFeatureCategory,
//! };
//!
//! let runtime = ValidatingWasmRuntime::new();
//! let limits = WasmExecutionLimits::default();
//!
//! // Valid Core WebAssembly v1 module preamble (`\0asm` + version 1).
//! let core_report = runtime
//!     .execute_module(b"\0asm\x01\x00\x00\x00", &limits)
//!     .expect("valid core Wasm preamble should validate");
//! assert_eq!(core_report.kind, WasmBinaryKind::CoreModule);
//! assert_eq!(core_report.runtime_kind, WasmRuntimeKind::ValidatingStub);
//! assert_eq!(core_report.module_bytes, 8);
//!
//! // WASI Preview 2 Component Model binary preamble (`\0asm` + layer 0x0d 0x00 0x01 0x00).
//! let component_report = runtime
//!     .execute_module(b"\0asm\x0d\x00\x01\x00", &limits)
//!     .expect("component preamble should degrade gracefully");
//! assert_eq!(component_report.kind, WasmBinaryKind::ComponentModel);
//! assert!(component_report.diagnostics.iter().any(|d| {
//!     d.category == WebFeatureCategory::WebAssembly
//!         && d.severity == CompatibilitySeverity::Unsupported
//! }));
//! ```

use serde::{Deserialize, Serialize};

use crate::backend::EngineError;
use crate::diagnostics::{
    CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory,
};

/// Standard 4-byte WebAssembly binary magic header (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Standard 4-byte WebAssembly Core Module version (`1` in little-endian).
const WASM_CORE_VERSION: &[u8; 4] = &[0x01, 0x00, 0x00, 0x00];

/// WebAssembly Import section identifier (`2`).
const WASM_SECTION_IMPORT: u8 = 2;

/// Hard cap on binary sections scanned to prevent CPU DoS on adversarial inputs.
const MAX_SCANNED_SECTIONS: usize = 4_096;

/// Hard cap on import entries scanned inside an Import section.
const MAX_SCANNED_IMPORTS: usize = 4_096;

/// WASI Preview 2 import namespace prefixes flagged as unsupported under the Pure-Rust interpreter.
const UNSUPPORTED_WASI_PREVIEW2_PREFIXES: &[&str] = &[
    "wasi:cli/",
    "wasi:http/",
    "wasi:filesystem/",
];

/// Exact WASI Preview 2 root namespaces flagged as unsupported.
const UNSUPPORTED_WASI_PREVIEW2_EXACT: &[&str] = &[
    "wasi:cli",
    "wasi:http",
    "wasi:filesystem",
];

/// Classification of a [`WasmRuntime`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmRuntimeKind {
    /// Deterministic 100% Pure-Rust WebAssembly bytecode interpreter (e.g. `wasmi`, iOS W^X-safe).
    PureRustInterpreter,
    /// Zero-dependency Pure-Rust validation stub that inspects binary headers and imports without
    /// executing bytecode.
    ValidatingStub,
}

/// Classification of a WebAssembly binary parsed from its 8-byte preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmBinaryKind {
    /// Standard WebAssembly Core Module (`\0asm` + version `0x01 0x00 0x00 0x00`).
    CoreModule,
    /// WASI Preview 2 / WebAssembly Component Model binary (`\0asm` + layer `0x0d 0x00 0x01 0x00`
    /// or any non-v1 version/layer preamble).
    ComponentModel,
}

/// Deterministic resource limits enforced by [`WasmRuntime`] implementations.
///
/// All constructors and builder methods clamp values into safe non-zero ceilings so untrusted
/// web content cannot trigger excessive allocations or unbounded execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecutionLimits {
    /// Maximum accepted WebAssembly binary size in bytes (default: 4 MiB).
    pub max_module_bytes: usize,
    /// Maximum deterministic instruction fuel budget per execution (default: `1_000_000`).
    pub max_fuel: u64,
    /// Maximum linear memory allocation in bytes (default: 16 MiB).
    pub max_memory_bytes: usize,
}

impl WasmExecutionLimits {
    /// Default maximum accepted WebAssembly binary size (`4 MiB`).
    pub const DEFAULT_MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;
    /// Default maximum deterministic instruction fuel budget (`1_000_000`).
    pub const DEFAULT_MAX_FUEL: u64 = 1_000_000;
    /// Default maximum linear memory budget (`16 MiB`).
    pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

    /// Minimum allowed module byte cap (`8` bytes — the size of the WebAssembly preamble).
    pub const MIN_MODULE_BYTES: usize = 8;
    /// Hard upper ceiling on module byte cap (`64 MiB`).
    pub const MAX_MODULE_BYTES_CAP: usize = 64 * 1024 * 1024;

    /// Minimum allowed fuel budget (`1`).
    pub const MIN_FUEL: u64 = 1;
    /// Hard upper ceiling on fuel budget (`100_000_000`).
    pub const MAX_FUEL_CAP: u64 = 100_000_000;

    /// Minimum allowed linear memory budget (`64 KiB`, one WebAssembly memory page).
    pub const MIN_MEMORY_BYTES: usize = 64 * 1024;
    /// Hard upper ceiling on linear memory budget (`256 MiB`).
    pub const MAX_MEMORY_BYTES_CAP: usize = 256 * 1024 * 1024;

    /// Creates a new [`WasmExecutionLimits`] clamping each limit into its safe bounded range.
    #[must_use]
    pub const fn new(max_module_bytes: usize, max_fuel: u64, max_memory_bytes: usize) -> Self {
        Self {
            max_module_bytes: clamp_usize(
                max_module_bytes,
                Self::MIN_MODULE_BYTES,
                Self::MAX_MODULE_BYTES_CAP,
            ),
            max_fuel: clamp_u64(max_fuel, Self::MIN_FUEL, Self::MAX_FUEL_CAP),
            max_memory_bytes: clamp_usize(
                max_memory_bytes,
                Self::MIN_MEMORY_BYTES,
                Self::MAX_MEMORY_BYTES_CAP,
            ),
        }
    }

    /// Returns a copy with `max_module_bytes` clamped to `[MIN_MODULE_BYTES, MAX_MODULE_BYTES_CAP]`.
    #[must_use]
    pub const fn with_max_module_bytes(mut self, max_module_bytes: usize) -> Self {
        self.max_module_bytes = clamp_usize(
            max_module_bytes,
            Self::MIN_MODULE_BYTES,
            Self::MAX_MODULE_BYTES_CAP,
        );
        self
    }

    /// Returns a copy with `max_fuel` clamped to `[MIN_FUEL, MAX_FUEL_CAP]`.
    #[must_use]
    pub const fn with_max_fuel(mut self, max_fuel: u64) -> Self {
        self.max_fuel = clamp_u64(max_fuel, Self::MIN_FUEL, Self::MAX_FUEL_CAP);
        self
    }

    /// Returns a copy with `max_memory_bytes` clamped to `[MIN_MEMORY_BYTES, MAX_MEMORY_BYTES_CAP]`.
    #[must_use]
    pub const fn with_max_memory_bytes(mut self, max_memory_bytes: usize) -> Self {
        self.max_memory_bytes = clamp_usize(
            max_memory_bytes,
            Self::MIN_MEMORY_BYTES,
            Self::MAX_MEMORY_BYTES_CAP,
        );
        self
    }
}

impl Default for WasmExecutionLimits {
    fn default() -> Self {
        Self {
            max_module_bytes: Self::DEFAULT_MAX_MODULE_BYTES,
            max_fuel: Self::DEFAULT_MAX_FUEL,
            max_memory_bytes: Self::DEFAULT_MAX_MEMORY_BYTES,
        }
    }
}

const fn clamp_usize(value: usize, min: usize, max: usize) -> usize {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

const fn clamp_u64(value: u64, min: u64, max: u64) -> u64 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

/// Structured report returned by [`WasmRuntime::execute_module`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecutionReport {
    /// Detected WebAssembly binary format (`CoreModule` vs `ComponentModel`).
    pub kind: WasmBinaryKind,
    /// Classification of the [`WasmRuntime`] that processed the module.
    pub runtime_kind: WasmRuntimeKind,
    /// Size of the input WebAssembly binary in bytes.
    pub module_bytes: usize,
    /// Optional stringified execution output produced by an interpreter runtime.
    pub output: Option<String>,
    /// Structured compatibility diagnostics emitted during validation or execution.
    pub diagnostics: Vec<CompatibilityDiagnostic>,
}

/// Object-safe, pluggable WebAssembly execution runtime behind [`crate::PureRustWebEngine`].
///
/// Implementations must be `Send + Sync` so per-tab engines can run safely across worker threads
/// on Desktop, Android, and iOS without JIT or C/C++ FFI requirements.
pub trait WasmRuntime: Send + Sync {
    /// Returns the [`WasmRuntimeKind`] describing this runtime implementation.
    fn runtime_kind(&self) -> WasmRuntimeKind;

    /// Returns `true` if this runtime natively supports WASI Preview 2 Component Model binaries.
    ///
    /// Defaults to `false` because Pure-Rust iOS W^X-safe interpreters (such as `wasmi`) target
    /// Core WebAssembly modules and degrade gracefully on Component Model binaries.
    fn supports_wasi_component_model(&self) -> bool {
        false
    }

    /// Validates and (when supported) executes `wasm_bytes` under the provided `limits`.
    fn execute_module(
        &self,
        wasm_bytes: &[u8],
        limits: &WasmExecutionLimits,
    ) -> Result<WasmExecutionReport, EngineError>;
}

/// Inspects the 8-byte WebAssembly binary preamble strictly in Pure Rust and classifies the binary
/// as a [`WasmBinaryKind::CoreModule`] or [`WasmBinaryKind::ComponentModel`].
///
/// Returns [`EngineError::WasmError`] if the binary is missing the `\0asm` magic header or is
/// truncated below 8 bytes.
pub fn detect_wasm_binary_kind(wasm_bytes: &[u8]) -> Result<WasmBinaryKind, EngineError> {
    if wasm_bytes.len() < 4 || &wasm_bytes[..4] != WASM_MAGIC {
        return Err(EngineError::WasmError(
            "invalid WebAssembly module: missing \\0asm magic header".to_owned(),
        ));
    }
    if wasm_bytes.len() < 8 {
        return Err(EngineError::WasmError(format!(
            "invalid WebAssembly module: truncated 8-byte header ({} bytes)",
            wasm_bytes.len()
        )));
    }
    if &wasm_bytes[4..8] == WASM_CORE_VERSION {
        Ok(WasmBinaryKind::CoreModule)
    } else {
        Ok(WasmBinaryKind::ComponentModel)
    }
}

/// 100% Pure-Rust, zero-JIT, iOS W^X-safe, zero-C-dependency [`WasmRuntime`] validation stub.
///
/// Enforces [`WasmExecutionLimits::max_module_bytes`], validates the 8-byte WebAssembly preamble,
/// distinguishes Core WebAssembly modules from WASI Preview 2 Component Model binaries, scans
/// Core WebAssembly import sections for unsupported `wasi:cli/*`, `wasi:http/*`, and
/// `wasi:filesystem/*` imports, and emits structured [`CompatibilityDiagnostic`] entries so
/// callers degrade gracefully until a `wasmi` interpreter is wired in.
#[derive(Debug, Default, Clone, Copy)]
pub struct ValidatingWasmRuntime;

impl ValidatingWasmRuntime {
    /// Creates a new [`ValidatingWasmRuntime`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl WasmRuntime for ValidatingWasmRuntime {
    fn runtime_kind(&self) -> WasmRuntimeKind {
        WasmRuntimeKind::ValidatingStub
    }

    fn execute_module(
        &self,
        wasm_bytes: &[u8],
        limits: &WasmExecutionLimits,
    ) -> Result<WasmExecutionReport, EngineError> {
        if wasm_bytes.len() > limits.max_module_bytes {
            return Err(EngineError::WasmError(format!(
                "WebAssembly module size ({} bytes) exceeds limit ({} bytes)",
                wasm_bytes.len(),
                limits.max_module_bytes
            )));
        }

        let kind = detect_wasm_binary_kind(wasm_bytes)?;
        let mut diagnostics = Vec::new();

        match kind {
            WasmBinaryKind::ComponentModel => {
                diagnostics.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::WebAssembly,
                    severity: CompatibilitySeverity::Unsupported,
                    feature: "WebAssembly.ComponentModel".to_owned(),
                    message: "WASI Preview 2 / Component Model binary detected; unsupported under the iOS W^X-safe Pure-Rust interpreter (wasmi / ValidatingWasmRuntime) and degraded gracefully.".to_owned(),
                });
            }
            WasmBinaryKind::CoreModule => {
                let wasi_imports = scan_core_wasi_preview2_imports(wasm_bytes);
                if !wasi_imports.is_empty() {
                    diagnostics.push(CompatibilityDiagnostic {
                        category: WebFeatureCategory::WebAssembly,
                        severity: CompatibilitySeverity::Unsupported,
                        feature: "WebAssembly.WasiPreview2".to_owned(),
                        message: format!(
                            "Core WebAssembly module imports unsupported WASI Preview 2 interface(s) ({}); iOS W^X-safe Pure-Rust interpreter degrades gracefully.",
                            wasi_imports.join(", ")
                        ),
                    });
                }
                diagnostics.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::WebAssembly,
                    severity: CompatibilitySeverity::Unsupported,
                    feature: "WebAssembly.instantiate".to_owned(),
                    message: "Core WebAssembly module validated (\\0asm v1) and ready for Pure-Rust wasmi interpreter execution; active ValidatingWasmRuntime is a validation-only stub.".to_owned(),
                });
            }
        }

        Ok(WasmExecutionReport {
            kind,
            runtime_kind: self.runtime_kind(),
            module_bytes: wasm_bytes.len(),
            output: None,
            diagnostics,
        })
    }
}

/// Returns `true` if a Wasm import module name targets an unsupported WASI Preview 2 namespace.
fn is_unsupported_wasi_preview2_import(module_name: &str) -> bool {
    UNSUPPORTED_WASI_PREVIEW2_PREFIXES
        .iter()
        .any(|prefix| module_name.starts_with(prefix))
        || UNSUPPORTED_WASI_PREVIEW2_EXACT.contains(&module_name)
}

/// Scans a Core WebAssembly binary's Import section (section ID `2`) in Pure Rust without
/// panicking on malformed or truncated payloads, returning deduplicated WASI Preview 2 import
/// module names in encounter order.
fn scan_core_wasi_preview2_imports(wasm_bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut cursor = BinaryCursor::new(wasm_bytes);
    if cursor.skip(8).is_none() {
        return found;
    }

    for _ in 0..MAX_SCANNED_SECTIONS {
        let Some(section_id) = cursor.read_u8() else {
            break;
        };
        let Some(section_size) = cursor.read_leb_u32() else {
            break;
        };
        let Some(payload) = cursor.read_bytes(section_size as usize) else {
            break;
        };

        if section_id == WASM_SECTION_IMPORT {
            parse_import_section(payload, &mut found);
            break;
        }
    }

    found
}

fn parse_import_section(payload: &[u8], out: &mut Vec<String>) {
    let mut cursor = BinaryCursor::new(payload);
    let Some(import_count) = cursor.read_leb_u32() else {
        return;
    };
    let bounded_count = (import_count as usize).min(MAX_SCANNED_IMPORTS);

    for _ in 0..bounded_count {
        let Some(module_name) = cursor.read_utf8_name() else {
            break;
        };
        if cursor.read_utf8_name().is_none() {
            break;
        }

        if is_unsupported_wasi_preview2_import(module_name)
            && !out.iter().any(|existing| existing == module_name)
        {
            out.push(module_name.to_owned());
        }

        // Skip the import descriptor so subsequent imports in the section are parsed accurately.
        let Some(kind) = cursor.read_u8() else {
            break;
        };
        let ok = match kind {
            // Function: typeidx (u32)
            0x00 => cursor.read_leb_u32().is_some(),
            // Table: elemtype (u8) + limits
            0x01 => cursor.read_u8().is_some() && cursor.skip_limits(),
            // Memory: limits
            0x02 => cursor.skip_limits(),
            // Global: valtype (u8) + mutability (u8)
            0x03 => cursor.skip(2).is_some(),
            // Tag (exception handling): attribute (u8) + typeidx (u32)
            0x04 => cursor.read_u8().is_some() && cursor.read_leb_u32().is_some(),
            _ => false,
        };
        if !ok {
            break;
        }
    }
}

/// Bounds-checked Pure-Rust byte cursor for safe WebAssembly binary inspection.
struct BinaryCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.pos.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_leb_u32(&mut self) -> Option<u32> {
        let mut result = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (byte & 0x70) != 0 {
                return None;
            }
            result |= low << shift;
            if (byte & 0x80) == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn read_leb_u64(&mut self) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7f);
            if shift == 63 && (byte & 0x7e) != 0 {
                return None;
            }
            result |= low << shift;
            if (byte & 0x80) == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn read_utf8_name(&mut self) -> Option<&'a str> {
        let len = self.read_leb_u32()? as usize;
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw).ok()
    }

    fn skip_limits(&mut self) -> bool {
        let Some(flags) = self.read_u8() else {
            return false;
        };
        let is_mem64 = (flags & 0x04) != 0;
        let has_max = (flags & 0x01) != 0;
        let min_ok = if is_mem64 {
            self.read_leb_u64().is_some()
        } else {
            self.read_leb_u32().is_some()
        };
        if !min_ok {
            return false;
        }
        if has_max {
            if is_mem64 {
                self.read_leb_u64().is_some()
            } else {
                self.read_leb_u32().is_some()
            }
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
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

        let too_low = WasmExecutionLimits::new(0, 0, 0);
        assert_eq!(too_low.max_module_bytes, WasmExecutionLimits::MIN_MODULE_BYTES);
        assert_eq!(too_low.max_fuel, WasmExecutionLimits::MIN_FUEL);
        assert_eq!(too_low.max_memory_bytes, WasmExecutionLimits::MIN_MEMORY_BYTES);

        let too_high = WasmExecutionLimits::new(usize::MAX, u64::MAX, usize::MAX);
        assert_eq!(
            too_high.max_module_bytes,
            WasmExecutionLimits::MAX_MODULE_BYTES_CAP
        );
        assert_eq!(too_high.max_fuel, WasmExecutionLimits::MAX_FUEL_CAP);
        assert_eq!(
            too_high.max_memory_bytes,
            WasmExecutionLimits::MAX_MEMORY_BYTES_CAP
        );

        let customized = WasmExecutionLimits::default()
            .with_max_module_bytes(1024)
            .with_max_fuel(50_000)
            .with_max_memory_bytes(128 * 1024);
        assert_eq!(customized.max_module_bytes, 1024);
        assert_eq!(customized.max_fuel, 50_000);
        assert_eq!(customized.max_memory_bytes, 128 * 1024);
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
        assert_eq!(report.output, None);
        assert!(report.diagnostics.iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.feature == "WebAssembly.instantiate"
        }));

        for invalid in [&b""[..], &b"not-wasm"[..], &b"\0as"[..], &b"\0asm\x01\x00"[..]] {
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

        for preamble in [
            &b"\0asm\x0d\x00\x01\x00"[..],
            &b"\0asm\x02\x00\x00\x00"[..],
        ] {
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
    }
}
