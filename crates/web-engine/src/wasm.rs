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
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};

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

/// WASI Preview 2 import namespace prefix flagged as unsupported under the Pure-Rust interpreter
/// (covers `wasi:cli/*`, `wasi:http/*`, `wasi:filesystem/*`, and all other `wasi:*` interfaces).
const UNSUPPORTED_WASI_PREFIX: &str = "wasi:";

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
    /// Deterministic instruction fuel consumed during module execution (`0` for validation-only
    /// runtimes or modules degraded gracefully without bytecode execution).
    pub fuel_consumed: u64,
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

/// Builds the structured unsupported diagnostic for WASI Preview 2 / Component Model binaries.
fn component_model_diagnostic() -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.ComponentModel".to_owned(),
        message: "WASI Preview 2 / Component Model binary detected; unsupported under the iOS W^X-safe Pure-Rust interpreter (wasmi / ValidatingWasmRuntime) and degraded gracefully.".to_owned(),
    }
}

/// Builds the structured unsupported diagnostic for Core Wasm modules with `wasi:*` imports.
fn wasi_preview2_diagnostic(wasi_imports: &[String]) -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.WasiPreview2".to_owned(),
        message: format!(
            "Core WebAssembly module imports unsupported WASI Preview 2 interface(s) ({}); iOS W^X-safe Pure-Rust interpreter degrades gracefully.",
            wasi_imports.join(", ")
        ),
    }
}

/// 100% Pure-Rust, MIT/Apache-2.0, zero-JIT, iOS W^X-safe [`WasmRuntime`] backed by `wasmi`.
///
/// Enforces deterministic [`WasmExecutionLimits`] (`max_module_bytes`, instruction fuel metering
/// via `wasmi` fuel APIs, and linear memory allocation caps via `wasmi::StoreLimits`) so untrusted
/// Core WebAssembly modules cannot infinite-loop or exhaust host memory.
///
/// WASI Preview 2 Component Model binaries and Core modules importing `wasi:*` namespaces are
/// detected cleanly and degrade gracefully by emitting structured [`CompatibilityDiagnostic`]
/// entries (`WebFeatureCategory::WebAssembly`, `CompatibilitySeverity::Unsupported`).
#[cfg(feature = "wasmi")]
#[derive(Debug, Default, Clone, Copy)]
pub struct WasmiRuntime;

#[cfg(feature = "wasmi")]
impl WasmiRuntime {
    /// Creates a new [`WasmiRuntime`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(feature = "wasmi")]
impl WasmRuntime for WasmiRuntime {
    fn runtime_kind(&self) -> WasmRuntimeKind {
        WasmRuntimeKind::PureRustInterpreter
    }

    fn supports_wasi_component_model(&self) -> bool {
        false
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
        if kind == WasmBinaryKind::ComponentModel {
            return Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: None,
                diagnostics: vec![component_model_diagnostic()],
            });
        }

        // Fast-path pre-scan for `wasi:*` imports before compilation.
        let scanned_wasi_imports = scan_core_wasi_preview2_imports(wasm_bytes);
        if !scanned_wasi_imports.is_empty() {
            return Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: None,
                diagnostics: vec![wasi_preview2_diagnostic(&scanned_wasi_imports)],
            });
        }

        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        let engine = wasmi::Engine::new(&config);
        let module = wasmi::Module::new(&engine, wasm_bytes).map_err(|err| {
            EngineError::WasmError(format!("wasmi module validation/compilation failed: {err}"))
        })?;

        // Secondary check via `wasmi`'s parsed module imports in case custom sections preceded
        // the import section or exceeded the lightweight scanner cap.
        let mut parsed_wasi_imports = Vec::new();
        for import in module.imports() {
            let module_name = import.module();
            if is_unsupported_wasi_preview2_import(module_name)
                && !parsed_wasi_imports
                    .iter()
                    .any(|existing| existing == module_name)
            {
                parsed_wasi_imports.push(module_name.to_owned());
            }
        }
        if !parsed_wasi_imports.is_empty() {
            return Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: None,
                diagnostics: vec![wasi_preview2_diagnostic(&parsed_wasi_imports)],
            });
        }

        let store_limits = wasmi::StoreLimitsBuilder::new()
            .memory_size(limits.max_memory_bytes)
            .build();
        let mut store = wasmi::Store::new(&engine, store_limits);
        store.limiter(|state| state);
        store.set_fuel(limits.max_fuel).map_err(|err| {
            EngineError::WasmError(format!("failed to configure wasmi fuel budget: {err}"))
        })?;

        let linker = wasmi::Linker::<wasmi::StoreLimits>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|err| EngineError::WasmError(format!("wasmi instantiation failed: {err}")))?;

        let output = if let Some(func) = find_zero_arg_entrypoint(&instance, &store) {
            let func_ty = func.ty(&store);
            let mut results = vec![wasmi::Val::I32(0); func_ty.results().len()];
            func.call(&mut store, &[], &mut results)
                .map_err(|err| EngineError::WasmError(format!("wasmi execution failed: {err}")))?;
            format_wasm_vals(&results)
        } else {
            None
        };

        let remaining_fuel = store.get_fuel().map_err(|err| {
            EngineError::WasmError(format!("failed to read wasmi remaining fuel: {err}"))
        })?;
        let fuel_consumed = limits.max_fuel.saturating_sub(remaining_fuel);

        Ok(WasmExecutionReport {
            kind,
            runtime_kind: self.runtime_kind(),
            module_bytes: wasm_bytes.len(),
            fuel_consumed,
            output,
            diagnostics: Vec::new(),
        })
    }
}

#[cfg(feature = "wasmi")]
fn find_zero_arg_entrypoint(
    instance: &wasmi::Instance,
    store: &wasmi::Store<wasmi::StoreLimits>,
) -> Option<wasmi::Func> {
    for name in ["_start", "main", "run"] {
        if let Some(wasmi::Extern::Func(func)) = instance.get_export(store, name)
            && func.ty(store).params().is_empty()
        {
            return Some(func);
        }
    }
    for export in instance.exports(store) {
        if let wasmi::Extern::Func(func) = export.into_extern()
            && func.ty(store).params().is_empty()
        {
            return Some(func);
        }
    }
    None
}

#[cfg(feature = "wasmi")]
fn format_wasm_vals(vals: &[wasmi::Val]) -> Option<String> {
    if vals.is_empty() {
        return None;
    }
    let formatted: Vec<String> = vals
        .iter()
        .map(|val| match val {
            wasmi::Val::I32(v) => v.to_string(),
            wasmi::Val::I64(v) => v.to_string(),
            wasmi::Val::F32(v) => f32::from(*v).to_string(),
            wasmi::Val::F64(v) => f64::from(*v).to_string(),
            other => format!("{other:?}"),
        })
        .collect();
    Some(formatted.join(", "))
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
                diagnostics.push(component_model_diagnostic());
            }
            WasmBinaryKind::CoreModule => {
                let wasi_imports = scan_core_wasi_preview2_imports(wasm_bytes);
                if !wasi_imports.is_empty() {
                    diagnostics.push(wasi_preview2_diagnostic(&wasi_imports));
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
            fuel_consumed: 0,
            output: None,
            diagnostics,
        })
    }
}

/// Returns `true` if a Wasm import module name targets an unsupported `wasi:*` namespace.
fn is_unsupported_wasi_preview2_import(module_name: &str) -> bool {
    module_name.starts_with(UNSUPPORTED_WASI_PREFIX)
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
        assert_eq!(
            too_low.max_module_bytes,
            WasmExecutionLimits::MIN_MODULE_BYTES
        );
        assert_eq!(too_low.max_fuel, WasmExecutionLimits::MIN_FUEL);
        assert_eq!(
            too_low.max_memory_bytes,
            WasmExecutionLimits::MIN_MEMORY_BYTES
        );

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
            assert!(
                matches!(err, EngineError::WasmError(ref msg) if msg.contains("exceeds limit"))
            );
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
    }
}
