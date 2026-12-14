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

mod binary;
mod runtime;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::backend::EngineError;
use crate::diagnostics::CompatibilityDiagnostic;

pub use self::binary::detect_wasm_binary_kind;
pub use self::runtime::ValidatingWasmRuntime;
#[cfg(feature = "wasmi")]
pub use self::runtime::WasmiRuntime;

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
    /// Maximum aggregate host memory budget in bytes across all linear memories and tables
    /// combined (default: 16 MiB).
    pub max_memory_bytes: usize,
    /// Maximum aggregate number of elements across all WebAssembly tables (default: `10_000`).
    #[serde(default = "default_max_table_elements")]
    pub max_table_elements: usize,
    /// Maximum number of WebAssembly tables per store (default: `8`).
    #[serde(default = "default_max_tables")]
    pub max_tables: usize,
    /// Maximum number of WebAssembly linear memories per store (default: `8`).
    #[serde(default = "default_max_memories")]
    pub max_memories: usize,
}

impl WasmExecutionLimits {
    /// Default maximum accepted WebAssembly binary size (`4 MiB`).
    pub const DEFAULT_MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;
    /// Default maximum deterministic instruction fuel budget (`1_000_000`).
    pub const DEFAULT_MAX_FUEL: u64 = 1_000_000;
    /// Default maximum aggregate memory budget (`16 MiB`).
    pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
    /// Default maximum aggregate table element count (`10_000`).
    pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 10_000;
    /// Default maximum number of WebAssembly tables per store (`8`).
    pub const DEFAULT_MAX_TABLES: usize = 8;
    /// Default maximum number of WebAssembly linear memories per store (`8`).
    pub const DEFAULT_MAX_MEMORIES: usize = 8;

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

    /// Minimum allowed aggregate table element cap (`1`).
    pub const MIN_TABLE_ELEMENTS: usize = 1;
    /// Hard upper ceiling on aggregate table elements (`65_536`).
    pub const MAX_TABLE_ELEMENTS_CAP: usize = 65_536;

    /// Minimum allowed number of WebAssembly tables (`1`).
    pub const MIN_TABLES: usize = 1;
    /// Hard upper ceiling on WebAssembly tables per store (`64`).
    pub const MAX_TABLES_CAP: usize = 64;

    /// Minimum allowed number of WebAssembly linear memories (`1`).
    pub const MIN_MEMORIES: usize = 1;
    /// Hard upper ceiling on WebAssembly linear memories per store (`64`).
    pub const MAX_MEMORIES_CAP: usize = 64;

    /// Creates a new [`WasmExecutionLimits`] clamping each limit into its safe bounded range
    /// and initializing table/memory entity limits to their safe defaults.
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
            max_table_elements: Self::DEFAULT_MAX_TABLE_ELEMENTS,
            max_tables: Self::DEFAULT_MAX_TABLES,
            max_memories: Self::DEFAULT_MAX_MEMORIES,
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

    /// Returns a copy with `max_table_elements` clamped to
    /// `[MIN_TABLE_ELEMENTS, MAX_TABLE_ELEMENTS_CAP]`.
    #[must_use]
    pub const fn with_max_table_elements(mut self, max_table_elements: usize) -> Self {
        self.max_table_elements = clamp_usize(
            max_table_elements,
            Self::MIN_TABLE_ELEMENTS,
            Self::MAX_TABLE_ELEMENTS_CAP,
        );
        self
    }

    /// Returns a copy with `max_tables` clamped to `[MIN_TABLES, MAX_TABLES_CAP]`.
    #[must_use]
    pub const fn with_max_tables(mut self, max_tables: usize) -> Self {
        self.max_tables = clamp_usize(max_tables, Self::MIN_TABLES, Self::MAX_TABLES_CAP);
        self
    }

    /// Returns a copy with `max_memories` clamped to `[MIN_MEMORIES, MAX_MEMORIES_CAP]`.
    #[must_use]
    pub const fn with_max_memories(mut self, max_memories: usize) -> Self {
        self.max_memories = clamp_usize(max_memories, Self::MIN_MEMORIES, Self::MAX_MEMORIES_CAP);
        self
    }
}

impl Default for WasmExecutionLimits {
    fn default() -> Self {
        Self {
            max_module_bytes: Self::DEFAULT_MAX_MODULE_BYTES,
            max_fuel: Self::DEFAULT_MAX_FUEL,
            max_memory_bytes: Self::DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: Self::DEFAULT_MAX_TABLE_ELEMENTS,
            max_tables: Self::DEFAULT_MAX_TABLES,
            max_memories: Self::DEFAULT_MAX_MEMORIES,
        }
    }
}

const fn default_max_table_elements() -> usize {
    WasmExecutionLimits::DEFAULT_MAX_TABLE_ELEMENTS
}

const fn default_max_tables() -> usize {
    WasmExecutionLimits::DEFAULT_MAX_TABLES
}

const fn default_max_memories() -> usize {
    WasmExecutionLimits::DEFAULT_MAX_MEMORIES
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
