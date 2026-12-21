use crate::backend::EngineError;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};

use super::WasmBinaryKind;

/// Standard 4-byte WebAssembly binary magic header (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Standard 4-byte WebAssembly Core Module version (`1` in little-endian).
const WASM_CORE_VERSION: &[u8; 4] = &[0x01, 0x00, 0x00, 0x00];

/// WebAssembly Import section identifier (`2`).
pub(super) const WASM_SECTION_IMPORT: u8 = 2;

/// Hard cap on binary sections scanned to prevent CPU DoS on adversarial inputs.
const MAX_SCANNED_SECTIONS: usize = 4_096;

/// Hard cap on import entries scanned inside an Import section.
const MAX_SCANNED_IMPORTS: usize = 4_096;

/// WASI Preview 1 import module names flagged as unsupported under the Pure-Rust interpreter.
const UNSUPPORTED_WASI_PREVIEW1_MODULES: [&str; 2] = ["wasi_snapshot_preview1", "wasi_unstable"];

/// WASI Preview 2 import namespace prefix flagged as unsupported under the Pure-Rust interpreter
/// (covers `wasi:cli/*`, `wasi:http/*`, `wasi:filesystem/*`, and all other `wasi:*` interfaces).
const UNSUPPORTED_WASI_PREFIX: &str = "wasi:";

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
pub(super) fn component_model_diagnostic() -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.ComponentModel".to_owned(),
        message: "WASI Preview 2 / Component Model binary detected; unsupported under the iOS W^X-safe Pure-Rust interpreter (wasmi / ValidatingWasmRuntime) and degraded gracefully.".to_owned(),
    }
}

/// Builds the structured unsupported diagnostic for Core Wasm modules with WASI Preview 1 imports.
pub(super) fn wasi_preview1_diagnostic(wasi_imports: &[String]) -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.WasiPreview1".to_owned(),
        message: format!(
            "Core WebAssembly module imports unsupported WASI Preview 1 interface(s) ({}); iOS W^X-safe Pure-Rust interpreter degrades gracefully.",
            wasi_imports.join(", ")
        ),
    }
}

/// Builds the structured unsupported diagnostic for Core Wasm modules with `wasi:*` imports.
pub(super) fn wasi_preview2_diagnostic(wasi_imports: &[String]) -> CompatibilityDiagnostic {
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

/// Returns `true` if a Wasm import module name targets an unsupported WASI Preview 1 module.
pub(super) fn is_unsupported_wasi_preview1_import(module_name: &str) -> bool {
    UNSUPPORTED_WASI_PREVIEW1_MODULES.contains(&module_name)
}

/// Returns `true` if a Wasm import module name targets an unsupported `wasi:*` namespace.
pub(super) fn is_unsupported_wasi_preview2_import(module_name: &str) -> bool {
    module_name.starts_with(UNSUPPORTED_WASI_PREFIX)
}

/// Deduplicated unsupported WASI Preview 1 and Preview 2 import module names in encounter order.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ScannedWasiImports {
    preview1: Vec<String>,
    preview2: Vec<String>,
}

impl ScannedWasiImports {
    /// Records `module_name` if it matches an unsupported WASI Preview 1 or Preview 2 namespace,
    /// deduplicating entries while preserving first-encounter order within each category.
    pub(super) fn push_if_unsupported(&mut self, module_name: &str) {
        if is_unsupported_wasi_preview1_import(module_name) {
            if !self.preview1.iter().any(|existing| existing == module_name) {
                self.preview1.push(module_name.to_owned());
            }
        } else if is_unsupported_wasi_preview2_import(module_name)
            && !self.preview2.iter().any(|existing| existing == module_name)
        {
            self.preview2.push(module_name.to_owned());
        }
    }

    /// Returns `true` when no unsupported WASI Preview 1 or Preview 2 imports were detected.
    #[cfg(feature = "wasmi")]
    pub(super) fn is_empty(&self) -> bool {
        self.preview1.is_empty() && self.preview2.is_empty()
    }

    /// Converts detected WASI imports into deduplicated [`CompatibilityDiagnostic`] entries in
    /// deterministic order (`WebAssembly.WasiPreview1` before `WebAssembly.WasiPreview2`).
    pub(super) fn into_diagnostics(self) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();
        if !self.preview1.is_empty() {
            diagnostics.push(wasi_preview1_diagnostic(&self.preview1));
        }
        if !self.preview2.is_empty() {
            diagnostics.push(wasi_preview2_diagnostic(&self.preview2));
        }
        diagnostics
    }

    /// Converts only imports unsupported by the Pure-Rust `wasi_snapshot_preview1` host
    /// (`wasi_unstable` and `wasi:*` Preview 2 namespaces) into [`CompatibilityDiagnostic`]
    /// entries, allowing `wasi_snapshot_preview1` modules to execute with host bindings.
    #[cfg(feature = "wasmi")]
    pub(super) fn into_unsupported_for_wasi_p1_diagnostics(self) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();
        let unsupported_p1: Vec<String> = self
            .preview1
            .into_iter()
            .filter(|name| name != "wasi_snapshot_preview1")
            .collect();
        if !unsupported_p1.is_empty() {
            diagnostics.push(wasi_preview1_diagnostic(&unsupported_p1));
        }
        if !self.preview2.is_empty() {
            diagnostics.push(wasi_preview2_diagnostic(&self.preview2));
        }
        diagnostics
    }
}

/// Hard pre-compilation structural ceiling on declared entity counts (types, functions, globals,
/// exports, elements, data segments) to prevent pathological compilation memory spikes before
/// `wasmi::Module::new` runs.
#[cfg(feature = "wasmi")]
const MAX_PRECOMPILE_SECTION_ENTITIES: u32 = 65_536;

/// Size of one standard WebAssembly linear memory page (`64 KiB`).
#[cfg(feature = "wasmi")]
const WASM_PAGE_BYTES: u64 = 65_536;

/// Performs lightweight Pure-Rust pre-compilation structural size checks on a Core WebAssembly
/// binary before passing it to `wasmi::Module::new`.
///
/// Rejects truncated/out-of-bounds section headers, excessive section counts, oversized declared
/// entity counts, and memory/table declarations that exceed [`super::WasmExecutionLimits`].
#[cfg(feature = "wasmi")]
pub(super) fn validate_core_module_structure(
    wasm_bytes: &[u8],
    limits: &super::WasmExecutionLimits,
) -> Result<(), EngineError> {
    let mut cursor = BinaryCursor::new(wasm_bytes);
    if cursor.skip(8).is_none() {
        return Err(EngineError::WasmError(
            "WebAssembly module is truncated before the 8-byte header".to_owned(),
        ));
    }

    let max_memories = limits
        .max_memories
        .min(super::WasmExecutionLimits::MAX_MEMORIES_CAP);
    let max_tables = limits
        .max_tables
        .min(super::WasmExecutionLimits::MAX_TABLES_CAP);
    let max_memory_bytes = limits
        .max_memory_bytes
        .min(super::WasmExecutionLimits::MAX_MEMORY_BYTES_CAP) as u64;
    let max_table_elements = limits
        .max_table_elements
        .min(super::WasmExecutionLimits::MAX_TABLE_ELEMENTS_CAP)
        as u64;

    let mut sections_seen = 0usize;
    let mut total_memories = 0usize;
    let mut total_tables = 0usize;
    let mut total_initial_memory_bytes = 0u64;
    let mut total_initial_table_elements = 0u64;

    while cursor.pos < wasm_bytes.len() {
        sections_seen += 1;
        if sections_seen > MAX_SCANNED_SECTIONS {
            return Err(EngineError::WasmError(format!(
                "WebAssembly module contains too many sections (exceeds limit of {MAX_SCANNED_SECTIONS})"
            )));
        }
        let section_id = cursor.read_u8().ok_or_else(|| {
            EngineError::WasmError("WebAssembly module has a truncated section header".to_owned())
        })?;
        let section_size = cursor.read_leb_u32().ok_or_else(|| {
            EngineError::WasmError("WebAssembly module has an invalid section length".to_owned())
        })?;
        let payload = cursor.read_bytes(section_size as usize).ok_or_else(|| {
            EngineError::WasmError(
                "WebAssembly module section extends beyond the end of the binary".to_owned(),
            )
        })?;

        let mut sec = BinaryCursor::new(payload);
        match section_id {
            // Type (1), Function (3), Global (6), Export (7), Element (9), Code (10), Data (11)
            1 | 3 | 6 | 7 | 9 | 10 | 11 => {
                if let Some(count) = sec.read_leb_u32()
                    && count > MAX_PRECOMPILE_SECTION_ENTITIES
                {
                    return Err(EngineError::WasmError(format!(
                        "WebAssembly module section {section_id} declares {count} entries, exceeding pre-compilation limit of {MAX_PRECOMPILE_SECTION_ENTITIES}"
                    )));
                }
            }
            // Table section (4)
            4 => {
                let count = sec.read_leb_u32().ok_or_else(|| {
                    EngineError::WasmError("invalid WebAssembly table section count".to_owned())
                })?;
                total_tables = total_tables.saturating_add(count as usize);
                if total_tables > max_tables {
                    return Err(EngineError::WasmError(format!(
                        "WebAssembly module declares {total_tables} tables, exceeding limit of {max_tables}"
                    )));
                }
                for _ in 0..count {
                    // elemtype (u8) + limits
                    if sec.read_u8().is_none() {
                        break;
                    }
                    if let Some(min_elems) = sec.read_limits_min() {
                        total_initial_table_elements =
                            total_initial_table_elements.saturating_add(min_elems);
                        if total_initial_table_elements > max_table_elements {
                            return Err(EngineError::WasmError(format!(
                                "WebAssembly module initial table size ({total_initial_table_elements} elements) exceeds limit of {max_table_elements}"
                            )));
                        }
                    }
                }
            }
            // Memory section (5)
            5 => {
                let count = sec.read_leb_u32().ok_or_else(|| {
                    EngineError::WasmError("invalid WebAssembly memory section count".to_owned())
                })?;
                total_memories = total_memories.saturating_add(count as usize);
                if total_memories > max_memories {
                    return Err(EngineError::WasmError(format!(
                        "WebAssembly module declares {total_memories} linear memories, exceeding limit of {max_memories}"
                    )));
                }
                for _ in 0..count {
                    if let Some(min_pages) = sec.read_limits_min() {
                        let initial_bytes = min_pages.saturating_mul(WASM_PAGE_BYTES);
                        total_initial_memory_bytes =
                            total_initial_memory_bytes.saturating_add(initial_bytes);
                        if total_initial_memory_bytes > max_memory_bytes {
                            return Err(EngineError::WasmError(format!(
                                "WebAssembly module initial linear memory ({total_initial_memory_bytes} bytes) exceeds limit of {max_memory_bytes} bytes"
                            )));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Scans a Core WebAssembly binary's Import section (section ID `2`) in Pure Rust without
/// panicking on malformed or truncated payloads, returning deduplicated WASI Preview 1 and
/// Preview 2 import module names in encounter order.
pub(super) fn scan_core_wasi_imports(wasm_bytes: &[u8]) -> ScannedWasiImports {
    let mut found = ScannedWasiImports::default();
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

fn parse_import_section(payload: &[u8], out: &mut ScannedWasiImports) {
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

        out.push_if_unsupported(module_name);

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
        self.read_limits_min().is_some()
    }

    fn read_limits_min(&mut self) -> Option<u64> {
        let flags = self.read_u8()?;
        let is_mem64 = (flags & 0x04) != 0;
        let has_max = (flags & 0x01) != 0;
        let min = if is_mem64 {
            self.read_leb_u64()?
        } else {
            u64::from(self.read_leb_u32()?)
        };
        if has_max {
            if is_mem64 {
                self.read_leb_u64()?;
            } else {
                self.read_leb_u32()?;
            }
        }
        Some(min)
    }
}
