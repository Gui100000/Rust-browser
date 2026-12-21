#[cfg(feature = "wasmi")]
use std::time::{Duration, Instant};

use crate::backend::EngineError;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};

#[cfg(feature = "wasmi")]
use super::binary::{ScannedWasiImports, validate_core_module_structure};
use super::binary::{component_model_diagnostic, detect_wasm_binary_kind, scan_core_wasi_imports};
#[cfg(feature = "wasmi")]
use super::wasi_p1::{WasiProcExit, WasiStoreState, register_wasi_preview1};
#[cfg(feature = "wasmi")]
use super::{WasiHostConfig, WasiModuleReport};
use super::{
    WasmBinaryKind, WasmExecutionLimits, WasmExecutionReport, WasmRuntime, WasmRuntimeKind,
};

/// 100% Pure-Rust, MIT/Apache-2.0, zero-JIT, iOS W^X-safe [`WasmRuntime`] backed by `wasmi`.
///
/// Enforces deterministic [`WasmExecutionLimits`] (`max_module_bytes`, instruction fuel metering
/// via `wasmi` fuel APIs, and aggregate linear-memory + table allocation caps via a custom
/// `wasmi::ResourceLimiter`) so untrusted Core WebAssembly modules cannot infinite-loop or
/// exhaust host memory via multi-memory or oversized tables.
///
/// WASI Preview 2 Component Model binaries and Core modules importing WASI Preview 1
/// (`wasi_snapshot_preview1`, `wasi_unstable`) or Preview 2 (`wasi:*`) namespaces are detected
/// cleanly and degrade gracefully by emitting structured [`CompatibilityDiagnostic`] entries
/// (`WebFeatureCategory::WebAssembly`, `CompatibilitySeverity::Unsupported`).
#[cfg(feature = "wasmi")]
#[derive(Debug, Default, Clone, Copy)]
pub struct WasmiRuntime;

/// Conservative host-memory byte cost charged per WebAssembly table element slot.
#[cfg(feature = "wasmi")]
pub(super) const TABLE_ELEMENT_HOST_BYTES: usize = 16;

/// Hard default cap on WebAssembly instances per store.
#[cfg(feature = "wasmi")]
pub(super) const DEFAULT_MAX_INSTANCES: usize = 1;

/// Pure-Rust aggregate `wasmi::ResourceLimiter` enforcing combined host-byte budgets across all
/// linear memories and all tables, aggregate table element caps, and hard entity count limits.
#[cfg(feature = "wasmi")]
#[derive(Debug, Clone)]
pub(super) struct AggregateStoreLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
    max_tables: usize,
    max_memories: usize,
    max_instances: usize,
    allocated_bytes: usize,
    allocated_table_elements: usize,
    pending_memory_bytes: usize,
    pending_table_bytes: usize,
    pending_table_elements: usize,
}

#[cfg(feature = "wasmi")]
impl AggregateStoreLimiter {
    /// Creates an [`AggregateStoreLimiter`] from [`WasmExecutionLimits`], clamping ceilings so
    /// even direct struct field mutation cannot exceed hard safety caps.
    pub(super) const fn from_limits(limits: &WasmExecutionLimits) -> Self {
        Self {
            max_memory_bytes: min_usize(
                limits.max_memory_bytes,
                WasmExecutionLimits::MAX_MEMORY_BYTES_CAP,
            ),
            max_table_elements: min_usize(
                limits.max_table_elements,
                WasmExecutionLimits::MAX_TABLE_ELEMENTS_CAP,
            ),
            max_tables: min_usize(limits.max_tables, WasmExecutionLimits::MAX_TABLES_CAP),
            max_memories: min_usize(limits.max_memories, WasmExecutionLimits::MAX_MEMORIES_CAP),
            max_instances: DEFAULT_MAX_INSTANCES,
            allocated_bytes: 0,
            allocated_table_elements: 0,
            pending_memory_bytes: 0,
            pending_table_bytes: 0,
            pending_table_elements: 0,
        }
    }

    #[cfg(test)]
    pub(super) const fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    #[cfg(test)]
    pub(super) const fn allocated_table_elements(&self) -> usize {
        self.allocated_table_elements
    }
}

#[cfg(feature = "wasmi")]
const fn min_usize(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

#[cfg(feature = "wasmi")]
impl wasmi::ResourceLimiter for AggregateStoreLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        self.pending_memory_bytes = 0;

        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }

        let delta_bytes = desired.saturating_sub(current);
        let Some(new_total_bytes) = self.allocated_bytes.checked_add(delta_bytes) else {
            return Ok(false);
        };
        if new_total_bytes > self.max_memory_bytes {
            return Ok(false);
        }

        self.allocated_bytes = new_total_bytes;
        self.pending_memory_bytes = delta_bytes;
        Ok(true)
    }

    fn memory_grow_failed(
        &mut self,
        _error: &wasmi::errors::MemoryError,
    ) -> Result<(), wasmi::errors::LimiterError> {
        self.allocated_bytes = self
            .allocated_bytes
            .saturating_sub(self.pending_memory_bytes);
        self.pending_memory_bytes = 0;
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        self.pending_table_bytes = 0;
        self.pending_table_elements = 0;

        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }

        let delta_elements = desired.saturating_sub(current);
        let Some(new_total_elements) = self.allocated_table_elements.checked_add(delta_elements)
        else {
            return Ok(false);
        };
        if new_total_elements > self.max_table_elements {
            return Ok(false);
        }

        let Some(delta_bytes) = delta_elements.checked_mul(TABLE_ELEMENT_HOST_BYTES) else {
            return Ok(false);
        };
        let Some(new_total_bytes) = self.allocated_bytes.checked_add(delta_bytes) else {
            return Ok(false);
        };
        if new_total_bytes > self.max_memory_bytes {
            return Ok(false);
        }

        self.allocated_table_elements = new_total_elements;
        self.allocated_bytes = new_total_bytes;
        self.pending_table_elements = delta_elements;
        self.pending_table_bytes = delta_bytes;
        Ok(true)
    }

    fn table_grow_failed(
        &mut self,
        _error: &wasmi::errors::TableError,
    ) -> Result<(), wasmi::errors::LimiterError> {
        self.allocated_bytes = self
            .allocated_bytes
            .saturating_sub(self.pending_table_bytes);
        self.allocated_table_elements = self
            .allocated_table_elements
            .saturating_sub(self.pending_table_elements);
        self.pending_table_bytes = 0;
        self.pending_table_elements = 0;
        Ok(())
    }

    fn instances(&self) -> usize {
        self.max_instances
    }

    fn tables(&self) -> usize {
        self.max_tables
    }

    fn memories(&self) -> usize {
        self.max_memories
    }
}

/// Fuel slice size per resumable yield so wall-clock `timeout_ms` deadlines interrupt long-running
/// loops promptly even when `max_fuel` is large.
#[cfg(feature = "wasmi")]
const WASMI_DEADLINE_FUEL_SLICE: u64 = 10_000;

/// Executes a zero-arg `wasmi::Func` using `call_resumable` fuel slices, enforcing both the
/// remaining `fuel_budget` and the wall-clock `timeout_ms` deadline.
///
/// Returns `(formatted_output, fuel_consumed, optional_proc_exit_code)`.
#[cfg(feature = "wasmi")]
fn call_resumable_with_deadline<T>(
    func: &wasmi::Func,
    store: &mut wasmi::Store<T>,
    mut remaining_budget: u64,
    timeout_ms: u64,
) -> Result<(Option<String>, u64, Option<i32>), EngineError> {
    let clamped_timeout_ms = timeout_ms.clamp(
        WasmExecutionLimits::MIN_TIMEOUT_MS,
        WasmExecutionLimits::MAX_TIMEOUT_MS_CAP,
    );
    let deadline = Instant::now() + Duration::from_millis(clamped_timeout_ms);
    let func_ty = func.ty(&*store);
    let mut results = vec![wasmi::Val::I32(0); func_ty.results().len()];

    let mut fuel_consumed: u64 = 0;
    let mut current_slice = remaining_budget.min(WASMI_DEADLINE_FUEL_SLICE);
    remaining_budget = remaining_budget.saturating_sub(current_slice);
    store.set_fuel(current_slice).map_err(|err| {
        EngineError::WasmError(format!("failed to configure wasmi fuel budget: {err}"))
    })?;

    let mut call_state = func
        .call_resumable(&mut *store, &[], &mut results)
        .map_err(|err| {
            if let Some(exit) = err.downcast_ref::<WasiProcExit>() {
                return EngineError::WasmError(format!("__proc_exit__{}", exit.0));
            }
            EngineError::WasmError(format!("wasmi execution failed: {err}"))
        })?;

    loop {
        match call_state {
            wasmi::ResumableCall::Finished => {
                let leftover = store.get_fuel().unwrap_or(0);
                fuel_consumed =
                    fuel_consumed.saturating_add(current_slice.saturating_sub(leftover));
                return Ok((format_wasm_vals(&results), fuel_consumed, None));
            }
            wasmi::ResumableCall::HostTrap(trap) => {
                let leftover = store.get_fuel().unwrap_or(0);
                fuel_consumed =
                    fuel_consumed.saturating_add(current_slice.saturating_sub(leftover));
                let host_err = trap.host_error();
                if let Some(exit) = host_err.downcast_ref::<WasiProcExit>() {
                    return Ok((None, fuel_consumed, Some(exit.0)));
                }
                return Err(EngineError::WasmError(format!(
                    "wasmi execution failed: {host_err}"
                )));
            }
            wasmi::ResumableCall::OutOfFuel(handle) => {
                let leftover = store.get_fuel().unwrap_or(0);
                fuel_consumed =
                    fuel_consumed.saturating_add(current_slice.saturating_sub(leftover));
                remaining_budget = remaining_budget.saturating_add(leftover);

                if Instant::now() >= deadline {
                    return Err(EngineError::WasmError(format!(
                        "WebAssembly execution timed out after {clamped_timeout_ms} ms"
                    )));
                }

                let needed = handle.required_fuel().max(1);
                if remaining_budget < needed {
                    return Err(EngineError::WasmError(
                        "wasmi execution failed: all fuel consumed by WebAssembly".to_owned(),
                    ));
                }

                current_slice = remaining_budget.min(WASMI_DEADLINE_FUEL_SLICE.max(needed));
                remaining_budget = remaining_budget.saturating_sub(current_slice);
                store.set_fuel(current_slice).map_err(|err| {
                    EngineError::WasmError(format!("failed to replenish wasmi fuel slice: {err}"))
                })?;

                call_state = handle.resume(&mut *store, &mut results).map_err(|err| {
                    EngineError::WasmError(format!("wasmi execution failed: {err}"))
                })?;
            }
        }
    }
}

#[cfg(feature = "wasmi")]
impl WasmiRuntime {
    /// Creates a new [`WasmiRuntime`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Executes a WebAssembly binary with capability-scoped Pure-Rust WASI Preview 1
    /// (`wasi_snapshot_preview1`) host bindings, enforcing pre-compilation structural size checks,
    /// deterministic fuel metering, linear memory/table caps, and wall-clock `timeout_ms`
    /// interruption.
    ///
    /// WASI Preview 2 Component Model binaries, `wasi:*` imports, and `wasi_unstable` imports
    /// degrade gracefully with structured [`CompatibilityDiagnostic`] entries.
    ///
    /// # Errors
    /// Returns [`EngineError::WasmError`] if validation, compilation, instantiation, fuel, memory,
    /// or timeout limits fail.
    pub fn execute_wasi_module(
        &self,
        wasm_bytes: &[u8],
        limits: &WasmExecutionLimits,
        host_config: &WasiHostConfig,
    ) -> Result<WasiModuleReport, EngineError> {
        if wasm_bytes.len() > limits.max_module_bytes {
            return Err(EngineError::WasmError(format!(
                "WebAssembly module size ({} bytes) exceeds limit ({} bytes)",
                wasm_bytes.len(),
                limits.max_module_bytes
            )));
        }

        let kind = detect_wasm_binary_kind(wasm_bytes)?;
        if kind == WasmBinaryKind::ComponentModel {
            return Ok(WasiModuleReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
                truncated: false,
                output: None,
                diagnostics: vec![component_model_diagnostic()],
            });
        }

        let pre_scan_diags =
            scan_core_wasi_imports(wasm_bytes).into_unsupported_for_wasi_p1_diagnostics();
        if !pre_scan_diags.is_empty() {
            return Ok(WasiModuleReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
                truncated: false,
                output: None,
                diagnostics: pre_scan_diags,
            });
        }

        validate_core_module_structure(wasm_bytes, limits)?;

        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        let engine = wasmi::Engine::new(&config);
        let module = wasmi::Module::new(&engine, wasm_bytes).map_err(|err| {
            EngineError::WasmError(format!("wasmi module validation/compilation failed: {err}"))
        })?;

        let mut parsed_wasi_imports = ScannedWasiImports::default();
        for import in module.imports() {
            parsed_wasi_imports.push_if_unsupported(import.module());
        }
        let post_scan_diags = parsed_wasi_imports.into_unsupported_for_wasi_p1_diagnostics();
        if !post_scan_diags.is_empty() {
            return Ok(WasiModuleReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
                truncated: false,
                output: None,
                diagnostics: post_scan_diags,
            });
        }

        let state = WasiStoreState::new(limits, host_config);
        let mut store = wasmi::Store::new(&engine, state);
        store.limiter(|state| &mut state.limiter);
        store.set_fuel(limits.max_fuel).map_err(|err| {
            EngineError::WasmError(format!("failed to configure wasmi fuel budget: {err}"))
        })?;

        let mut linker = wasmi::Linker::<WasiStoreState>::new(&engine);
        register_wasi_preview1(&mut linker).map_err(|err| {
            EngineError::WasmError(format!(
                "failed to register WASI Preview 1 host bindings: {err}"
            ))
        })?;

        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|err| EngineError::WasmError(format!("wasmi instantiation failed: {err}")))?;

        let remaining_after_start = store.get_fuel().map_err(|err| {
            EngineError::WasmError(format!("failed to read wasmi remaining fuel: {err}"))
        })?;
        let start_fuel = limits.max_fuel.saturating_sub(remaining_after_start);

        let (output, call_fuel, proc_exit_code) =
            if let Some(func) = find_zero_arg_entrypoint(&instance, &store) {
                call_resumable_with_deadline(
                    &func,
                    &mut store,
                    remaining_after_start,
                    limits.timeout_ms,
                )?
            } else {
                (None, 0, None)
            };

        let fuel_consumed = start_fuel.saturating_add(call_fuel);
        let (stdout, stderr, truncated, recorded_exit) = store.into_data().take_output();
        let exit_code = proc_exit_code.or(recorded_exit).unwrap_or(0);

        Ok(WasiModuleReport {
            kind,
            runtime_kind: self.runtime_kind(),
            module_bytes: wasm_bytes.len(),
            fuel_consumed,
            stdout,
            stderr,
            exit_code,
            truncated,
            output,
            diagnostics: Vec::new(),
        })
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

        // Fast-path pre-scan for WASI Preview 1 (`wasi_snapshot_preview1`, `wasi_unstable`) and
        // Preview 2 (`wasi:*`) imports before compilation.
        let scanned_wasi_imports = scan_core_wasi_imports(wasm_bytes);
        if !scanned_wasi_imports.is_empty() {
            return Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: None,
                diagnostics: scanned_wasi_imports.into_diagnostics(),
            });
        }

        validate_core_module_structure(wasm_bytes, limits)?;

        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        let engine = wasmi::Engine::new(&config);
        let module = wasmi::Module::new(&engine, wasm_bytes).map_err(|err| {
            EngineError::WasmError(format!("wasmi module validation/compilation failed: {err}"))
        })?;

        // Secondary check via `wasmi`'s parsed module imports in case custom sections preceded
        // the import section or exceeded the lightweight scanner cap.
        let mut parsed_wasi_imports = ScannedWasiImports::default();
        for import in module.imports() {
            parsed_wasi_imports.push_if_unsupported(import.module());
        }
        if !parsed_wasi_imports.is_empty() {
            return Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: None,
                diagnostics: parsed_wasi_imports.into_diagnostics(),
            });
        }

        let limiter = AggregateStoreLimiter::from_limits(limits);
        let mut store = wasmi::Store::new(&engine, limiter);
        store.limiter(|state| state);
        store.set_fuel(limits.max_fuel).map_err(|err| {
            EngineError::WasmError(format!("failed to configure wasmi fuel budget: {err}"))
        })?;

        let linker = wasmi::Linker::<AggregateStoreLimiter>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|err| EngineError::WasmError(format!("wasmi instantiation failed: {err}")))?;

        let remaining_after_start = store.get_fuel().map_err(|err| {
            EngineError::WasmError(format!("failed to read wasmi remaining fuel: {err}"))
        })?;
        let start_fuel = limits.max_fuel.saturating_sub(remaining_after_start);

        let (output, call_fuel, _) = if let Some(func) = find_zero_arg_entrypoint(&instance, &store)
        {
            call_resumable_with_deadline(
                &func,
                &mut store,
                remaining_after_start,
                limits.timeout_ms,
            )?
        } else {
            (None, 0, None)
        };

        let fuel_consumed = start_fuel.saturating_add(call_fuel);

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
fn find_zero_arg_entrypoint<T>(
    instance: &wasmi::Instance,
    store: &wasmi::Store<T>,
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
/// Core WebAssembly import sections for unsupported WASI Preview 1 (`wasi_snapshot_preview1`,
/// `wasi_unstable`) and Preview 2 (`wasi:cli/*`, `wasi:http/*`, `wasi:filesystem/*`) imports, and
/// emits structured [`CompatibilityDiagnostic`] entries so callers degrade gracefully until a
/// `wasmi` interpreter is wired in.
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
                diagnostics.extend(scan_core_wasi_imports(wasm_bytes).into_diagnostics());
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
