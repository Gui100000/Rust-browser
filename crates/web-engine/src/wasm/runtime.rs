use crate::backend::EngineError;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};

#[cfg(feature = "wasmi")]
use super::binary::is_unsupported_wasi_preview2_import;
use super::binary::{
    component_model_diagnostic, detect_wasm_binary_kind, scan_core_wasi_preview2_imports,
    wasi_preview2_diagnostic,
};
use super::{
    WasmBinaryKind, WasmExecutionLimits, WasmExecutionReport, WasmRuntime, WasmRuntimeKind,
};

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
