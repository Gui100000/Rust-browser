use browser_core::{
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS, TerminalCommandRequest,
    TrustLevel, WasiExecutionRequest, WasiResourceLimits,
};

use crate::protocol::AgentError;

use super::common::{parse_optional_string_map, parse_optional_string_vec};

pub(crate) fn parse_wasi_tool_arguments(
    arguments: &serde_json::Value,
    trust: TrustLevel,
) -> Result<(WasiExecutionRequest, WasiResourceLimits), AgentError> {
    let module_id = arguments
        .get("module_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("run_wasi_tool requires string argument `module_id`".to_owned())
        })?;
    let args = parse_optional_string_vec(arguments, "args")?;
    let env = parse_optional_string_map(arguments, "env")?;
    let module_bytes = match arguments.get("module_bytes") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(value) => {
            let encoded = value.as_str().ok_or_else(|| {
                AgentError::Protocol("`module_bytes` must be a base64-encoded string".to_owned())
            })?;
            crate::wasi_runtime::decode_base64_bounded(
                encoded,
                crate::wasi_runtime::DEFAULT_MAX_WASM_MODULE_BYTES,
            )
            .map_err(|err| AgentError::Protocol(format!("invalid base64 `module_bytes`: {err}")))?
        }
    };
    let module_sha256 = match arguments.get("module_sha256") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`module_sha256` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let limits = match arguments.get("limits") {
        None | Some(serde_json::Value::Null) => WasiResourceLimits::default(),
        Some(value) => serde_json::from_value::<WasiResourceLimits>(value.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid WASI `limits`: {err}")))?,
    };

    let mut request = WasiExecutionRequest::new(module_id, trust);
    request.module_bytes = module_bytes;
    request.args = args;
    request.env = env;
    request.module_sha256 = module_sha256;
    Ok((request, limits))
}

/// Clamps caller-supplied [`WasiResourceLimits`] against host-configured ceilings so callers
/// can only narrow `fuel_budget`, `max_memory_bytes`, `timeout_ms`, and `allowed_virtual_dirs`.
pub(crate) fn clamp_wasi_limits_to_host(
    requested: WasiResourceLimits,
    host: &WasiResourceLimits,
) -> Result<WasiResourceLimits, AgentError> {
    host.validate().map_err(AgentError::Core)?;
    requested.validate().map_err(AgentError::Core)?;

    let mut clamped_dirs = Vec::new();
    for dir in requested.allowed_virtual_dirs {
        let trimmed = dir.trim();
        let allowed_by_host = host
            .allowed_virtual_dirs
            .iter()
            .any(|allowed| allowed.trim() == trimmed);
        if allowed_by_host
            && !clamped_dirs
                .iter()
                .any(|existing: &String| existing == trimmed)
        {
            clamped_dirs.push(trimmed.to_owned());
        }
    }

    let clamped = WasiResourceLimits {
        fuel_budget: requested.fuel_budget.min(host.fuel_budget),
        max_memory_bytes: requested.max_memory_bytes.min(host.max_memory_bytes),
        timeout_ms: requested.timeout_ms.min(host.timeout_ms),
        allowed_virtual_dirs: clamped_dirs,
    };
    clamped.validate().map_err(AgentError::Core)?;
    Ok(clamped)
}

pub(crate) fn parse_terminal_command_arguments(
    arguments: &serde_json::Value,
    trust: TrustLevel,
) -> Result<TerminalCommandRequest, AgentError> {
    let program = arguments
        .get("program")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "run_terminal_command requires string argument `program`".to_owned(),
            )
        })?;
    let args = parse_optional_string_vec(arguments, "args")?;
    let working_dir = match arguments.get("working_dir") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`working_dir` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let env = parse_optional_string_map(arguments, "env")?;
    let timeout_ms = match arguments.get("timeout_ms") {
        None | Some(serde_json::Value::Null) => DEFAULT_TERMINAL_TIMEOUT_MS,
        Some(value) => value.as_u64().ok_or_else(|| {
            AgentError::Protocol("`timeout_ms` must be a non-negative integer".to_owned())
        })?,
    };
    let max_output_bytes = match arguments.get("max_output_bytes") {
        None | Some(serde_json::Value::Null) => DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`max_output_bytes` must be a non-negative integer".to_owned())
            })?;
            usize::try_from(raw).map_err(|_| {
                AgentError::Protocol("`max_output_bytes` exceeds platform usize".to_owned())
            })?
        }
    };

    Ok(TerminalCommandRequest {
        program: program.to_owned(),
        args,
        working_dir,
        env,
        timeout_ms,
        max_output_bytes,
        trust,
    })
}
