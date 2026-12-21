use std::collections::BTreeMap;

use browser_core::{
    ActionLogAnalyzerConfig, ActionLogFileFormat, ActionLogFilter, ActionRiskLevel,
    ActionSensitivity, DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS,
    GrantDuration, PreAuthorizationScope, TerminalCommandRequest, TrustLevel, WasiExecutionRequest,
    WasiResourceLimits,
};
use web_engine::{MAX_CAPTURE_DIMENSION, PixelCropRect};

use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeMessageRequest, DEFAULT_MAX_HISTORY_MESSAGES, HumanInterventionAction,
    ParticipantDescriptor,
};
use crate::protocol::{AgentError, MAX_HANDOFF_WAIT_CAP_SECS};
use crate::rollback::{ActionCheckpointId, RollbackError};
use crate::session_handoff::{HandoffPacket, SessionHandoffId};

use super::{DEFAULT_MAX_DIFF_NODES, HARD_MAX_DIFF_NODES, parse_optional_auth_message_arg};

pub(crate) enum ActionLogDeleteTarget {
    Ids(Vec<u64>),
    Filter(Box<ActionLogFilter>),
    ClearAll,
}

pub(crate) struct PreAuthCheckRequest {
    pub origin: String,
    pub action_kind: String,
    pub sensitivity: ActionSensitivity,
    pub actor: Option<String>,
    pub session_id: Option<String>,
    pub agent_message: Option<String>,
}

pub(crate) struct PreAuthGrantRequest {
    pub scope: PreAuthorizationScope,
    pub duration: GrantDuration,
    pub max_risk_level: ActionRiskLevel,
    pub human_rationale: String,
    pub human_message: Option<String>,
}

pub(crate) enum PreAuthRevokeTarget {
    GrantId(String),
    SessionId(String),
}

pub(crate) fn parse_handoff_save_arguments(
    arguments: &serde_json::Value,
) -> Result<(HandoffPacket, bool), AgentError> {
    let include_markdown = parse_optional_bool(arguments, "include_markdown", true)?;
    let packet_val = arguments.get("packet").unwrap_or(arguments);
    let packet = serde_json::from_value::<HandoffPacket>(packet_val.clone()).map_err(|err| {
        AgentError::Protocol(format!("invalid handoff_workspace_save arguments: {err}"))
    })?;
    Ok((packet, include_markdown))
}

pub(crate) fn parse_handoff_load_arguments(
    arguments: &serde_json::Value,
) -> Result<(Option<SessionHandoffId>, bool), AgentError> {
    let include_markdown = parse_optional_bool(arguments, "include_markdown", true)?;
    let handoff_id = match arguments.get("handoff_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(SessionHandoffId::new(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`handoff_id` must be a string".to_owned()))?
                .to_owned(),
        )),
    };
    Ok((handoff_id, include_markdown))
}

pub(crate) fn parse_handoff_list_arguments(
    arguments: &serde_json::Value,
) -> Result<Option<usize>, AgentError> {
    match arguments.get("limit") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`limit` must be a non-negative integer".to_owned())
            })?;
            Ok(Some(usize::try_from(raw).unwrap_or(usize::MAX)))
        }
    }
}

pub(crate) fn parse_handoff_delete_arguments(
    arguments: &serde_json::Value,
) -> Result<(Option<SessionHandoffId>, bool), AgentError> {
    let clear_all = parse_optional_bool(arguments, "clear_all", false)?;
    let handoff_id = match arguments.get("handoff_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(SessionHandoffId::new(
            value
                .as_str()
                .ok_or_else(|| AgentError::Protocol("`handoff_id` must be a string".to_owned()))?
                .to_owned(),
        )),
    };
    if !clear_all && handoff_id.is_none() {
        return Err(AgentError::Protocol(
            "handoff_workspace_delete requires `handoff_id` or `clear_all: true`".to_owned(),
        ));
    }
    Ok((handoff_id, clear_all))
}

pub(crate) fn parse_action_log_filter(
    arguments: &serde_json::Value,
) -> Result<ActionLogFilter, AgentError> {
    let filter_val = arguments.get("filter").unwrap_or(arguments);
    if filter_val.is_null() {
        return Ok(ActionLogFilter::all());
    }
    let Some(obj) = filter_val.as_object() else {
        return Err(AgentError::Protocol(
            "action log `filter` must be a JSON object".to_owned(),
        ));
    };
    if obj.is_empty() {
        return Ok(ActionLogFilter::all());
    }
    if let Ok(full) = serde_json::from_value::<ActionLogFilter>(filter_val.clone()) {
        return Ok(full);
    }

    let mut filter = ActionLogFilter::all();
    if let Some(val) = obj.get("segments")
        && !val.is_null()
    {
        filter.segments = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `segments`: {err}")))?;
    }
    if let Some(val) = obj.get("severities")
        && !val.is_null()
    {
        filter.severities = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `severities`: {err}")))?;
    }
    if let Some(val) = obj.get("outcomes")
        && !val.is_null()
    {
        filter.outcomes = serde_json::from_value(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `outcomes`: {err}")))?;
    }
    if let Some(val) = obj.get("actor_id")
        && !val.is_null()
    {
        filter.actor_id = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`actor_id` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("session_id")
        && !val.is_null()
    {
        filter.session_id = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`session_id` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("tab_id")
        && !val.is_null()
    {
        filter.tab_id = Some(
            val.as_u64()
                .ok_or_else(|| AgentError::Protocol("`tab_id` must be an integer".to_owned()))?,
        );
    }
    if let Some(val) = obj.get("start_timestamp_ms")
        && !val.is_null()
    {
        filter.start_timestamp_ms = Some(val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`start_timestamp_ms` must be an integer".to_owned())
        })?);
    }
    if let Some(val) = obj.get("end_timestamp_ms")
        && !val.is_null()
    {
        filter.end_timestamp_ms = Some(val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`end_timestamp_ms` must be an integer".to_owned())
        })?);
    }
    if let Some(val) = obj.get("text_contains")
        && !val.is_null()
    {
        filter.text_contains = Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`text_contains` must be a string".to_owned()))?
                .to_owned(),
        );
    }
    if let Some(val) = obj.get("required_tags")
        && !val.is_null()
    {
        filter.required_tags = parse_optional_string_vec(filter_val, "required_tags")?;
    }
    if let Some(val) = obj.get("offset")
        && !val.is_null()
    {
        let raw = val
            .as_u64()
            .ok_or_else(|| AgentError::Protocol("`offset` must be an integer".to_owned()))?;
        filter.offset = usize::try_from(raw).unwrap_or(usize::MAX);
    }
    if let Some(val) = obj.get("limit")
        && !val.is_null()
    {
        let raw = val
            .as_u64()
            .ok_or_else(|| AgentError::Protocol("`limit` must be an integer".to_owned()))?;
        filter.limit = Some(usize::try_from(raw).unwrap_or(usize::MAX));
    }
    Ok(filter)
}

pub(crate) fn parse_action_log_analyze_arguments(
    arguments: &serde_json::Value,
) -> Result<(ActionLogFilter, ActionLogAnalyzerConfig), AgentError> {
    let filter = parse_action_log_filter(arguments)?;
    let config = match arguments.get("config") {
        None | Some(serde_json::Value::Null) => ActionLogAnalyzerConfig::default(),
        Some(val) => serde_json::from_value::<ActionLogAnalyzerConfig>(val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid analyzer `config`: {err}")))?,
    };
    Ok((filter, config))
}

pub(crate) fn parse_action_log_export_arguments(
    arguments: &serde_json::Value,
) -> Result<(ActionLogFileFormat, ActionLogFilter), AgentError> {
    let format = match arguments.get("format") {
        None | Some(serde_json::Value::Null) => ActionLogFileFormat::Json,
        Some(val) => serde_json::from_value::<ActionLogFileFormat>(val.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid action_log_export `format`: {err}"))
        })?,
    };
    let filter = parse_action_log_filter(arguments)?;
    Ok((format, filter))
}

pub(crate) fn parse_action_log_delete_arguments(
    arguments: &serde_json::Value,
) -> Result<ActionLogDeleteTarget, AgentError> {
    if parse_optional_bool(arguments, "clear_all", false)? {
        return Ok(ActionLogDeleteTarget::ClearAll);
    }
    if let Some(ids_val) = arguments.get("entry_ids")
        && !ids_val.is_null()
    {
        let ids: Vec<u64> = serde_json::from_value(ids_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `entry_ids` array: {err}")))?;
        return Ok(ActionLogDeleteTarget::Ids(ids));
    }
    if arguments.get("filter").is_some_and(|v| !v.is_null()) {
        let filter = parse_action_log_filter(arguments)?;
        return Ok(ActionLogDeleteTarget::Filter(Box::new(filter)));
    }
    Err(AgentError::Protocol(
        "action_log_delete requires `entry_ids`, `filter`, or `clear_all: true`".to_owned(),
    ))
}

pub(crate) fn parse_pre_auth_check_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthCheckRequest, AgentError> {
    let origin = arguments
        .get("origin")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("pre_auth_check requires string argument `origin`".to_owned())
        })?
        .to_owned();
    let action_kind = arguments
        .get("action_kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol("pre_auth_check requires string argument `action_kind`".to_owned())
        })?
        .to_owned();
    let sensitivity = match arguments.get("sensitivity") {
        Some(val) if !val.is_null() => serde_json::from_value::<ActionSensitivity>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_check `sensitivity`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_check requires `sensitivity`".to_owned(),
            ));
        }
    };
    let actor = match arguments.get("actor") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`actor` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let session_id = match arguments.get("session_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(
            val.as_str()
                .ok_or_else(|| AgentError::Protocol("`session_id` must be a string".to_owned()))?
                .to_owned(),
        ),
    };
    let agent_message = parse_optional_auth_message_arg(arguments, "agent_message")?;
    Ok(PreAuthCheckRequest {
        origin,
        action_kind,
        sensitivity,
        actor,
        session_id,
        agent_message,
    })
}

pub(crate) fn parse_pre_auth_grant_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthGrantRequest, AgentError> {
    let scope = if let Some(scope_val) = arguments.get("scope")
        && !scope_val.is_null()
    {
        serde_json::from_value::<PreAuthorizationScope>(scope_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid pre_auth_grant `scope`: {err}")))?
    } else {
        let origin = arguments
            .get("origin")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_grant requires string argument `origin` (or `scope`)".to_owned(),
                )
            })?;
        let action_kind = arguments
            .get("action_kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_grant requires string argument `action_kind` (or `scope`)".to_owned(),
                )
            })?;
        let actor = match arguments.get("actor") {
            None | Some(serde_json::Value::Null) => None,
            Some(val) => Some(
                val.as_str()
                    .ok_or_else(|| AgentError::Protocol("`actor` must be a string".to_owned()))?
                    .to_owned(),
            ),
        };
        PreAuthorizationScope::new(origin, action_kind, actor)?
    };
    let duration = match arguments.get("duration") {
        Some(val) if !val.is_null() => serde_json::from_value::<GrantDuration>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_grant `duration`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_grant requires `duration`".to_owned(),
            ));
        }
    };
    let max_risk_level = match arguments.get("max_risk_level") {
        Some(val) if !val.is_null() => serde_json::from_value::<ActionRiskLevel>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_grant `max_risk_level`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_grant requires `max_risk_level`".to_owned(),
            ));
        }
    };
    let human_rationale = arguments
        .get("human_rationale")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "pre_auth_grant requires string argument `human_rationale`".to_owned(),
            )
        })?
        .to_owned();
    let human_message = parse_optional_auth_message_arg(arguments, "human_message")?;
    Ok(PreAuthGrantRequest {
        scope,
        duration,
        max_risk_level,
        human_rationale,
        human_message,
    })
}

pub(crate) fn parse_pre_auth_revoke_arguments(
    arguments: &serde_json::Value,
) -> Result<PreAuthRevokeTarget, AgentError> {
    if let Some(grant_id) = arguments
        .get("grant_id")
        .and_then(serde_json::Value::as_str)
    {
        return Ok(PreAuthRevokeTarget::GrantId(grant_id.to_owned()));
    }
    if let Some(session_id) = arguments
        .get("session_id")
        .and_then(serde_json::Value::as_str)
    {
        return Ok(PreAuthRevokeTarget::SessionId(session_id.to_owned()));
    }
    Err(AgentError::Protocol(
        "pre_auth_revoke requires string argument `grant_id` or `session_id`".to_owned(),
    ))
}

pub(crate) enum RollbackTarget {
    Steps(usize),
    Checkpoint(ActionCheckpointId),
}

pub(crate) fn parse_rollback_arguments(
    arguments: &serde_json::Value,
) -> Result<(RollbackTarget, String), AgentError> {
    let reason = match arguments
        .get("human_reason")
        .or_else(|| arguments.get("reason"))
    {
        None | Some(serde_json::Value::Null) => {
            return Err(AgentError::Rollback(RollbackError::EmptyReason));
        }
        Some(value) => value
            .as_str()
            .ok_or_else(|| {
                AgentError::Protocol("`human_reason` must be a non-empty string".to_owned())
            })?
            .to_owned(),
    };

    if let Some(cp_val) = arguments.get("checkpoint_id")
        && !cp_val.is_null()
    {
        let raw_id = cp_val.as_u64().ok_or_else(|| {
            AgentError::Protocol("`checkpoint_id` must be a non-negative integer".to_owned())
        })?;
        return Ok((
            RollbackTarget::Checkpoint(ActionCheckpointId(raw_id)),
            reason,
        ));
    }

    let raw_steps = arguments
        .get("steps")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            AgentError::Protocol(
                "rollback_agent_steps requires integer argument `steps` or `checkpoint_id`"
                    .to_owned(),
            )
        })?;
    let steps = usize::try_from(raw_steps)
        .map_err(|_| AgentError::Protocol("`steps` exceeds platform usize".to_owned()))?;
    Ok((RollbackTarget::Steps(steps), reason))
}

pub(crate) fn parse_list_checkpoints_arguments(
    arguments: &serde_json::Value,
) -> Result<(Option<usize>, Option<usize>), AgentError> {
    let parse_opt_usize = |key: &str| -> Result<Option<usize>, AgentError> {
        match arguments.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => {
                let raw = value.as_u64().ok_or_else(|| {
                    AgentError::Protocol(format!("`{key}` must be a non-negative integer"))
                })?;
                let parsed = usize::try_from(raw)
                    .map_err(|_| AgentError::Protocol(format!("`{key}` exceeds platform usize")))?;
                Ok(Some(parsed))
            }
        }
    };
    let limit = parse_opt_usize("limit")?;
    let offset = parse_opt_usize("offset")?;
    Ok((limit, offset))
}

pub(crate) fn parse_optional_bool(
    arguments: &serde_json::Value,
    key: &str,
    default: bool,
) -> Result<bool, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| AgentError::Protocol(format!("`{key}` must be a boolean"))),
    }
}

pub(crate) fn parse_max_diff_nodes(arguments: &serde_json::Value) -> Result<usize, AgentError> {
    match arguments.get("max_diff_nodes") {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT_MAX_DIFF_NODES),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`max_diff_nodes` must be a non-negative integer".to_owned())
            })?;
            let clamped = usize::try_from(raw)
                .unwrap_or(HARD_MAX_DIFF_NODES)
                .min(HARD_MAX_DIFF_NODES);
            Ok(clamped)
        }
    }
}

pub(crate) fn parse_capped_wait_secs(arguments: &serde_json::Value) -> Result<u64, AgentError> {
    match arguments.get("wait_secs") {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`wait_secs` must be a non-negative integer".to_owned())
            })?;
            Ok(raw.min(MAX_HANDOFF_WAIT_CAP_SECS))
        }
    }
}

fn parse_optional_string_vec(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<Vec<String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(value) => {
            let items = value.as_array().ok_or_else(|| {
                AgentError::Protocol(format!("`{key}` must be an array of strings"))
            })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    AgentError::Protocol(format!("`{key}` must contain only string elements"))
                })?;
                out.push(text.to_owned());
            }
            Ok(out)
        }
    }
}

fn parse_optional_string_map(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<BTreeMap<String, String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(BTreeMap::new()),
        Some(value) => {
            let obj = value.as_object().ok_or_else(|| {
                AgentError::Protocol(format!(
                    "`{key}` must be a JSON object mapping strings to strings"
                ))
            })?;
            let mut out = BTreeMap::new();
            for (k, v) in obj {
                let val_str = v
                    .as_str()
                    .ok_or_else(|| AgentError::Protocol(format!("`{key}.{k}` must be a string")))?;
                out.insert(k.clone(), val_str.to_owned());
            }
            Ok(out)
        }
    }
}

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

pub(crate) fn parse_bridge_register_arguments(
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<ParticipantDescriptor, AgentError> {
    let mut descriptor = serde_json::from_value::<ParticipantDescriptor>(arguments.clone())
        .map_err(|err| {
            AgentError::Protocol(format!(
                "invalid bridge_register_participant arguments: {err}"
            ))
        })?;
    if descriptor.role == crate::multi_agent_bridge::ParticipantRole::Human
        && caller_trust != TrustLevel::UserDirect
    {
        return Err(AgentError::TaintDenied(format!(
            "caller with trust {caller_trust:?} cannot register Human bridge participant `{}`",
            descriptor.participant_id
        )));
    }
    if descriptor.max_trust_level > caller_trust {
        return Err(AgentError::TaintDenied(format!(
            "caller with trust {caller_trust:?} cannot register participant `{}` with elevated max_trust_level {:?}",
            descriptor.participant_id, descriptor.max_trust_level
        )));
    }
    descriptor.max_trust_level = descriptor.max_trust_level.min(caller_trust);
    Ok(descriptor)
}

pub(crate) fn parse_bridge_send_arguments(
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<BridgeMessageRequest, AgentError> {
    let has_explicit_trust = arguments.get("trust_level").is_some_and(|v| !v.is_null());
    let mut request =
        serde_json::from_value::<BridgeMessageRequest>(arguments.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid bridge_send_message arguments: {err}"))
        })?;
    if has_explicit_trust {
        if request.trust_level > caller_trust {
            return Err(AgentError::TaintDenied(format!(
                "bridge_send_message requested trust_level {:?} exceeds caller trust {caller_trust:?}",
                request.trust_level
            )));
        }
        request.trust_level = request.trust_level.min(caller_trust);
    } else {
        request.trust_level = caller_trust;
    }
    Ok(request)
}

pub(crate) fn parse_bridge_inspect_arguments(
    arguments: &serde_json::Value,
) -> Result<(u64, usize), AgentError> {
    let since_seq = match arguments.get("since_seq") {
        None | Some(serde_json::Value::Null) => 0,
        Some(value) => value.as_u64().ok_or_else(|| {
            AgentError::Protocol("`since_seq` must be a non-negative integer".to_owned())
        })?,
    };
    let limit = match arguments.get("limit") {
        None | Some(serde_json::Value::Null) => DEFAULT_MAX_HISTORY_MESSAGES,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol("`limit` must be a non-negative integer".to_owned())
            })?;
            usize::try_from(raw).unwrap_or(usize::MAX)
        }
    };
    Ok((since_seq, limit))
}

pub(crate) fn parse_bridge_intervene_arguments(
    arguments: &serde_json::Value,
) -> Result<(BridgeChannelId, HumanInterventionAction), AgentError> {
    let channel_id = arguments
        .get("channel_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "bridge_human_intervene requires string argument `channel_id`".to_owned(),
            )
        })?;
    let action_value = arguments.get("intervention").unwrap_or(arguments);
    let action =
        serde_json::from_value::<HumanInterventionAction>(action_value.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid bridge_human_intervene action: {err}"))
        })?;
    Ok((BridgeChannelId::new(channel_id), action))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePageMode {
    Viewport,
    FullPage,
    Region,
    SetOfMark,
}

impl CapturePageMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Viewport => "viewport",
            Self::FullPage => "full_page",
            Self::Region => "region",
            Self::SetOfMark => "set_of_mark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapturePageRequest {
    pub mode: CapturePageMode,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub region: Option<PixelCropRect>,
}

pub(crate) fn parse_capture_page_arguments(
    arguments: &serde_json::Value,
) -> Result<CapturePageRequest, AgentError> {
    let mode = match arguments.get("mode") {
        None | Some(serde_json::Value::Null) => CapturePageMode::Viewport,
        Some(value) => match value.as_str() {
            Some("viewport") => CapturePageMode::Viewport,
            Some("full_page") => CapturePageMode::FullPage,
            Some("region") => CapturePageMode::Region,
            Some("set_of_mark") => CapturePageMode::SetOfMark,
            _ => {
                return Err(AgentError::Protocol(
                    "capture_page `mode` must be one of `viewport`, `full_page`, `region`, or `set_of_mark`"
                        .to_owned(),
                ));
            }
        },
    };
    let viewport_width = parse_bounded_dimension(arguments, "viewport_width", 1280)?;
    let viewport_height = parse_bounded_dimension(arguments, "viewport_height", 720)?;
    let region = parse_capture_region(arguments, mode, viewport_width, viewport_height)?;
    Ok(CapturePageRequest {
        mode,
        viewport_width,
        viewport_height,
        region,
    })
}

fn parse_capture_region(
    arguments: &serde_json::Value,
    mode: CapturePageMode,
    viewport_width: u32,
    viewport_height: u32,
) -> Result<Option<PixelCropRect>, AgentError> {
    let raw_region = arguments.get("region");
    if mode != CapturePageMode::Region {
        if matches!(raw_region, Some(value) if !value.is_null()) {
            return Err(AgentError::Protocol(
                "capture_page `region` is only allowed when `mode` is `region`".to_owned(),
            ));
        }
        return Ok(None);
    }

    let obj = raw_region
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            AgentError::Protocol(
                "capture_page `mode: \"region\"` requires a `region` object with integer `x`, `y`, `width`, and `height`"
                    .to_owned(),
            )
        })?;

    let x = parse_region_coord(obj, "x")?;
    let y = parse_region_coord(obj, "y")?;
    let width = parse_region_extent(obj, "width")?;
    let height = parse_region_extent(obj, "height")?;
    let rect = PixelCropRect::new(x, y, width, height);
    let validated = rect
        .validate_within(viewport_width, viewport_height)
        .map_err(|err| AgentError::Protocol(format!("capture_page `region` is invalid: {err}")))?;
    Ok(Some(validated))
}

fn parse_region_coord(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u32, AgentError> {
    let value = obj.get(key).ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` is required and must be a non-negative integer"
        ))
    })?;
    let raw = value.as_u64().ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` must be a non-negative integer"
        ))
    })?;
    u32::try_from(raw).map_err(|_| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` exceeds supported bounds"
        ))
    })
}

fn parse_region_extent(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u32, AgentError> {
    let value = obj.get(key).ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` is required and must be a positive integer"
        ))
    })?;
    let raw = value.as_u64().ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` must be a positive integer"
        ))
    })?;
    if raw == 0 || raw > u64::from(MAX_CAPTURE_DIMENSION) {
        return Err(AgentError::Protocol(format!(
            "capture_page `region.{key}` must be between 1 and {MAX_CAPTURE_DIMENSION}"
        )));
    }
    u32::try_from(raw).map_err(|_| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` exceeds supported bounds"
        ))
    })
}

fn parse_bounded_dimension(
    arguments: &serde_json::Value,
    key: &str,
    default: u32,
) -> Result<u32, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol(format!("capture_page `{key}` must be a positive integer"))
            })?;
            if raw == 0 || raw > u64::from(MAX_CAPTURE_DIMENSION) {
                return Err(AgentError::Protocol(format!(
                    "capture_page `{key}` must be between 1 and {MAX_CAPTURE_DIMENSION}"
                )));
            }
            u32::try_from(raw).map_err(|_| {
                AgentError::Protocol(format!("capture_page `{key}` exceeds supported bounds"))
            })
        }
    }
}
