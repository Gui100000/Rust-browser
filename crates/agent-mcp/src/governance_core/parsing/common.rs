use std::collections::BTreeMap;

use crate::governance_core::{DEFAULT_MAX_DIFF_NODES, HARD_MAX_DIFF_NODES};
use crate::protocol::{AgentError, MAX_HANDOFF_WAIT_CAP_SECS};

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

pub(super) fn parse_optional_string_vec(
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

pub(super) fn parse_optional_string_map(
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
