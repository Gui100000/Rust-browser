use crate::protocol::AgentError;
use crate::session_handoff::{HandoffPacket, SessionHandoffId};

use super::common::parse_optional_bool;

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
