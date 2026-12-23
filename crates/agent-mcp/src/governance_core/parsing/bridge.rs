use browser_core::TrustLevel;

use crate::multi_agent_bridge::{
    BridgeChannelId, BridgeMessageRequest, DEFAULT_MAX_HISTORY_MESSAGES, HumanInterventionAction,
    ParticipantDescriptor,
};
use crate::protocol::AgentError;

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
