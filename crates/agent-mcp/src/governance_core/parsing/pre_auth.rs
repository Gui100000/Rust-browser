use browser_core::{ActionRiskLevel, ActionSensitivity, GrantDuration, PreAuthorizationScope};

use crate::governance_core::parse_optional_auth_message_arg;
use crate::protocol::AgentError;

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
