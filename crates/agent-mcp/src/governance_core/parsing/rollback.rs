use crate::protocol::AgentError;
use crate::rollback::{ActionCheckpointId, RollbackError};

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
