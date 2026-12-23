use browser_core::{ActionLogAnalyzerConfig, ActionLogFileFormat, ActionLogFilter};

use crate::protocol::AgentError;

use super::common::{parse_optional_bool, parse_optional_string_vec};

pub(crate) enum ActionLogDeleteTarget {
    Ids(Vec<u64>),
    Filter(Box<ActionLogFilter>),
    ClearAll,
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
