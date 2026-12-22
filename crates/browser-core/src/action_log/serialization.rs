use serde_json::Value;

use super::types::{
    ACTION_LOG_SCHEMA_VERSION, ActionActorSegment, ActionLogError, ActionOutcome, ActionSeverity,
    BrowserActionLogEntry,
};

/// Maximum JSON nesting depth permitted for action log JSON payloads.
pub(super) const MAX_JSON_NESTING_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// RFC 8259 JSON serializer & bounded-depth parser backed by `serde_json`
// ---------------------------------------------------------------------------

pub(super) fn push_entry_json(out: &mut String, entry: &BrowserActionLogEntry) {
    if let Ok(encoded) = serde_json::to_string(entry) {
        out.push_str(&encoded);
    }
}

fn parse_bounded_json_value(input: &str) -> Result<Value, ActionLogError> {
    let value: Value = serde_json::from_str(input).map_err(|err| {
        let message = err.to_string();
        if message.contains("recursion limit exceeded") {
            ActionLogError::InvalidJson("JSON nesting depth limit exceeded".to_owned())
        } else {
            ActionLogError::InvalidJson(message)
        }
    })?;
    validate_json_depth(&value, 0)?;
    Ok(value)
}

fn validate_json_depth(value: &Value, depth: usize) -> Result<(), ActionLogError> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return Err(ActionLogError::InvalidJson(
            "JSON nesting depth limit exceeded".to_owned(),
        ));
    }
    match value {
        Value::Array(items) => {
            if depth >= MAX_JSON_NESTING_DEPTH {
                return Err(ActionLogError::InvalidJson(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for item in items {
                validate_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_NESTING_DEPTH {
                return Err(ActionLogError::InvalidJson(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for val in map.values() {
                validate_json_depth(val, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

fn parse_u64_field(value: &Value, field: &str) -> Result<u64, ActionLogError> {
    value.as_u64().ok_or_else(|| {
        ActionLogError::InvalidJson(format!("expected non-negative integer for `{field}`"))
    })
}

fn parse_opt_u64_field(value: Option<&Value>, field: &str) -> Result<Option<u64>, ActionLogError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_u64_field(v, field).map(Some),
    }
}

fn parse_opt_string_field(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<String>, ActionLogError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ActionLogError::InvalidJson(format!(
            "expected string or null for `{field}`"
        ))),
    }
}

fn parse_required_string_field<'a>(
    map: &'a serde_json::Map<String, Value>,
    field: &str,
) -> Result<&'a str, ActionLogError> {
    match map.get(field) {
        None => Err(ActionLogError::InvalidEntry(format!(
            "missing required field `{field}`"
        ))),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(ActionLogError::InvalidJson(format!(
            "expected string for `{field}`"
        ))),
    }
}

fn parse_string_array_field(
    value: Option<&Value>,
    field: &str,
) -> Result<Vec<String>, ActionLogError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = val.as_array() else {
        return Err(ActionLogError::InvalidJson(format!(
            "expected string array for `{field}`"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(ActionLogError::InvalidJson(format!(
                "expected string element in `{field}` array"
            )));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_entry_value(value: &Value) -> Result<BrowserActionLogEntry, ActionLogError> {
    let Some(map) = value.as_object() else {
        return Err(ActionLogError::InvalidJson(
            "expected JSON object for action log entry".to_owned(),
        ));
    };

    let entry_id = match map.get("entry_id") {
        Some(v) => parse_u64_field(v, "entry_id")?,
        None => 0,
    };
    let timestamp_ms = match map.get("timestamp_ms") {
        Some(v) => parse_u64_field(v, "timestamp_ms")?,
        None => 0,
    };

    let segment_raw = parse_required_string_field(map, "segment")?;
    let segment = ActionActorSegment::parse_str(segment_raw)
        .ok_or_else(|| ActionLogError::InvalidEntry(format!("unknown segment `{segment_raw}`")))?;

    let actor_id = parse_opt_string_field(map.get("actor_id"), "actor_id")?;
    let session_id = parse_opt_string_field(map.get("session_id"), "session_id")?;
    let tab_id = parse_opt_u64_field(map.get("tab_id"), "tab_id")?;
    let action_kind = parse_required_string_field(map, "action_kind")?.to_owned();
    let target = parse_opt_string_field(map.get("target"), "target")?;
    let summary = parse_required_string_field(map, "summary")?.to_owned();

    let severity_raw = parse_required_string_field(map, "severity")?;
    let severity = ActionSeverity::parse_str(severity_raw).ok_or_else(|| {
        ActionLogError::InvalidEntry(format!("unknown severity `{severity_raw}`"))
    })?;

    let outcome_raw = parse_required_string_field(map, "outcome")?;
    let outcome = ActionOutcome::parse_str(outcome_raw)
        .ok_or_else(|| ActionLogError::InvalidEntry(format!("unknown outcome `{outcome_raw}`")))?;

    let error_code = parse_opt_string_field(map.get("error_code"), "error_code")?;
    let taint_label = parse_opt_string_field(map.get("taint_label"), "taint_label")?;
    let tags = parse_string_array_field(map.get("tags"), "tags")?;

    Ok(BrowserActionLogEntry {
        entry_id,
        timestamp_ms,
        segment,
        actor_id,
        session_id,
        tab_id,
        action_kind,
        target,
        summary,
        severity,
        outcome,
        error_code,
        taint_label,
        tags,
    }
    .redacted())
}

pub(super) fn parse_single_entry_json(line: &str) -> Result<BrowserActionLogEntry, ActionLogError> {
    let value = parse_bounded_json_value(line)?;
    parse_entry_value(&value)
}

pub(super) fn parse_json_bundle(
    json: &str,
    max_entries: usize,
) -> Result<Vec<BrowserActionLogEntry>, ActionLogError> {
    let value = parse_bounded_json_value(json)?;
    let Some(map) = value.as_object() else {
        return Err(ActionLogError::InvalidJson(
            "expected JSON object for action log bundle".to_owned(),
        ));
    };

    let raw_version = map.get("schema_version").ok_or_else(|| {
        ActionLogError::InvalidJson("missing required `schema_version` field".to_owned())
    })?;
    let raw_version_u64 = parse_u64_field(raw_version, "schema_version")?;
    let found_version = u32::try_from(raw_version_u64).map_err(|_| {
        ActionLogError::InvalidJson(format!(
            "schema_version `{raw_version_u64}` exceeds u32 range"
        ))
    })?;

    let raw_entries = map.get("entries").ok_or_else(|| {
        ActionLogError::InvalidJson("missing required `entries` field".to_owned())
    })?;
    let Some(entries_arr) = raw_entries.as_array() else {
        return Err(ActionLogError::InvalidJson(
            "expected array for `entries` field".to_owned(),
        ));
    };

    if found_version != ACTION_LOG_SCHEMA_VERSION {
        return Err(ActionLogError::UnsupportedSchemaVersion {
            found: found_version,
            supported: ACTION_LOG_SCHEMA_VERSION,
        });
    }

    if entries_arr.len() > max_entries {
        return Err(ActionLogError::ImportLimitExceeded { max_entries });
    }

    let mut parsed = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        parsed.push(parse_entry_value(item)?);
    }

    Ok(parsed)
}
