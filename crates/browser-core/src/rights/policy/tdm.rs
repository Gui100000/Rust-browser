use serde::{Deserialize, Serialize};

use super::super::evaluator::normalize_request_path;
use super::matching::{parse_tdm_reservation_str, wildcard_path_matches};
use crate::error::CoreError;

/// Maximum nesting depth permitted by the built-in Pure-Rust JSON parser for `tdmrep.json`.
const MAX_JSON_DEPTH: usize = 64;

/// Single rule parsed from a W3C `/.well-known/tdmrep.json` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdmRepRule {
    /// Path pattern (supporting `*` and trailing `$` wildcards) to which this rule applies.
    pub location: String,
    /// Whether Text and Data Mining rights are reserved (`true` for `1`, `false` for `0`).
    #[serde(rename = "tdm-reservation")]
    pub tdm_reservation: bool,
    /// Optional URI referencing the publisher's TDM licensing policy.
    #[serde(
        rename = "tdm-policy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tdm_policy: Option<String>,
}

/// Parsed W3C `/.well-known/tdmrep.json` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdmRep {
    /// Ordered list of TDM reservation rules.
    pub rules: Vec<TdmRepRule>,
}

impl TdmRep {
    /// Parses a W3C `/.well-known/tdmrep.json` JSON array using a strict Pure-Rust parser.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the JSON is malformed or does not represent an
    /// array of rule objects containing valid `location` and `tdm-reservation` fields.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let value = parse_json(stripped)?;
        let serde_json::Value::Array(items) = value else {
            return Err(CoreError::ConfigError(
                "tdmrep.json root must be a JSON array".to_owned(),
            ));
        };

        let mut rules = Vec::with_capacity(items.len());
        for (idx, item) in items.into_iter().enumerate() {
            let serde_json::Value::Object(map) = item else {
                return Err(CoreError::ConfigError(format!(
                    "tdmrep.json entry {idx} must be a JSON object"
                )));
            };

            let location = match map.get("location") {
                Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.clone(),
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing a non-empty string 'location'"
                    )));
                }
            };

            let tdm_reservation = match map.get("tdm-reservation") {
                Some(serde_json::Value::Number(n)) => match n.as_u64() {
                    Some(1) => true,
                    Some(0) => false,
                    _ => {
                        return Err(CoreError::ConfigError(format!(
                            "tdmrep.json entry {idx} has invalid numeric 'tdm-reservation': {n}"
                        )));
                    }
                },
                Some(serde_json::Value::String(s)) => {
                    parse_tdm_reservation_str(s).ok_or_else(|| {
                        CoreError::ConfigError(format!(
                            "tdmrep.json entry {idx} has invalid string 'tdm-reservation': {s}"
                        ))
                    })?
                }
                Some(serde_json::Value::Bool(b)) => *b,
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} is missing 'tdm-reservation'"
                    )));
                }
            };

            let tdm_policy = match map.get("tdm-policy") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    }
                }
                _ => {
                    return Err(CoreError::ConfigError(format!(
                        "tdmrep.json entry {idx} has non-string 'tdm-policy'"
                    )));
                }
            };

            rules.push(TdmRepRule {
                location,
                tdm_reservation,
                tdm_policy,
            });
        }

        Ok(Self { rules })
    }

    /// Evaluates the first matching rule in array order for `path` per W3C TDMRep.
    #[must_use]
    pub fn match_path(&self, path: &str) -> Option<&TdmRepRule> {
        let normalized_path = normalize_request_path(path);
        self.rules
            .iter()
            .find(|rule| wildcard_path_matches(&rule.location, &normalized_path))
    }
}

// ---------------------------------------------------------------------------
// Bounded-depth RFC 8259 JSON parsing backed by `serde_json`
// ---------------------------------------------------------------------------

fn parse_json(input: &str) -> Result<serde_json::Value, CoreError> {
    let val: serde_json::Value = serde_json::from_str(input).map_err(|err| {
        let message = err.to_string();
        if message.contains("recursion limit exceeded") {
            CoreError::ConfigError("JSON nesting depth limit exceeded".to_owned())
        } else {
            CoreError::ConfigError(format!("invalid tdmrep.json: {message}"))
        }
    })?;
    validate_json_depth(&val, 0)?;
    Ok(val)
}

fn validate_json_depth(value: &serde_json::Value, depth: usize) -> Result<(), CoreError> {
    if depth > MAX_JSON_DEPTH {
        return Err(CoreError::ConfigError(
            "JSON nesting depth limit exceeded".to_owned(),
        ));
    }
    match value {
        serde_json::Value::Array(items) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(CoreError::ConfigError(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for item in items {
                validate_json_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(CoreError::ConfigError(
                    "JSON nesting depth limit exceeded".to_owned(),
                ));
            }
            for val in map.values() {
                validate_json_depth(val, depth + 1)?;
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
    Ok(())
}
