use std::collections::BTreeSet;

use super::types::{ConversionError, ConversionLimits};

// ---------------------------------------------------------------------------
// Tabular Conversions: Json <-> Csv (RFC 4180)
// ---------------------------------------------------------------------------

pub(super) fn json_to_csv(
    payload: &[u8],
    limits: ConversionLimits,
) -> Result<String, ConversionError> {
    let value: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| ConversionError::MalformedInput(format!("invalid JSON: {e}")))?;
    let array = value.as_array().ok_or_else(|| {
        ConversionError::MalformedInput(
            "Json -> Csv requires a top-level JSON array of objects".to_owned(),
        )
    })?;
    if array.len() > limits.max_csv_rows {
        return Err(ConversionError::MalformedInput(format!(
            "JSON row count {} exceeds CSV row limit {}",
            array.len(),
            limits.max_csv_rows
        )));
    }
    if array.is_empty() {
        return Ok(String::new());
    }

    let mut headers_set = BTreeSet::new();
    let mut objects = Vec::with_capacity(array.len());
    for (idx, item) in array.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            ConversionError::MalformedInput(format!(
                "JSON element at index {idx} is not an object; Json -> Csv requires tabular objects"
            ))
        })?;
        for key in obj.keys() {
            headers_set.insert(key.clone());
            if headers_set.len() > limits.max_csv_columns {
                return Err(ConversionError::MalformedInput(format!(
                    "JSON column count exceeds CSV column limit {}",
                    limits.max_csv_columns
                )));
            }
        }
        objects.push(obj);
    }

    let headers: Vec<String> = headers_set.into_iter().collect();
    let mut rows = Vec::with_capacity(array.len().saturating_add(1));
    rows.push(headers.clone());

    for obj in objects {
        let mut row = Vec::with_capacity(headers.len());
        for col in &headers {
            let cell = match obj.get(col) {
                None | Some(serde_json::Value::Null) => String::new(),
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(serde_json::Value::Bool(b)) => b.to_string(),
                Some(serde_json::Value::Number(n)) => n.to_string(),
                Some(nested) => serde_json::to_string(nested).unwrap_or_default(),
            };
            row.push(cell);
        }
        rows.push(row);
    }

    Ok(format_rfc4180_csv(&rows))
}

pub(super) fn csv_to_json(csv: &str, limits: ConversionLimits) -> Result<Vec<u8>, ConversionError> {
    let rows = parse_rfc4180_csv(csv, limits)?;
    if rows.is_empty() {
        return Ok(b"[]".to_vec());
    }
    let headers = &rows[0];
    if headers.is_empty() {
        return Err(ConversionError::MalformedInput(
            "CSV header row is empty".to_owned(),
        ));
    }

    let mut objects = Vec::with_capacity(rows.len().saturating_sub(1));
    for (row_idx, row) in rows.iter().enumerate().skip(1) {
        if row.len() > headers.len() {
            return Err(ConversionError::MalformedInput(format!(
                "CSV row {} has {} fields, exceeding header count {}",
                row_idx + 1,
                row.len(),
                headers.len()
            )));
        }
        let mut map = serde_json::Map::with_capacity(headers.len());
        for (col_idx, key) in headers.iter().enumerate() {
            let val = row.get(col_idx).cloned().unwrap_or_default();
            map.insert(key.clone(), serde_json::Value::String(val));
        }
        objects.push(serde_json::Value::Object(map));
    }

    serde_json::to_vec(&objects).map_err(|e| ConversionError::MalformedInput(e.to_string()))
}

pub(super) fn format_rfc4180_csv(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for (row_idx, row) in rows.iter().enumerate() {
        if row_idx > 0 {
            out.push_str("\r\n");
        }
        for (col_idx, field) in row.iter().enumerate() {
            if col_idx > 0 {
                out.push(',');
            }
            if field.contains([',', '"', '\r', '\n']) {
                out.push('"');
                for ch in field.chars() {
                    if ch == '"' {
                        out.push_str("\"\"");
                    } else {
                        out.push(ch);
                    }
                }
                out.push('"');
            } else {
                out.push_str(field);
            }
        }
    }
    out
}

pub(super) fn parse_rfc4180_csv(
    input: &str,
    limits: ConversionLimits,
) -> Result<Vec<Vec<String>>, ConversionError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_was_quoted = false;
    let mut just_closed_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            } else {
                current_field.push(ch);
            }
            continue;
        }

        if just_closed_quote {
            match ch {
                ',' => {
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                    push_csv_row(&mut rows, &mut current_row, limits)?;
                }
                '\n' => {
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                    push_csv_row(&mut rows, &mut current_row, limits)?;
                }
                _ => {
                    return Err(ConversionError::MalformedInput(
                        "unexpected character after closing CSV quote".to_owned(),
                    ));
                }
            }
            continue;
        }

        match ch {
            '"' => {
                if current_field.is_empty() && !field_was_quoted {
                    in_quotes = true;
                    field_was_quoted = true;
                } else {
                    return Err(ConversionError::MalformedInput(
                        "unescaped quote inside unquoted CSV field".to_owned(),
                    ));
                }
            }
            ',' => {
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
                push_csv_row(&mut rows, &mut current_row, limits)?;
            }
            '\n' => {
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
                push_csv_row(&mut rows, &mut current_row, limits)?;
            }
            other => current_field.push(other),
        }
    }

    if in_quotes {
        return Err(ConversionError::MalformedInput(
            "unterminated quoted field in CSV".to_owned(),
        ));
    }

    if !current_row.is_empty() || !current_field.is_empty() || field_was_quoted {
        push_csv_field(&mut current_row, &mut current_field, limits)?;
        push_csv_row(&mut rows, &mut current_row, limits)?;
    }

    Ok(rows)
}

fn push_csv_field(
    row: &mut Vec<String>,
    field: &mut String,
    limits: ConversionLimits,
) -> Result<(), ConversionError> {
    if row.len() >= limits.max_csv_columns {
        return Err(ConversionError::MalformedInput(format!(
            "CSV column count exceeds limit {}",
            limits.max_csv_columns
        )));
    }
    row.push(std::mem::take(field));
    Ok(())
}

fn push_csv_row(
    rows: &mut Vec<Vec<String>>,
    row: &mut Vec<String>,
    limits: ConversionLimits,
) -> Result<(), ConversionError> {
    if rows.len() >= limits.max_csv_rows {
        return Err(ConversionError::MalformedInput(format!(
            "CSV row count exceeds limit {}",
            limits.max_csv_rows
        )));
    }
    rows.push(std::mem::take(row));
    Ok(())
}
