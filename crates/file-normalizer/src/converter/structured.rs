use std::collections::BTreeSet;
use std::io::{self, Write};

use super::types::{ConversionError, ConversionLimits};

// ---------------------------------------------------------------------------
// Tabular Conversions: Json <-> Csv (RFC 4180 via `csv 1.4`)
// ---------------------------------------------------------------------------

struct BoundedWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    exceeded: Option<usize>,
}

impl BoundedWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            exceeded: None,
        }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().saturating_add(data.len());
        if new_len > self.max_bytes {
            self.exceeded = Some(new_len);
            return Err(io::Error::other("CSV output exceeds max_output_bytes"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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

    format_rfc4180_csv(&rows, limits)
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

pub(super) fn format_rfc4180_csv(
    rows: &[Vec<String>],
    limits: ConversionLimits,
) -> Result<String, ConversionError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(BoundedWriter::new(limits.max_output_bytes));

    for row in rows {
        if let Err(err) = writer.write_record(row) {
            if let Some(actual) = writer.get_ref().exceeded {
                return Err(ConversionError::OutputTooLarge {
                    actual,
                    max: limits.max_output_bytes,
                });
            }
            return Err(ConversionError::MalformedInput(format!(
                "CSV write error: {err}"
            )));
        }
    }

    if let Err(err) = writer.flush() {
        if let Some(actual) = writer.get_ref().exceeded {
            return Err(ConversionError::OutputTooLarge {
                actual,
                max: limits.max_output_bytes,
            });
        }
        return Err(ConversionError::MalformedInput(format!(
            "CSV flush error: {err}"
        )));
    }

    let inner = match writer.into_inner() {
        Ok(w) => w,
        Err(e) => {
            if let Some(actual) = e.into_inner().get_ref().exceeded {
                return Err(ConversionError::OutputTooLarge {
                    actual,
                    max: limits.max_output_bytes,
                });
            }
            return Err(ConversionError::MalformedInput(
                "CSV finalize error: failed to flush writer".to_owned(),
            ));
        }
    };
    if let Some(actual) = inner.exceeded {
        return Err(ConversionError::OutputTooLarge {
            actual,
            max: limits.max_output_bytes,
        });
    }
    let mut s =
        String::from_utf8(inner.buf).map_err(|e| ConversionError::InvalidUtf8(e.to_string()))?;
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    }
    Ok(s)
}

pub(super) fn parse_rfc4180_csv(
    input: &str,
    limits: ConversionLimits,
) -> Result<Vec<Vec<String>>, ConversionError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    // Reject malformed RFC 4180 quoting (unclosed quotes, unescaped quotes inside unquoted fields,
    // or trailing characters after a closing quote) before handing off to `csv::Reader`.
    validate_rfc4180_quotes(input)?;

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input.as_bytes());

    let mut rows: Vec<Vec<String>> = Vec::new();
    for result in reader.records() {
        let record =
            result.map_err(|e| ConversionError::MalformedInput(format!("CSV parse error: {e}")))?;
        if record.len() > limits.max_csv_columns {
            return Err(ConversionError::MalformedInput(format!(
                "CSV column count {} exceeds limit {}",
                record.len(),
                limits.max_csv_columns
            )));
        }
        if rows.len() >= limits.max_csv_rows {
            return Err(ConversionError::MalformedInput(format!(
                "CSV row count exceeds limit {}",
                limits.max_csv_rows
            )));
        }
        rows.push(record.iter().map(str::to_owned).collect());
    }

    Ok(rows)
}

fn validate_rfc4180_quotes(input: &str) -> Result<(), ConversionError> {
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut just_closed_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            }
            continue;
        }
        if just_closed_quote {
            match ch {
                ',' | '\r' | '\n' => {
                    just_closed_quote = false;
                    at_field_start = true;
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
                if at_field_start {
                    in_quotes = true;
                    at_field_start = false;
                } else {
                    return Err(ConversionError::MalformedInput(
                        "unescaped quote inside unquoted CSV field".to_owned(),
                    ));
                }
            }
            ',' | '\r' | '\n' => {
                at_field_start = true;
            }
            _ => {
                at_field_start = false;
            }
        }
    }

    if in_quotes {
        return Err(ConversionError::MalformedInput(
            "unterminated quoted field in CSV".to_owned(),
        ));
    }
    Ok(())
}
