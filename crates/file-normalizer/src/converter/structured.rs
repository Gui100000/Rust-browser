use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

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
            return Err(io::Error::other(
                "converted output exceeds max_output_bytes",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct CsvRowObject<'a> {
    headers: &'a [(&'a str, usize)],
    record: &'a csv::StringRecord,
}

impl Serialize for CsvRowObject<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.headers.len()))?;
        for &(key, col_idx) in self.headers {
            let value = self.record.get(col_idx).unwrap_or("");
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

fn write_csv_record<I, T>(
    writer: &mut csv::Writer<BoundedWriter>,
    record: I,
    max_output_bytes: usize,
) -> Result<(), ConversionError>
where
    I: IntoIterator<Item = T>,
    T: AsRef<[u8]>,
{
    if let Err(err) = writer.write_record(record) {
        if let Some(actual) = writer.get_ref().exceeded {
            return Err(ConversionError::OutputTooLarge {
                actual,
                max: max_output_bytes,
            });
        }
        return Err(ConversionError::MalformedInput(format!(
            "CSV write error: {err}"
        )));
    }
    Ok(())
}

fn finish_csv_writer(
    mut writer: csv::Writer<BoundedWriter>,
    max_output_bytes: usize,
) -> Result<String, ConversionError> {
    if let Err(err) = writer.flush() {
        if let Some(actual) = writer.get_ref().exceeded {
            return Err(ConversionError::OutputTooLarge {
                actual,
                max: max_output_bytes,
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
                    max: max_output_bytes,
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
            max: max_output_bytes,
        });
    }
    let mut s =
        String::from_utf8(inner.buf).map_err(|e| ConversionError::InvalidUtf8(e.to_string()))?;
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    }
    Ok(s)
}

fn map_json_ser_error(
    err: serde_json::Error,
    inner: BoundedWriter,
    max_output_bytes: usize,
) -> ConversionError {
    if let Some(actual) = inner.exceeded {
        return ConversionError::OutputTooLarge {
            actual,
            max: max_output_bytes,
        };
    }
    ConversionError::MalformedInput(err.to_string())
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

    let mut headers_set: BTreeSet<&str> = BTreeSet::new();
    let mut objects = Vec::with_capacity(array.len());
    for (idx, item) in array.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            ConversionError::MalformedInput(format!(
                "JSON element at index {idx} is not an object; Json -> Csv requires tabular objects"
            ))
        })?;
        for key in obj.keys() {
            headers_set.insert(key.as_str());
            if headers_set.len() > limits.max_csv_columns {
                return Err(ConversionError::MalformedInput(format!(
                    "JSON column count exceeds CSV column limit {}",
                    limits.max_csv_columns
                )));
            }
        }
        objects.push(obj);
    }

    let headers: Vec<&str> = headers_set.into_iter().collect();
    if headers.is_empty() {
        return Ok(String::new());
    }

    // Strict O(1) lower bound: each row emits at least (headers.len() - 1) commas + "\r\n",
    // and the header row offsets stripping the final trailing "\r\n".
    let min_output_bytes = objects
        .len()
        .saturating_mul(headers.len().saturating_add(1));
    if min_output_bytes > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: min_output_bytes,
            max: limits.max_output_bytes,
        });
    }

    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(BoundedWriter::new(limits.max_output_bytes));
    write_csv_record(&mut writer, &headers, limits.max_output_bytes)?;

    let mut row_buf: Vec<String> = Vec::with_capacity(headers.len());
    for obj in objects {
        row_buf.clear();
        for &col in &headers {
            let cell = match obj.get(col) {
                None | Some(serde_json::Value::Null) => String::new(),
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(serde_json::Value::Bool(b)) => b.to_string(),
                Some(serde_json::Value::Number(n)) => n.to_string(),
                Some(nested) => serde_json::to_string(nested).unwrap_or_default(),
            };
            row_buf.push(cell);
        }
        write_csv_record(&mut writer, &row_buf, limits.max_output_bytes)?;
    }

    finish_csv_writer(writer, limits.max_output_bytes)
}

pub(super) fn csv_to_json(csv: &str, limits: ConversionLimits) -> Result<Vec<u8>, ConversionError> {
    if csv.is_empty() {
        return Ok(b"[]".to_vec());
    }

    // Reject malformed RFC 4180 quoting before streaming records through `csv::Reader`.
    validate_rfc4180_quotes(csv)?;

    // Pass 1: O(single-row) streaming structural validation so MalformedInput (row/column limits
    // and ragged wide rows) always takes precedence over OutputTooLarge without allocating a
    // dense row matrix.
    {
        let mut validator = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(csv.as_bytes());
        let mut record = csv::ByteRecord::new();
        let has_header = validator
            .read_byte_record(&mut record)
            .map_err(|e| ConversionError::MalformedInput(format!("CSV parse error: {e}")))?;
        if !has_header {
            return Ok(b"[]".to_vec());
        }
        if record.len() > limits.max_csv_columns {
            return Err(ConversionError::MalformedInput(format!(
                "CSV column count {} exceeds limit {}",
                record.len(),
                limits.max_csv_columns
            )));
        }
        if limits.max_csv_rows == 0 {
            return Err(ConversionError::MalformedInput(format!(
                "CSV row count exceeds limit {}",
                limits.max_csv_rows
            )));
        }
        if record.is_empty() {
            return Err(ConversionError::MalformedInput(
                "CSV header row is empty".to_owned(),
            ));
        }
        let header_count = record.len();
        let mut row_count: usize = 1;
        while validator
            .read_byte_record(&mut record)
            .map_err(|e| ConversionError::MalformedInput(format!("CSV parse error: {e}")))?
        {
            if record.len() > limits.max_csv_columns {
                return Err(ConversionError::MalformedInput(format!(
                    "CSV column count {} exceeds limit {}",
                    record.len(),
                    limits.max_csv_columns
                )));
            }
            if row_count >= limits.max_csv_rows {
                return Err(ConversionError::MalformedInput(format!(
                    "CSV row count exceeds limit {}",
                    limits.max_csv_rows
                )));
            }
            if record.len() > header_count {
                return Err(ConversionError::MalformedInput(format!(
                    "CSV row {} has {} fields, exceeding header count {}",
                    row_count + 1,
                    record.len(),
                    header_count
                )));
            }
            row_count += 1;
        }
    }

    // Pass 2: Stream validated CSV records directly into BoundedWriter via serde_json::Serializer.
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(csv.as_bytes());

    let mut header_record = csv::StringRecord::new();
    let has_header = reader
        .read_record(&mut header_record)
        .map_err(|e| ConversionError::MalformedInput(format!("CSV parse error: {e}")))?;
    if !has_header {
        return Ok(b"[]".to_vec());
    }

    let mut header_indices: BTreeMap<&str, usize> = BTreeMap::new();
    for (col_idx, key) in header_record.iter().enumerate() {
        header_indices.insert(key, col_idx);
    }
    let ordered_headers: Vec<(&str, usize)> = header_indices.into_iter().collect();

    let mut serializer = serde_json::Serializer::new(BoundedWriter::new(limits.max_output_bytes));
    let mut seq = match serializer.serialize_seq(None) {
        Ok(seq) => seq,
        Err(err) => {
            return Err(map_json_ser_error(
                err,
                serializer.into_inner(),
                limits.max_output_bytes,
            ));
        }
    };

    let mut record = csv::StringRecord::new();
    while reader
        .read_record(&mut record)
        .map_err(|e| ConversionError::MalformedInput(format!("CSV parse error: {e}")))?
    {
        let row_obj = CsvRowObject {
            headers: &ordered_headers,
            record: &record,
        };
        if let Err(err) = seq.serialize_element(&row_obj) {
            return Err(map_json_ser_error(
                err,
                serializer.into_inner(),
                limits.max_output_bytes,
            ));
        }
    }

    if let Err(err) = SerializeSeq::end(seq) {
        return Err(map_json_ser_error(
            err,
            serializer.into_inner(),
            limits.max_output_bytes,
        ));
    }

    let inner = serializer.into_inner();
    if let Some(actual) = inner.exceeded {
        return Err(ConversionError::OutputTooLarge {
            actual,
            max: limits.max_output_bytes,
        });
    }
    Ok(inner.buf)
}

pub(super) fn format_rfc4180_csv(
    rows: &[Vec<String>],
    limits: ConversionLimits,
) -> Result<String, ConversionError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(BoundedWriter::new(limits.max_output_bytes));

    for row in rows {
        write_csv_record(&mut writer, row, limits.max_output_bytes)?;
    }

    finish_csv_writer(writer, limits.max_output_bytes)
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
