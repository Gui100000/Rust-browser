use std::fmt;

use super::types::{
    ACTION_LOG_SCHEMA_VERSION, ActionActorSegment, ActionLogError, ActionOutcome, ActionSeverity,
    BrowserActionLogEntry,
};

/// Maximum JSON nesting depth permitted by the built-in Pure-Rust JSON parser.
pub(super) const MAX_JSON_NESTING_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// Pure-Rust RFC 8259 JSON serializer & bounded recursive-descent parser
// ---------------------------------------------------------------------------

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_string(out, text),
        None => out.push_str("null"),
    }
}

pub(super) fn push_entry_json(out: &mut String, entry: &BrowserActionLogEntry) {
    out.push('{');

    out.push_str("\"entry_id\":");
    out.push_str(&entry.entry_id.to_string());

    out.push_str(",\"timestamp_ms\":");
    out.push_str(&entry.timestamp_ms.to_string());

    out.push_str(",\"segment\":");
    push_json_string(out, entry.segment.as_str());

    out.push_str(",\"actor_id\":");
    push_opt_json_string(out, entry.actor_id.as_deref());

    out.push_str(",\"session_id\":");
    push_opt_json_string(out, entry.session_id.as_deref());

    out.push_str(",\"tab_id\":");
    match entry.tab_id {
        Some(tab_id) => out.push_str(&tab_id.to_string()),
        None => out.push_str("null"),
    }

    out.push_str(",\"action_kind\":");
    push_json_string(out, &entry.action_kind);

    out.push_str(",\"target\":");
    push_opt_json_string(out, entry.target.as_deref());

    out.push_str(",\"summary\":");
    push_json_string(out, &entry.summary);

    out.push_str(",\"severity\":");
    push_json_string(out, entry.severity.as_str());

    out.push_str(",\"outcome\":");
    push_json_string(out, entry.outcome.as_str());

    out.push_str(",\"error_code\":");
    push_opt_json_string(out, entry.error_code.as_deref());

    out.push_str(",\"taint_label\":");
    push_opt_json_string(out, entry.taint_label.as_deref());

    out.push_str(",\"tags\":[");
    for (idx, tag) in entry.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(out, tag);
    }
    out.push_str("]}");
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ActionLogError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(ActionLogError::InvalidJson(format!(
                "expected '{}' at byte {}, found '{}'",
                expected as char, self.pos, other as char
            ))),
            None => Err(ActionLogError::InvalidJson(format!(
                "unexpected end of input while expecting '{}'",
                expected as char
            ))),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ActionLogError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ActionLogError::InvalidJson(format!(
                "expected non-negative integer at byte {}",
                self.pos
            )));
        }
        let digits = &self.src[start..self.pos];
        digits.parse::<u64>().map_err(|err| {
            ActionLogError::InvalidJson(format!("invalid u64 `{digits}` at byte {start}: {err}"))
        })
    }

    fn parse_opt_u64(&mut self) -> Result<Option<u64>, ActionLogError> {
        self.skip_ws();
        if self.consume_literal(b"null") {
            Ok(None)
        } else {
            self.parse_u64().map(Some)
        }
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, ActionLogError> {
        self.skip_ws();
        if self.consume_literal(b"null") {
            Ok(None)
        } else {
            self.parse_string().map(Some)
        }
    }

    fn parse_string(&mut self) -> Result<String, ActionLogError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ActionLogError::InvalidJson("unterminated string escape".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                if !self
                                    .bytes
                                    .get(self.pos..self.pos + 2)
                                    .is_some_and(|s| s == b"\\u")
                                {
                                    return Err(ActionLogError::InvalidJson(
                                        "high UTF-16 surrogate missing low surrogate".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ActionLogError::InvalidJson(
                                        "invalid low UTF-16 surrogate".to_owned(),
                                    ));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code_unit - 0xD800) << 10)
                                        | u32::from(low - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    ActionLogError::InvalidJson(
                                        "invalid Unicode scalar from surrogate pair".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or_else(|| {
                                    ActionLogError::InvalidJson(
                                        "invalid Unicode escape scalar".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "invalid escape sequence `\\{}`",
                                other as char
                            )));
                        }
                    }
                }
                b if b < 0x20 => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "unescaped control byte 0x{b:02x} in string"
                    )));
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                        ActionLogError::InvalidJson("unexpected end of string".to_owned())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ActionLogError::InvalidJson(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, ActionLogError> {
        let slice = self.src.get(self.pos..self.pos + 4).ok_or_else(|| {
            ActionLogError::InvalidJson("incomplete \\uXXXX escape sequence".to_owned())
        })?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| ActionLogError::InvalidJson(format!("invalid hex in \\u{slice}")))
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, ActionLogError> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.parse_string()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or ']' in string array at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ActionLogError> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(ActionLogError::InvalidJson(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "expected ',' or '}}' at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ActionLogError::InvalidJson(format!(
                                "expected ',' or ']' at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
            }
            Some(b't') if self.consume_literal(b"true") => Ok(()),
            Some(b'f') if self.consume_literal(b"false") => Ok(()),
            Some(b'n') if self.consume_literal(b"null") => Ok(()),
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                let start = self.pos;
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(ActionLogError::InvalidJson(format!(
                        "invalid number at byte {}",
                        self.pos
                    )));
                }
                Ok(())
            }
            _ => Err(ActionLogError::InvalidJson(format!(
                "unexpected JSON token at byte {}",
                self.pos
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ActionLogError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ActionLogError::InvalidJson(format!(
                "trailing characters at byte {}",
                self.pos
            )))
        }
    }
}

fn parse_entry_object(
    cursor: &mut JsonCursor<'_>,
) -> Result<BrowserActionLogEntry, ActionLogError> {
    cursor.expect_byte(b'{')?;
    cursor.skip_ws();

    let mut entry_id: u64 = 0;
    let mut timestamp_ms: u64 = 0;
    let mut segment: Option<ActionActorSegment> = None;
    let mut actor_id: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut tab_id: Option<u64> = None;
    let mut action_kind: Option<String> = None;
    let mut target: Option<String> = None;
    let mut summary: Option<String> = None;
    let mut severity: Option<ActionSeverity> = None;
    let mut outcome: Option<ActionOutcome> = None;
    let mut error_code: Option<String> = None;
    let mut taint_label: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();

    if cursor.peek() == Some(b'}') {
        cursor.pos += 1;
    } else {
        loop {
            let key = cursor.parse_string()?;
            cursor.expect_byte(b':')?;
            match key.as_str() {
                "entry_id" => entry_id = cursor.parse_u64()?,
                "timestamp_ms" => timestamp_ms = cursor.parse_u64()?,
                "segment" => {
                    let raw = cursor.parse_string()?;
                    segment = Some(ActionActorSegment::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown segment `{raw}`"))
                    })?);
                }
                "actor_id" => actor_id = cursor.parse_opt_string()?,
                "session_id" => session_id = cursor.parse_opt_string()?,
                "tab_id" => tab_id = cursor.parse_opt_u64()?,
                "action_kind" => action_kind = Some(cursor.parse_string()?),
                "target" => target = cursor.parse_opt_string()?,
                "summary" => summary = Some(cursor.parse_string()?),
                "severity" => {
                    let raw = cursor.parse_string()?;
                    severity = Some(ActionSeverity::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown severity `{raw}`"))
                    })?);
                }
                "outcome" => {
                    let raw = cursor.parse_string()?;
                    outcome = Some(ActionOutcome::parse_str(&raw).ok_or_else(|| {
                        ActionLogError::InvalidEntry(format!("unknown outcome `{raw}`"))
                    })?);
                }
                "error_code" => error_code = cursor.parse_opt_string()?,
                "taint_label" => taint_label = cursor.parse_opt_string()?,
                "tags" => tags = cursor.parse_string_array()?,
                _ => cursor.skip_value(1)?,
            }

            cursor.skip_ws();
            match cursor.peek() {
                Some(b',') => cursor.pos += 1,
                Some(b'}') => {
                    cursor.pos += 1;
                    break;
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or '}}' in entry object at byte {}",
                        cursor.pos
                    )));
                }
            }
        }
    }

    let segment = segment.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `segment`".to_owned())
    })?;
    let action_kind = action_kind.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `action_kind`".to_owned())
    })?;
    let summary = summary.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `summary`".to_owned())
    })?;
    let severity = severity.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `severity`".to_owned())
    })?;
    let outcome = outcome.ok_or_else(|| {
        ActionLogError::InvalidEntry("missing required field `outcome`".to_owned())
    })?;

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
    let mut cursor = JsonCursor::new(line);
    let entry = parse_entry_object(&mut cursor)?;
    cursor.expect_eof()?;
    Ok(entry)
}

pub(super) fn parse_json_bundle(
    json: &str,
    max_entries: usize,
) -> Result<Vec<BrowserActionLogEntry>, ActionLogError> {
    let mut cursor = JsonCursor::new(json);
    cursor.expect_byte(b'{')?;
    cursor.skip_ws();

    let mut schema_version: Option<u32> = None;
    let mut entries: Option<Vec<BrowserActionLogEntry>> = None;

    if cursor.peek() == Some(b'}') {
        cursor.pos += 1;
    } else {
        loop {
            let key = cursor.parse_string()?;
            cursor.expect_byte(b':')?;
            match key.as_str() {
                "schema_version" => {
                    let raw = cursor.parse_u64()?;
                    let version = u32::try_from(raw).map_err(|_| {
                        ActionLogError::InvalidJson(format!(
                            "schema_version `{raw}` exceeds u32 range"
                        ))
                    })?;
                    schema_version = Some(version);
                }
                "entries" => {
                    cursor.expect_byte(b'[')?;
                    cursor.skip_ws();
                    let mut parsed = Vec::new();
                    if cursor.peek() == Some(b']') {
                        cursor.pos += 1;
                    } else {
                        loop {
                            if parsed.len() >= max_entries {
                                return Err(ActionLogError::ImportLimitExceeded { max_entries });
                            }
                            parsed.push(parse_entry_object(&mut cursor)?);
                            cursor.skip_ws();
                            match cursor.peek() {
                                Some(b',') => cursor.pos += 1,
                                Some(b']') => {
                                    cursor.pos += 1;
                                    break;
                                }
                                _ => {
                                    return Err(ActionLogError::InvalidJson(format!(
                                        "expected ',' or ']' in entries array at byte {}",
                                        cursor.pos
                                    )));
                                }
                            }
                        }
                    }
                    entries = Some(parsed);
                }
                _ => cursor.skip_value(1)?,
            }

            cursor.skip_ws();
            match cursor.peek() {
                Some(b',') => cursor.pos += 1,
                Some(b'}') => {
                    cursor.pos += 1;
                    break;
                }
                _ => {
                    return Err(ActionLogError::InvalidJson(format!(
                        "expected ',' or '}}' in bundle object at byte {}",
                        cursor.pos
                    )));
                }
            }
        }
    }

    cursor.expect_eof()?;

    let found_version = schema_version.ok_or_else(|| {
        ActionLogError::InvalidJson("missing required `schema_version` field".to_owned())
    })?;
    if found_version != ACTION_LOG_SCHEMA_VERSION {
        return Err(ActionLogError::UnsupportedSchemaVersion {
            found: found_version,
            supported: ACTION_LOG_SCHEMA_VERSION,
        });
    }

    entries
        .ok_or_else(|| ActionLogError::InvalidJson("missing required `entries` field".to_owned()))
}
